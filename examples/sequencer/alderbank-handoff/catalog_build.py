"""Run the two installed ScenarioForge catalog generators for the Alderbank handoff."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import zipfile

import yaml


def generate_stages(repo: Path, private_dir: Path) -> list[dict]:
    repo = Path(repo).resolve()
    private_dir = Path(private_dir).resolve()
    private_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    run_dir = private_dir / "generator-runs"
    run_dir.mkdir(mode=0o700)
    runner = repo / "scripts/run_flag_generator.py"
    catalog = repo / "outputs/installed_generators/flag_generators"
    definitions = [
        ("297", "text", "text_support_ticket_dump"),
        ("240", "archives", "archive_zip_case_notes"),
    ]
    stages = []
    for catalog_id, category, variant in definitions:
        matches = sorted((catalog / category).glob(f"*__{catalog_id}/manifest.yaml"))
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one installed catalog entry for {catalog_id}")
        manifest_path = matches[0]
        source_dir = manifest_path.parent
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        pack = json.loads((source_dir / ".coretg_pack.json").read_text(encoding="utf-8"))
        if (str(manifest["id"]) != catalog_id or manifest["kind"] != "flag-generator"
                or manifest["env"]["ARTIFACT_VARIANT_ID"] != variant):
            raise ValueError(f"Catalog identity mismatch for {catalog_id}")
        stage_dir = run_dir / catalog_id
        config = {"seed": secrets.token_hex(32), "flag_prefix": "FLAG"}
        # Discovery remaps installed pack IDs to stable source IDs.
        runtime_id = str(pack.get("source_generator_id") or catalog_id)
        command = [sys.executable, str(runner), "--repo-root", str(repo), "--kind", "flag-generator",
                   "--generator-id", runtime_id, "--source-dir", str(source_dir.relative_to(repo)),
                   "--config", json.dumps(config), "--out-dir", str(stage_dir)]
        result = subprocess.run(command, cwd=repo, env={**os.environ, "CORETG_RUN_FLAG_GENERATOR_PY_FIRST": "1",
                                "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True, timeout=90)
        stage_dir.mkdir(parents=True, exist_ok=True)
        log = stage_dir / "generator.log"
        log.write_text(result.stdout + result.stderr, encoding="utf-8")
        if (result.returncode or "[direct-python-fallback] completed" not in result.stdout
                or "[direct-python-first] failed" in result.stdout):
            raise RuntimeError(f"Catalog generator {catalog_id} failed its direct Python run, see {log}")
        event = json.loads((stage_dir / "outputs.json").read_text(encoding="utf-8"))
        if event["generator_id"] != variant:
            raise ValueError(f"Catalog generator {catalog_id} emitted an unexpected variant")
        fields = event["outputs"]
        flag = fields["Flag(flag_id)"]
        if not isinstance(flag, str) or not re.fullmatch(r"FLAG\{[0-9a-f]{24}\}", flag):
            raise ValueError(f"Catalog generator {catalog_id} did not derive a flag")
        artifact = (stage_dir / fields["File(path)"]).resolve()
        if not artifact.is_relative_to(stage_dir):
            raise ValueError(f"Unexpected artifact location for {catalog_id}")
        body = artifact.read_bytes()
        checksum = hashlib.sha256(body).hexdigest()
        if checksum != fields["Checksum(sha256)"]:
            raise ValueError(f"Generated artifact checksum mismatch for {catalog_id}")
        if variant == "archive_zip_case_notes":
            with zipfile.ZipFile(artifact) as archive:
                flag_carrier = archive.read("case/evidence/recovery-note.txt")
        else:
            flag_carrier = body
        if flag.encode() not in flag_carrier:
            raise ValueError(f"Generated artifact from {catalog_id} did not contain its reported flag")
        stages.append({"id": catalog_id, "name": manifest["name"], "flag": flag, "artifact": artifact,
                       "sha256": checksum, "source_sha256": hashlib.sha256((source_dir / "generator.py").read_bytes()).hexdigest(),
                       "pack_id": pack["pack_id"], "variant": variant, "runtime_id": runtime_id})
    if stages[0]["flag"] == stages[1]["flag"]:
        raise ValueError("The two generators emitted the same flag")
    return stages
