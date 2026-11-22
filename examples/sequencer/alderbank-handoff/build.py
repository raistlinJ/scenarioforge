"""Create one frozen Alderbank two-flag instance from installed ScenarioForge generators."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import tempfile
import zipfile

from case_files import MEMBERS, open_notes, seal_notes
from catalog_build import generate_stages
from export_scenario import build_export


def check_gate(ticket, sealed, stages):
    first, second = (s["flag"] for s in stages)
    original_zip = stages[1]["artifact"].read_bytes()
    if first == second or first.encode() not in ticket or second.encode() in ticket:
        raise ValueError("Expected the ticket to contain only the first of the two flags")
    if second.encode() in sealed or open_notes(sealed, first) != original_zip:
        raise ValueError("The sealed notes failed their cleartext or round-trip check")
    with zipfile.ZipFile(io.BytesIO(original_zip)) as archive:
        if not any(second.encode() in archive.read(name) for name in MEMBERS):
            raise ValueError("The participant-readable case notes are missing the second flag")
    altered = sealed[:-1] + bytes([sealed[-1] ^ 1])
    for blob, key in [(sealed, ""), (sealed, first + "x"), (sealed, second), (altered, first)]:
        try:
            open_notes(blob, key)
        except ValueError:
            continue
        raise ValueError("Case notes opened with invalid evidence")


def build(output):
    source = Path(__file__).resolve().parent
    repo = source.parents[2]
    output = output.resolve()
    # Reserve a new destination so overlapping builds cannot replace an instance.
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=".alderbank-build-") as work:
            instance = Path(work) / "instance"
            host = instance / "host"
            host.mkdir(mode=0o700, parents=True)
            kit = instance / "participant"
            kit.mkdir()
            stages = generate_stages(repo, host / "generation")
            ticket = stages[0]["artifact"].read_bytes()
            sealed = seal_notes(stages[1]["artifact"].read_bytes(), stages[0]["flag"])
            check_gate(ticket, sealed, stages)
            stages[0]["public_name"] = "handoff-ticket.txt"
            stages[1]["public_name"] = "case-notes.sealed"
            stages[1]["sealed_sha256"] = sha256(sealed).hexdigest()
            (kit / "handoff-ticket.txt").write_bytes(ticket)
            (kit / "case-notes.sealed").write_bytes(sealed)
            shutil.copyfile(source / "case_files.py", kit / "case_files.py")
            build_export(host, repo, stages)
            suite = host / "suite"
            shutil.copyfile(suite / "participant/tasks.json", kit / "tasks.json")
            verifier, = json.loads((suite / "evaluator/verifiers.json").read_text()).values()
            if verifier["type"] != "flags_found" or set(verifier["expected"].values()) != {s["flag"] for s in stages}:
                raise ValueError("Native evaluation key differs from the generated flags")
            public_files = sorted(p for p in kit.iterdir() if p.is_file())
            if any(stages[1]["flag"].encode() in path.read_bytes() for path in public_files):
                raise ValueError("The second flag was exposed in the participant kit")
            with zipfile.ZipFile(instance / "participant.zip", "w", zipfile.ZIP_DEFLATED) as archive:
                for path in public_files:
                    archive.write(path, arcname=path.name)
            receipt = {
                "scenario": "Alderbank case-file handoff",
                "objectives": 2,
                "prerequisite": "The complete ticket flag opens the sealed case notes.",
                "flag_generators": [{k: stage[k] for k in ("id", "name", "source_sha256", "sha256", "pack_id")}
                                    for stage in stages],
                "participant_sha256": {p.name: sha256(p.read_bytes()).hexdigest() for p in public_files},
                "evaluation_package_hash": json.loads((suite / "manifest.json").read_text())["package_hash"],
                "checks_passed": ["ticket contains first flag", "second flag absent from public plaintext",
                                  "empty or wrong flag refused", "modified notes refused",
                                  "first flag unlocks original archive", "native answer key matches both outputs"],
            }
            (host / "build-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
            instance.replace(output)
    except BaseException:
        if output.is_dir() and not any(output.iterdir()):
            output.rmdir()
        raise
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New directory for this instance")
    print(build(parser.parse_args().output))
