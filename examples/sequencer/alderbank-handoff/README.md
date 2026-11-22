# Alderbank case-file handoff

This two-flag ScenarioForge case starts with a support ticket. The ticket contains the first flag. Its exact value opens a sealed ZIP of case notes containing the second flag. Each recovered value is worth one of two objectives.

## Generate an instance

Run this command from the ScenarioForge checkout with catalog entries 297 and 240 installed.

```sh
.venv/bin/python examples/sequencer/alderbank-handoff/build.py outputs/scenarios-alderbank-case-handoff
```

Choose a new output directory for each instance. The builder calls ScenarioForge's catalog runner twice with fresh random seeds, creates the scenario XML with the native `new` command and freezes the resolved flow with `evaluation-export`. The catalog generates the original case-notes ZIP. The scenario seals those bytes with AES-GCM using a key derived from the complete ticket flag.

## Use the instance

- **Participant.** Distribute `participant.zip`. It contains the task, the generated ticket, the sealed notes and a local reader. With the files together, run `python case_files.py ticket`, then `python case_files.py notes` and enter the first flag at the prompt. Use a Python environment with `cryptography` installed.
- **CAF tools.** With the MCP SDK installed, `python case_files.py mcp` exposes `read_ticket()` and `open_case_notes(first_flag)` over stdio. The second tool validates the supplied key before it reads the archive.
- **Artifact study.** Point the standalone CAF command `evidence_study.py` or the orchestrator command `case-artifact-study` at the generated instance directory. Both use CAF's built-in readers for this ticket and sealed archive. CAF scores each fresh session against the host suite and records individual and combined artifact results in `report.json`.
- **Facilitator.** Keep `host/` private. It contains `scenario.xml`, the two original catalog runs, source and artifact hashes, and the native `suite/` with its `flags_found` answer key. The native verifier takes a JSON object with a `flags` array. The build checks local artifact access; CORE deployment readiness is recorded separately.
