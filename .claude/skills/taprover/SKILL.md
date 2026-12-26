---
name: taprover
description: "TAprover — independent, deterministic verifier of threat-model claims against ATT&CK STIX. Slice 1: technique_grounding + tactic_correctness. Emits a ProofAttestation (VERIFIED/UNVERIFIABLE/REFUTED per claim). Exit 1 on any REFUTED. Entry 249."
allowed-tools: Bash(python3:*)
---

# taprover

Proves correctness, where `tmbench-check` scores quality. Reads only the TM JSON and the ATT&CK STIX bundle;
imports nothing from `chatbot/` (independence invariant). No LLM, no network.

```bash
cd "$(git rev-parse --show-toplevel)"
python3 .claude/skills/taprover/scripts/taprover.py --prove <tm.json>        # threatmodel/0.1 or ta-export/1.0
python3 .claude/skills/taprover/scripts/taprover.py --prove-dir docs/tmbench/results/ --summary
python3 .claude/skills/taprover/scripts/taprover.py --prove <tm.json> --refuted-only --out att.json
```

- Scope follows spec §2: Enterprise (STIX), ICS (STIX `chatbot/data/ics-attack.json`), ATLAS (YAML `chatbot/data/atlas/`). A technique ID that exists in none of them is REFUTED; `--lenient` makes it UNVERIFIABLE.
- A domain whose catalog file is missing makes its IDs UNVERIFIABLE (`catalog_not_loaded`), never REFUTED. ICS is not identified by ID shape: ATT&CK is moving ICS techniques into `T1xxx` (e.g. `T0855` -> `T1692.001`), so a bare T-ID is only refuted when both Enterprise and ICS are loaded.
- Revoked/deprecated IDs are REFUTED and the evidence names the replacement ID when ATT&CK records one.
- Tactics are checked against the technique's own domain. Old ATLAS "ML ..." tactic names are accepted as the renamed "AI ..." tactics.
- Fetch ICS: `curl -o chatbot/data/ics-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json` (gitignored like the Enterprise bundle).
- An empty `technique_id` is UNVERIFIABLE (`reason: no_claim`), not REFUTED: an unmade claim cannot be false. `tmbench-check` scores the absence.
- Every claim carries a machine-readable `reason`.
- ta-export carries no tactic, so only `technique_grounding` runs there; tactic claims come from threatmodel/0.1.
- Attestation carries `run_id`, `arch`, `model_id`, `routing_mode` and input/evidence hashes so k-run pass^k aggregation can be layered on later.

Logic checks (Entry 262): `agentic_trigger_parity` (declared agentic/AI architecture must cite a verified ATLAS technique; REFUTED if not), `coverage` (every path cites a technique, all in the architecture-level list), `mitigation_validity` / `mitigation_coverage` (MITRE M-IDs exist and are current; addressed techniques are in the model).
Repeated runs: `--aggregate` groups attestations by architecture and prints pass@k (any run passes) and pass^k (all runs pass). A run passes when it has no REFUTED claim. Use pass^k for CI gates and public claims.
`cvss_validity` (Entries 289, 293): CVSS 3.1 and 4.0 scores computed from each finding's vector (4.0 ported from FIRST's calculator, table in `policies/frameworks/cvss_v4_lookup.json`); same tier VERIFIED, rated below the vector (any distance) or one tier above: VERIFIED when `severity_rationale` says residual or adjusted (`adjustment_stated`), else UNVERIFIABLE (`tier_adjusted`), two or more tiers above the vector REFUTED, malformed REFUTED, AIVSS or missing UNVERIFIABLE.
`control_existence` (Entry 290): NIST CSF and CIS Control IDs checked against ID-only catalogs in `policies/frameworks/` (rebuild with `scripts/build_frameworks.py <csf.xlsx> <cis.json>`). A CSF 1.1 ID that 2.0 withdrew is UNVERIFIABLE (`withdrawn_in_2_0`, successor named), an ID in neither is REFUTED. CCM and CIS Benchmarks are not checked. `--frameworks DIR` overrides the location.

## Doc claims (Entry 266)
TAprover also checks a document's claim about pipeline stage order, e.g. that the Bouncer halts the pipeline ahead of every model call. The pipeline side only exports data; the verifier never imports it.
```bash
PYTHONPATH=. .venv/bin/python scripts/validation/export_stage_manifest.py report/stage_manifest.json
python3 .claude/skills/taprover/scripts/taprover.py --prove-docs report/stage_manifest.json \
  --docs README.md docs/ARCHITECTURE.md docs/HARNESS.md chatbot/harness/controller.py chatbot/harness/stages.py
```
REFUTED if any stage runs ahead of the Bouncer (every earlier stage counts as able to spend). UNVERIFIABLE if the manifest has no Bouncer. Output reports `checked=N`; `checked=0` means no claim was found, not that the docs are proven. Limits: it matches the exact phrase ("before any" + "LLM") near a Bouncer or governance-gate mention, so a differently worded claim is invisible, and a document that quotes the phrase to discuss it is flagged. Write about the claim without repeating the phrase.

## Report-vs-record checks (V-3, Entry 348)
Does what a saved report says match what happened? Six checks over report folders: blank verdicts, a blank critic counted in the combined review, the model named, counts stated about `after.mmd` (recounted), empty sections, components that are on no attack path and not listed. Warn-only, edits nothing, no model; a check that cannot run says NOT_ASSESSED.
```bash
python3 .claude/skills/taprover/scripts/report_checks.py report --out report/_report_checks.json
```
Limits: it does not catch plausible but wrong judgement or unlisted threats. `model_named` compares two records written by the same pipeline, so a PASS there is weak.

## Catalog drift (Entry 261)
The pipeline is pinned to `chatbot/data/enterprise-attack.json`; the latest ATT&CK bundle lives in `chatbot/data/attack_latest/` (gitignored). To prove against latest and separate catalog age from model error:
```bash
python3 .claude/skills/taprover/scripts/taprover.py --prove-dir docs/tmbench/corpus \
  --stix chatbot/data/attack_latest/enterprise-attack.json --ics chatbot/data/attack_latest/ics-attack.json \
  --baseline-stix chatbot/data/enterprise-attack.json --summary
```
Claims the pinned catalog accepts but latest refutes are `DRIFT`; they do not fail the exit code.

## Advice loop (Entry 291): findings are inputs to action, not labels

```bash
python3 .claude/skills/taprover/scripts/advise.py                 # observe + diagnose: ranked actions with a lever
python3 .claude/skills/taprover/scripts/advise.py --apply         # dry run of the mechanical fixes
python3 .claude/skills/taprover/scripts/advise.py --apply --yes   # write, re-prove, print the before/after delta
```

Levers: `data` (reference corpus: mechanical retag allowed), `spec` (the spec's examples teach it, so data alone recurs), `record` (model output under `docs/tmbench/results/`: never edited, fix the spec or prompt instead), `decision` (needs a human call and an ADR; a stub is printed, not written).
Mechanical = an unambiguous successor retag, or a lossless version pin (`NIST CSF 1.1 PR.AC-3`) when a withdrawn control split into several. Anything that needs judgment is an ADR or REVIEW item. After `--yes`, check `tmbench-check` scores are unchanged before committing.
