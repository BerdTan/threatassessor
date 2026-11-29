# TMbench Spec Changelog

## v0.2.0 — 2026-11-29

_Observed effect (Entry 297): in single paid runs on four models, withdrawn CSF 1.1 IDs fell to 0 in all, CVSS 4.0 vectors appeared (2 to 66 per model), and findings missing the residual/adjusted word fell from 4-28 to 0-5 per model._

Adds one requirement and changes what examples and preferences the spec states. The TATB scorer is unchanged, so all existing scores remain valid and leaderboard entries from v0.1.x stay comparable. The version header read 0.1.0 until now; the v0.1.1 edits had not been reflected in it.

### §1.5 Risk Assessment — severity rationale rule (new requirement)
- **Before:** `severity_rationale` was "one sentence explaining the rating"; nothing said what to do when the rating differs from the vector's score.
- **After:** when `severity` differs from the base score of the vector, the sentence MUST say whether the rating is *residual* (after controls) or *adjusted* (for context). A rating two or more tiers above what the vector supports is an error.
- **Rationale:** a label that differs from its score with no stated reason cannot be told from a mistake. Found while running the TAprover score check on the reference corpus (19 findings, Entry 295).
- **Score impact:** none on TATB. Checked by TAprover (`cvss_validity`), not by the scorer.

### §1.5 Risk Assessment — CVSS 4.0 preferred, 3.1 accepted, tiers stated
- **After:** CVSS 4.0 is preferred for traditional systems and 3.1 is also accepted; the tier bands are written out. Scores are checked against FIRST's reference calculators (Entry 293).

### §1.4 Mitigations — control example and version rule
- **Before:** the sample control was a withdrawn NIST CSF 1.1 ID; model runs copied it 26 times (Entry 292).
- **After:** the example is CSF 2.0 `PR.AA-05` and a CSA ART subsection (`4.1.6`, the guide numbers 4.1 to 4.12 and their subsections only); the framework version should be stated; a withdrawn CSF 1.1 ID must say `1.1`; controls that depend on each other are listed separately.
- **Score impact:** none.

### §8 Relationship to Other Standards
- CVSS 4.0 listed as preferred, CVSS 3.1 as also accepted.

### Skill copy re-synced
- `.claude/skills/threat-model/spec/threatmodel.md` was missing the v0.1.1 changes (optional `control_id`, agentic trigger list, agentic worked example). It is now identical to `docs/tmbench/threatmodel.md`.

---

## v0.1.1 — 2026-11-08

Clarification patches only. No scoring logic changes; all existing scores remain valid.

### §1.4 Mitigations — `control_id` made optional
- **Before:** `control_id` listed as required with no fallback.
- **After:** `control_id` is optional when no standard control ID applies. `control_name` alone is sufficient in that case.
- **Rationale:** Tools using free-text mitigation names were flagged as gaps despite providing valid, meaningful mitigations. The intent of the field is control traceability, not mandatory framework citation.
- **Score impact:** None. The completeness bonus was already absorbing this correctly; removing the false positive reduces noise in `--spec-review` output (19 gap instances removed across 73 scored runs).

### §1.6 Governance Signals — agentic trigger definition tightened
- **Before:** "architectures with autonomous agents, LLM-driven components, or tool-calling pipelines" — no explicit component role list.
- **After:** Explicit trigger role list added: `agent`, `llm`, `tool_caller`, `ai`, `ml`, `language_model`, `orchestrator`. The `is_agentic: true` flag in `architecture_summary` also triggers the requirement.
- **Rationale:** External submitters could not reliably determine which of their architectures triggered the agentic governance block. The scorer was already using the role list internally; the spec now matches it.
- **Score impact:** None. Scorer behaviour unchanged.

### §1.6 Governance Signals — agentic field worked example added
- **Before:** `agent_autonomy_level`, `blast_radius`, `human_oversight_points`, `model_provenance` defined with brief descriptions only.
- **After:** Explicit value guidance for each field plus a JSON worked example for an agent fleet architecture.
- **Rationale:** Spec review showed 4 instances per field of these being absent in external tool submissions. Without worked examples, submitters have insufficient guidance on what constitutes a valid value (e.g. `blast_radius: "data"` vs a specific description of scope).
- **Score impact:** None for existing submissions. Future submitters with this guidance will score higher on the agentic bonus.

---

## v0.1.0 — 2026-11-01

Initial release. 10 reference architectures across 4 tiers (T1–T4). TATB rubric, max 13 with ATLAS bonus. Leaderboard at `docs/tmbench/results/`.
