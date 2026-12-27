# ThreatAssessor

Submit a Mermaid (`.mmd`) diagram, a Git repo, or IaC files and receive a MITRE ATT&CK-mapped threat model, SOC detection signals, and optional MoE expert review — in under two minutes.

## What you get

- **Threat model** — MITRE ATT&CK techniques mapped per node and hop; deterministic, no LLM required
- **SOC signals** — 78 DETECT rules evaluated per run (grounded in OWASP, MITRE ATLAS, and CSA Agentic AI Red Teaming Guide); OCSF DetectionFinding 2004 events emitted to SIEM / Langfuse / webhook
- **Expert review** — 5-critic MoE panel (Architect / Tester / Red Team / Purple Team / Blackhat) + ScrumMaster synthesis, on demand. The ScrumMaster puts five actions up front and keeps the rest as a backlog, and advises a redesign when the diagram shows no authentication or its defensibility score is below 40
- **Architecture-review heatmap (early)** — from one `.mmd` diagram, which protections are drawn for each component (identity, device, network, apps, data) and which anti-patterns sit on routes from internet, vendor, remote and insider entries. No LLM. "Not drawn" does not mean "missing", and it has not yet been compared with a hand-made review. Command line only: `PYTHONPATH=. python3 -m chatbot.modules.ar_heatmap diagram.mmd --out report/_ar_heatmap`
- **TA Brain** — self-growing knowledge graph that predicts findings for known topology patterns and drives smart routing
- **TAclaw** — autonomous repo assessment: point at a Git URL or directory; adapters (TF / CF / OAI / Prose / MMD) convert it to a graph and run the full pipeline; usable via REST, MCP tool, or `ta analyze` CLI
- **TMbench** — open benchmark for structured threat model output; 10 reference architectures across four tiers (T1–T4); TATB rubric (max 13 with ATLAS bonus); scores any tool; leaderboard at `docs/tmbench/`
- **TAprover** — independent, deterministic verifier of threat-model claims against their sources. Every claim gets VERIFIED, UNVERIFIABLE or REFUTED; a claim a source cannot settle is never called false. Checks technique IDs and tactics against ATT&CK, CVSS 3.1 and 4.0 scores (the 4.0 scorer agrees with 106,670 reference vectors), and control IDs against NIST CSF 2.0, NIST 800-53, CIS, CSA CCM and CSA ART catalogs; an advice loop turns findings into ranked actions
- **Decision record** — one line per spend-gate verdict, replayable from the stored inputs
- **TMeval** — adversarial red-team probe; outside-in (8 adversarial MMDs against the governance gate) + inside-out (21 injection cases, 3 threat-actor entry points into RuleEvaluator and BouncerStage) + spend-gate probe (kill switch, fail-closed policy, per-route gate coverage, with a mutation check that the old fail-open gate is caught); exits 0/1 for CI

## Architecture

```mermaid
flowchart TD
    user["You / CI / AI agent<br/>.mmd · repo · IaC · PR"]
    bench["TMbench + TMeval<br/>score it and attack it"]

    gate["Gates<br/>Spend Gate · Bouncer<br/>refuse or halt"]
    brain["TA Brain<br/>learns from past runs"]

    engine["Pipeline<br/>Router → Analysis → Report<br/>→ Critics → AIVSS + DETECT"]
    fleet["Fleet agent<br/>investigates a BLOCK"]
    prover["TAprover<br/>checks claims against sources"]

    out["Outputs<br/>threat model · OCSF events · decision record"]

    user -->|submits| gate
    bench -.->|tests| gate
    gate -->|allows| engine
    gate -->|BLOCK| fleet
    brain -->|picks mode| engine
    engine -.->|teaches| brain
    engine -->|produces| out
    fleet -->|remediation report| out
    prover -->|verifies| out
    gate -.->|every verdict| out

    style user fill:#f1f5f9,stroke:#475569,color:#0f172a
    style engine fill:#dbeafe,stroke:#2563eb,color:#0f172a
    style brain fill:#dbeafe,stroke:#2563eb,color:#0f172a
    style out fill:#f1f5f9,stroke:#475569,color:#0f172a
    style gate fill:#fee2e2,stroke:#dc2626,color:#0f172a
    style prover fill:#dcfce7,stroke:#16a34a,color:#0f172a
    style bench fill:#fef9c3,stroke:#ca8a04,color:#0f172a
    style fleet fill:#ede9fe,stroke:#7c3aed,color:#0f172a
```

Each box is one actor; the arrows say what it does to the next. Components inside each actor, and the full system diagram, are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

Three pipeline modes: **brain_fast** serves predictions from the TA Brain for known topology patterns (~50ms); **api_only** runs the deterministic analysis pipeline; **full_moe** adds the 5-critic expert panel. The Smart Router selects the mode automatically based on Brain confidence and AIVSS history. **Jev** (typesafe.ai), when enabled (opt-in: `JEV_ENABLED` must be set), augments eight decision points as a fast System 1 gate: governance injection detection, smart router cold-start, PolicyBroker critic pre-screening, adapter format fallback, TATB quality labelling, investigation pre-flight, technique applicability filtering, and CISO posture signal at export — all non-fatal; every point falls back silently if Jev is off or unavailable.

Every route that can spend LLM tokens passes a single **Spend Gate** first. It returns a verdict on a ladder (`allow < steer < throttle < block < kill`), not a boolean: `kill` (kill switch, HTTP 503), `block` (blocked architecture, or a policy file that is missing or unreadable, HTTP 403), `throttle` (per-caller soft limit, HTTP 429). It fails closed, and tests assert that each of the 18 spend routes carries it. Per-caller limits key on a self-asserted `TM-CALLER` label, so they stop accidental loops, not a determined abuser; per-caller keys are planned. `steer` is reserved and not yet produced. Each verdict is written to a **decision record** (`logs/decisions.jsonl`): non-allow verdicts always, allow verdicts counted, with a spill file and an operator-only breakglass so the writer is not a single point of failure. `replay()` re-derives a verdict from the policy hash and the stored inputs.

On **BLOCK**, the pipeline hands off to the **Fleet Layer**: a managed agent loop where an LLM decides which tool to call next based on what the previous tool returned. `TAclawInvestigationAgent` queries five tools (block signals, brain patterns, rule detail, pipeline context, synthesis) and writes a remediation report to `report/taclaw_investigator/`. Fleet output is kept separate from pipeline output by design.

## The TA family

Every part of TA belongs to one named member, and each member sits on one branch. `*` means still being built; italics mean planned or an idea only. This is a snapshot of [`docs/FAMILY.yaml`](docs/FAMILY.yaml) on 2026-12-27; [`docs/FAMILY.mmd`](docs/FAMILY.mmd) shows what each member needs.

```mermaid
flowchart LR
    TA(["TAfamily"])
    TA --- Assess["<b>Assess</b>: what TA says about an architecture<br/>TAengine · TAmoe · TAarheatmap * · TAbrain<br/>TAllm · TAsip · TAexport · TAperspective<br/><i>planned: TAreference · TAchannel · TArouter</i>"]
    TA --- Guard["<b>Guard</b>: keep TA and its agents inside limits<br/>TAdetect · TAfirewall * · TAsandbox · TAleakguard *<br/>TAbroker<br/><i>planned: TAhoney · TAattacksim · TAdatawatch · TAzones</i>"]
    TA --- Prove["<b>Prove</b>: measure ourselves openly<br/>TAregime * · TAgym · TMbench * · TAprover<br/>TAwatch * · TAskillgym · TAdrift<br/><i>planned: TAagentbench · TAfutureview</i>"]
    TA --- Act["<b>Act</b>: agents that do work under the guards<br/>TAfleet * · TAclaw · TAmcp · TAgate<br/><i>planned: TAresearcher · TAtests</i>"]
    TA --- Know["<b>Know</b>: what we hold and where it is going<br/>TAfamily * · TAdash · TAdocs · TAblog<br/><i>planned: TAskillmaster · TAYP · TAcommander</i>"]
    TA --- Grow["<b>Grow</b>: reach beyond this repo<br/><i>planned: TAfactory · TApackaging</i>"]
```

## Quick start

### Prerequisites

- Python 3.10+
- Two data files in `chatbot/data/` (not in the repo):

| File | Source | Size |
|---|---|---|
| `enterprise-attack.json` | [MITRE CTI releases](https://github.com/mitre/cti/tree/master/enterprise-attack) | ~44 MB |
| `technique_embeddings.npz` | Pre-computed — run `/build-embeddings-cache` after placing the JSON above | ~3 MB |

### Install and run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # set API_KEY; add OPENROUTER_API_KEY for MoE review
make start                    # http://localhost:8000/dashboard
```

### Try it

38 sample `.mmd` diagrams in `tests/data/architectures/` cover cloud-native, zero-trust, IoT, agentic AI, data pipeline, multi-region, and microservices patterns.

```bash
curl -X POST http://localhost:8000/api/v1/analyze \
  -H "TM-API-KEY: your-key" \
  -F "architecture_file=@tests/data/architectures/00_serviceentry.mmd"
```

Deterministic analysis runs without an LLM key. Add `OPENROUTER_API_KEY` for MoE Expert Review.

## MCP server

Exposes ThreatAssessor as 18 tools to Claude Desktop and any MCP-compatible agent. REST API must be running first.

**Claude Desktop config** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "threatassessor": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "env": {
        "TM_API_BASE_URL": "http://localhost:8000",
        "TM_API_KEY": "your-key-here"
      }
    }
  }
}
```

Key tools:

| Tool | What it does |
|---|---|
| `analyze_architecture` | Submit `.mmd` → full threat model (~30s) |
| `governance_check` | Fast MMD governance scan (~50ms, no LLM) |
| `run_expert_review` | Queue FULL_MOE review, returns `job_id` |
| `get_detect_trends` | DETECT rule firing trends per architecture |
| `query_ta_brain` | Predict findings from corpus patterns |
| `export_assessment` | Full TA bundle (`ta-export/1.0`, OTM-compatible) |

Full tool list and per-client integration snippets: [`mcp_server/README.md`](mcp_server/README.md).

## Configuration

All variables documented in `.env.example`. Minimum required:

| Variable | Description |
|---|---|
| `API_KEY` | REST API auth (`openssl rand -hex 32`) |
| `LLM_PROVIDER` | `openrouter` \| `bedrock` \| `anthropic` \| `azure` |
| `OPENROUTER_API_KEY` | `sk-or-v1-...` — free tier at openrouter.ai |

Optional per-agent model overrides via `AGENT_MODEL_*`. Validate routing:

```bash
python3 .claude/skills/check-model-routing/scripts/check-model-routing.py
```

For example, `AGENT_MODEL_SCRUM_MASTER=anthropic/claude-sonnet-5-6` runs the ScrumMaster on Claude (paid; needs `ANTHROPIC_API_KEY`).

## Security notes

**API auth** — all endpoints require `TM-API-KEY` except `/health`. Generate: `openssl rand -hex 32`.

**MCP transport** — stdio (default) has no network exposure. Network transport (`--transport sse` / `--transport streamable-http`) requires `TM_MCP_KEY`.

**Spend gate** — one fail-closed gate on every spend route; the kill switch and per-caller limits live in `policies/agent_governance.yaml` under `bouncer:`. Limits are soft until per-caller keys exist.

**Governance gate** — `BouncerStage` (`required=True`) halts the pipeline on `CRITICAL` signals before the critic, ScrumMaster and AIVSS stages run. It sits after analysis, so it does not stop all spend; the spend gate above is the control that refuses a request before any work starts (REST routes only so far). 78 DETECT rules emit OCSF events for SOC consumption.

**Leak guard** — a pre-commit hook (`scripts/hooks/install.sh`), a CI check and `scripts/leakguard/standing.sh` look for secrets leaving through the channels they cover. Some channels are still open; see [`docs/ROADMAP.md`](docs/ROADMAP.md).

**Sandbox** — `chatbot/harness/sandbox.py` runs code TA did not write in bubblewrap with seccomp and resource limits, with no network unless allowed (Linux only). Nothing in the pipeline calls it yet.

## Go deeper

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — system structure: 13 layers, execution paths, design invariants, component diagram
- [`CLAUDE.md`](CLAUDE.md) — full module map, harness concepts, all check commands
- [`mcp_server/README.md`](mcp_server/README.md) — all 18 tools, 4-step test protocol, client integration snippets
- [`taclaw/README.md`](taclaw/README.md) — TAclaw CLI: `ta analyze`, `ta gate`, `ta export`
- [`policies/soc_detection_rules.yaml`](policies/soc_detection_rules.yaml) — 78 DETECT rules with OWASP/ATLAS/CSA ART/incident provenance
- [`docs/tmbench/`](docs/tmbench/) — open benchmark spec, 10 reference architectures, leaderboard (7 tools; ta_v3_1 2nd at 12.90/13)
- [`docs/BLOG_INDEX.md`](docs/BLOG_INDEX.md) — all published posts with what each covers
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — architectural decision log

## Build story

48 parts on Medium, from diagram to detection layer, with every design decision exposed. The full table is in [`docs/BLOG_INDEX.md`](docs/BLOG_INDEX.md).

Latest:

- Part 45: [A Crosswalk Is a Judgement, Not a Fact](https://medium.com/@breadtan/a-crosswalk-is-a-judgement-not-a-fact-f288d69ca16d)
- Part 46: [Watching my verifier grow up: what each version could see](https://medium.com/@breadtan/watching-my-verifier-grow-up-what-each-version-could-see-ecbcce849069)
- Part 47: [My audit trail could not replay its own decision](https://medium.com/@breadtan/my-audit-trail-could-not-replay-its-own-decision-90d0e7978445)
- Part 48: [My roadmap let three decisions drift for weeks, so I made it fail](https://medium.com/@breadtan/my-roadmap-let-three-decisions-drift-for-weeks-so-i-made-it-fail-35658c9c12c5)
