# ARCHITECTURE

**Version:** 1.4  
**Date:** 2026-12-12  
**Status:** Active — reflects Harness v2 + TA-SIP + TA Brain + TAgym + Engine Items 1–17 + Jev 8-point integration + Managed Agent Fleet + TA Perspective + OpenShell supervisor model + fleet tool registry (Entries 228–230)

---

## Purpose

ThreatAssessor turns an architecture diagram (or a whole repository) into an actionable threat model. It parses structure, maps MITRE ATT&CK techniques, applies five expert-review critics, scores the output against four quality rubrics, fires 78 SOC detection rules, and exports a signed assessment bundle — all through a single REST call, an MCP tool, or a CLI command.

The system is designed around one invariant: **every analysis path converges on the same Harness gate before any result leaves the system**. The path may be fast (brain pattern match) or full (multi-model MoE critics), but the governance check, AIVSS scoring, and ta-export bundle are non-negotiable steps on all paths.

---

## Layer Overview

| Layer | Package / Dir | Role |
|---|---|---|
| **Input** | `.mmd` files, git URLs, uploaded TF/CF/OAI/Prose | Raw material |
| **Adapters** | `chatbot/adapters/` | Format → `ArchitectureGraph` (nodes, edges, fidelity_detail) |
| **TA Brain** | `chatbot/modules/ta_brain_*.py` | 197-instance KG; TACO query; routing signals |
| **Smart Router** | `chatbot/harness/smart_router.py` | `select_mode()` → brain_fast / api_only / full_moe |
| **Analysis Pipeline** | `chatbot/modules/ground_truth_generator.py` + `moe_orchestrator` | Deterministic threat mapping + LLM expert review → 16 report files |
| **Harness v2** | `chatbot/harness/` | Stage sequencing, governance gate, 78 DETECT rules, EventBroker |
| **Spend Gate** | `chatbot/harness/spend_gate.py`, `spend_ledger.py`, `chatbot/api/dependencies.py` | One fail-closed gate on the 18 REST spend routes (`SPEND_ROUTES`). Verdict on a ladder `allow < steer < throttle < block < kill` (`steer` not yet produced). Reads the kill switch, `blocked_architectures` and per-caller soft limits from `policies/agent_governance.yaml`; an unreadable policy blocks. HTTP 503 kill, 403 block, 429 throttle |
| **Decision record** | `chatbot/harness/decision_record.py` | One jsonl line per Spend Gate verdict in `logs/decisions.jsonl` (Entry 304): non-allow always recorded, allow counted; spill file and operator-only breakglass; `replay()` re-derives a verdict from policy hash and stored inputs |
| **TAprover** | `.claude/skills/taprover/` | Independent deterministic verifier of threat-model claims: VERIFIED / UNVERIFIABLE / REFUTED per claim (technique IDs, CVSS 3.1 and 4.0 vectors, control IDs, coverage) |
| **Export** | `chatbot/modules/ta_exporter.py`, `chatbot/schemas/ta_export_v1.json` | `ta-export/1.0` bundle (gate + OTM + OCSF + TATB + provenance) |
| **REST API** | `chatbot/api/routes/` | FastAPI surface: SSE streams, async job layer, admin (112 route paths) |
| **MCP Server** | `mcp_server/` | 18 tools via stdio — for Claude Desktop and coding agents |
| **TAclaw** | `taclaw/`, `chatbot/api/routes/taclaw.py` | Autonomous repo assessment: crawl → adapt → merge → harness → export |
| **TAgym** | `chatbot/api/routes/gym.py`, `taclaw/cli.py` | Instrument gym flywheel: continuous TAclaw loop → Brier snapshot per iteration → calibration signal; `ta gym start/status/stop` CLI |
| **Managed Agent Fleet** | `chatbot/agents/managed/` | `ManagedAgent` base (OpenShell-inspired supervisor: `allowed_tools`/`allowed_endpoints` contract, supervisor relay in `_execute_tool()`, circuit breaker ≥3 violations→frozen, `RunCredentials` per-run scoping, `confirm_isolation()` fail-closed pre-flight) + `ManagedToolRegistry` (fleet catalog: `ToolRegistration` with `risk_tier`/`permitted_agents`/`csa_art`; `get_fleet_posture()` → CLEAN/WARN/ELEVATED/VIOLATION; GET `/api/v1/agents/fleet-posture` + `/agents/tools`) + `ManagedAgentRegistry` + `TAclawInvestigationAgent` (5 `read_only` tools, explicit `permitted_agents`) |
| **TA Perspective** | `chatbot/api/routes/perspective.py` | Live red/blue kill-chain simulation from STIX campaign data; `GroupCampaignMatcher` + `DirectorCaster` + `PerspectiveRunner`; per-technique attacker/defender framing; D3 canvas with pause/resume |
| **MCP Connector** | `mcp_connector/` | Typed SDK (`TAExportBundle`, `enrich_finding()`) for downstream integrations |
| **Dashboard** | `chatbot/api/static/` | 7-tab browser UI |
| **Policies** | `policies/` | Runtime governance config: DETECT rules, agent governance, model routing |

---

## System Diagram

```mermaid
flowchart TD
    subgraph INGEST["Ingest"]
        I1[".mmd diagram"]
        I2["Repo / IaC\ngit URL · dir"]
        I3["File upload\nTF · CF · OAI · Prose"]
    end

    subgraph ADAPTERS["Adapter Layer  chatbot/adapters/"]
        A1["Terraform · CloudFormation\nOpenAPI · Prose · Mermaid"]
        A2["RepoCrawler\nMAX_FILES=200  dedup 0.85"]
        AG["ArchitectureGraph\nnodes + edges + fidelity_detail\nsource_trust"]
        I2 --> A2 --> AG
        I3 --> A1 --> AG
        I1 --> AG
    end

    subgraph BRAIN["TA Brain  chatbot/modules/ta_brain_*.py"]
        B1["197-instance KG\n6 patterns"]
        B2["TACO query surface\ninfer · gaps · patterns"]
        SR["smart_router.py\nbrain_fast · api_only · full_moe"]
        B1 --> B2 --> SR
    end

    subgraph HARNESS["Harness v2  chatbot/harness/"]
        HC["controller.py\nThreatAssessorHarness"]
        HS["Stages\nAnalysis → Report → Quality\n→ Bouncer → PolicyBroker\n→ AIVSS · Critics · SM"]
        SG["spend_gate.py\nfail-closed verdict\nallow · throttle · block · kill"]
        HG["governance.py\n9 injection + 3 evasion checks"]
        HE["EventBroker\nSIEM · Langfuse · Webhook"]
        HD["rule_evaluator.py\n74 SOC DETECT rules"]
        DR["decision_record.py\none line per gate verdict\nlogs/decisions.jsonl · replay"]
        HC --> HS --> HG
        SG -.->|every verdict| DR
        HS -.->|side-effects| HE & HD
    end

    subgraph PIPELINE["Analysis Pipeline  chatbot/modules/"]
        P1["ground_truth_generator.py\ndeterministic  no LLM"]
        P2["MoE Critics × 5\n+ ScrumMaster"]
        P3["16 report files\nground_truth.json · 07/08/09/10..."]
        P4["ta_exporter.py\nta-export/1.0\ngate · OTM · OCSF · TATB"]
        P1 --> P2 --> P3 --> P4
    end

    subgraph SURFACES["External Surfaces"]
        E1["REST API\nchatbot/api/routes/\n72 paths  FastAPI"]
        E2["MCP Server\nmcp_server/\n18 tools  stdio"]
        E3["TAclaw\ntaclaw/ + routes/taclaw.py\nta analyze · ta gate · ta export"]
        E4["MCP Connector\nmcp_connector/\nTAExportBundle SDK"]
        E5["Dashboard\nchatbot/api/static/\n7 tabs"]
        E6["CI/CD\nGitHub Actions ta-review.yml\nta gate exits 1 on BLOCK"]
    end

    subgraph AGENTS["Managed Agent Fleet  chatbot/agents/managed/"]
        MA1["ManagedAgent base\n4 hardening layers\ncontext sanitize · tool cap · output scan · token budget"]
        MA2["ManagedAgentRegistry"]
        MA3["TAclawInvestigationAgent\nBLOCK-triggered · 5 tools\n4–7 tool calls · 8–14k tokens/run"]
        MA1 --> MA2 --> MA3
    end

    subgraph CHECKS["Verification and Benchmark"]
        TP["TAprover  .claude/skills/taprover/\nVERIFIED · UNVERIFIABLE · REFUTED\nATT&CK · CVSS 3.1/4.0 · CSF · 800-53 · CIS · CCM · ART\nimports nothing from chatbot/"]
        TB["TMbench  docs/tmbench/\nspec 0.2.0 · 10 architectures · TATB max 13"]
        TE["TMeval\noutside-in · inside-out · spend-gate\nCI exit 0/1"]
        TP -->|checks claims in| TB
    end
    TE -.->|tests| SG
    TE -.->|tests| HS
    P3 -.->|claims| TP

    PERSP["TA Perspective  routes/perspective.py\nGroupCampaignMatcher · DirectorCaster · PerspectiveRunner\nSTIX → red/blue kill-chain  D3 canvas"]

    JEV["Jev  typesafe.ai  (opt-in: JEV_ENABLED)\nSystem 1 gate\nnoul · choice · circuit breaker"]

    E1 -->|every spend route| SG
    SG -.->|policy + caller ledger| HC
    AG --> HARNESS
    SR -->|routing decision| HC
    HARNESS --> PIPELINE
    PIPELINE --> E1
    E1 --> E2 & E3 & E4 & E5 & E6
    E1 --> AGENTS
    E1 --> PERSP

    JEV -.->|❶ noul  governance pre-flight| HG
    JEV -.->|❷ choice  adapter fallback| AG
    JEV -.->|❸ choice  cold-start routing| SR
    JEV -.->|❹ noul  critic pre-screen| HS
    JEV -.->|❺ noul  TATB quality label| B1
    JEV -.->|❻ noul  MCP per-action gate| E2
    JEV -.->|❼ noul  technique applicability| P1
    JEV -.->|❽ noul  CISO posture signal| P4
```

---

## Three Execution Paths

All three paths share the same Harness gate (Bouncer) and ta-export output. See [HARNESS.md](HARNESS.md) for the full stage sequence per path.

| Path | Trigger | LLM calls | When |
|---|---|---|---|
| `brain_fast` | `select_mode()` → brain match, D5 ≥ 0.85 | 0 | Arch previously boxed; delta ≥ −0.15; high recall |
| `api_only` | Default when no brain match | 1 (Analysis) | New arch or below D5 gate |
| `full_moe` | AIVSS ≥ 7.0 or agentic arch | 6+ (Analysis + 5 critics + SM) | High-risk or first-run agentic |

**brain_fast path note:** `_brain_fast_stream()` in `streaming.py` calls `query_brain(infer)` and bypasses the harness entirely. The SSE complete payload carries `brain_quality` (Brier scores). TATB MoE sub-metrics fall back to neutral 50%. A `brier_combined ≥ 0.3` should trigger a full pipeline re-run.

---

## Jev — System 1 semantic gate

**Module:** `chatbot/modules/jev_client.py` — `get_jev_client()` returns a session singleton with a circuit breaker (3 consecutive failures → open; all calls return `{}` silently).

**Endpoint:** `POST /v1/systemone` at typesafe.ai. Payload: `{"model":"jev-latest","state":{...},"questions":{...}}`.

**Three question types:**

| Type | Input | Output | Use in TA |
|---|---|---|---|
| `noul` | `instructions` string | `.noul` float 0–1 (semantic yes probability) | Governance, PolicyBroker, TATB labeller |
| `choice` | `criteria` dict `{key: description}` | `.choice` string + `.confidence` + `.probabilities` | Smart router cold-start, adapter fallback |
| `score` | `criteria` list of strings | `.score` float | Not used — returns 0.500 (prior only) for bare technique identifiers |

**Eight integration points (all non-fatal — every caller falls back silently if Jev returns `{}`):**

| # | Point | File | Type | Threshold |
|---|---|---|---|---|
| ❶ | Governance pre-flight | `chatbot/harness/governance.py` | noul | 0.85 to flag |
| ❷ | Adapter registry fallback | `chatbot/adapters/registry.py` | choice | 0.80 to use |
| ❸ | Smart router cold-start | `chatbot/harness/smart_router.py` | choice | 0.85 to override yaml default |
| ❹ | PolicyBroker critic pre-screen | `chatbot/harness/policy_broker.py` | noul | 0.15 to skip critic |
| ❺ | TATB quality labeller | `chatbot/modules/ta_brain_jev_labeller.py` | noul | Brier-validated |
| ❻ | MCP per-action gate (Layer 2) | `mcp_server/server.py` | noul | after behavioural gate |
| ❼ | Technique applicability filter | `chatbot/modules/ground_truth_generator.py` | noul | 0.25 threshold, cap 15 q/call, fail-open |
| ❽ | CISO posture signal at export | `chatbot/modules/ta_exporter.py` | noul | consistent = noul ≥ 0.50; `posture_signal` key in bundle |

**Enable/disable:** Jev is opt-in (Entry 283): it runs only when `JEV_ENABLED=1` and `JEV_API_KEY` are both set; otherwise all eight points are off; pipeline behaviour reverts to pre-Jev logic at each point. See `check-jev` skill for the 6-check benchmark.

---

## Key Design Invariants

These hold across all execution paths and all callers (REST, MCP, TAclaw, CLI):

1. **Adapters always produce `ArchitectureGraph`** — every input format normalises to the same node/edge/fidelity structure before anything downstream runs.

2. **Harness always gates** — `BouncerStage` (`required=True`) raises `BlockedPipelineError` on kill-switch or exploitation block. It runs after Analysis, Report and Quality, so it halts the pipeline before the critics, ScrumMaster and AIVSS stages, not before every stage. No result exits the gate without passing all 5 Bouncer checks.

2b. **Spend is gated at the front door** — every REST route that can spend LLM tokens carries the Spend Gate, which refuses a request before any work starts. Tests assert each of the 18 routes has it and that no LLM-calling route is missing from the list. Verified for REST only; the MCP and CLI entry points are not yet confirmed to pass the same gate. Per-caller limits are soft: `caller_id` is self-asserted.

3. **`ta-export/1.0` is the canonical output** — the standardised bundle (`ta_export.json`) is the authoritative result for all callers. MCP tools, TAclaw, and CI gates all read from this schema.

4. **Smart routing decides before harness runs** — `select_mode(arch_name)` is called once, before the harness counter loop. The routing decision is stamped to the result; callers can inspect `routing_mode` in the export.

5. **Governance signals flow through** — `GovernanceSignals` are computed from the analysis output and stamped to `ta_export.json.provenance`. Every DETECT rule fires against this substrate, not re-computed on read.

6. **Policies are the runtime control plane** — no routing logic or governance threshold is hardcoded. `policies/model_routing.yaml`, `policies/agent_governance.yaml`, and `policies/soc_detection_rules.yaml` are the single source of truth for all runtime decisions.

7. **Agent supervisor enforces fleet-wide capability contracts** — every `ManagedAgent` subclass declares `allowed_tools` and `allowed_endpoints` before the LLM loop starts; `confirm_isolation()` fail-closes if those declarations are absent or the governance yaml is unreadable. The supervisor relay enforces the per-agent allowlist and the fleet `ManagedToolRegistry` as two independent layers in `_execute_tool()`. Three violations freeze the agent. Fleet posture is always queryable at `GET /api/v1/agents/fleet-posture` without requiring an active agent run.

---

## Component Relationships

For detailed data-flow diagrams, see the codemap graphs committed at `.claude/graphs/`:

| Graph | What it shows |
|---|---|
| `master.mmd` | Cross-domain system map (6 domains + test counts) |
| `pipeline.mmd` | `ground_truth_generator` → MoE critics → 16 report files |
| `harness.mmd` | Stage sequence + governance + EventBroker + sinks |
| `dashboard-tabs.mmd` | JS function ↔ API route ↔ Python module mapping |
| `workspace+brain.mmd` | TACO / Brain / Workspace sub-system |

**Note:** codemap graphs were last generated 2026-07-18. Re-run `/codemap` to refresh after significant structural changes.

---

## Related Design Docs

| Doc | Focus |
|---|---|
| [HARNESS.md](HARNESS.md) | Harness v2 stage order, routing paths, Engine Items 6–10, planned 11–16 |
| [TATB.md](TATB.md) | TATB benchmark rubric — four scoring dimensions + brain_fast coverage notes |
| [TACLAW.md](TACLAW.md) | TAclaw hardening plan — export completeness, smart routing, agent passport, test suite MVP |
| [DECISIONS.md](DECISIONS.md) | Architectural decision log — read at session start |
