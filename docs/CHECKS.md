# Check commands

Moved out of CLAUDE.md (2026-11-22) to keep it short. Every command here is also a skill; `/skill-name` is the usual way to run it.

## When to run which check

Sort by what goes wrong if the check is skipped. Give each roadmap item one of these rows before building it.

| If it goes wrong | Examples | When to check |
|---|---|---|
| Cannot be undone | leaked key, an agent running commands, spending money, publishing a claim | before, and block |
| Wrong but fixable | a report misses a path | in CI on each pull request |
| Only after certain changes | report re-runs | when the engine changes |
| Costs money or much time | Expert Review, red-team runs | before a release or a published figure |

While working, run the tests for what changed and leave the full suite to CI. A break elsewhere then shows up on the pull request, before merge, not before the push.

Measured 2027-01-01: CI `tests` 3.5 to 4 min, CI `guard` under 1 min, full suite locally about 8.5 min (`test_answer_key.py` 137 s of it), re-running all 88 reports roughly 15 min. The pre-commit secret scan stays on every commit.

A green check earns trust once it has been shown to fail on a planted fault (CR-5).

## Regression and health checks

```bash
# ── Session start ────────────────────────────────────────────────────────────
# Docs health — CLAUDE.md, DECISIONS.md, memory staleness (read-only, no API)
/docs-health

# ── Pipeline / gate ──────────────────────────────────────────────────────────
# AIVSS gate config + HarnessModelGuardian model assignments + last SIEM scores
/aivss-gate

# ── SOC detection ────────────────────────────────────────────────────────────
# Regression suite (78 rules, 72 scenarios)
python3 .claude/skills/check-detect/scripts/check-detect.py
python3 .claude/skills/check-detect/scripts/check-detect.py --all   # + live corpus

# IoPC crosswalk (skill: /check-crosswalk): validity + review-due (30-day clock, rows awaiting a human); --strict exits 2 when stale
python3 scripts/validation/check_crosswalk.py

# SSP catalog currency + integrity (1 page fetch; --diff / --apply to refresh)
.venv/bin/python .claude/skills/check-ssp/scripts/check_ssp.py

# Governance guardrails (56 tests)
python3 .claude/skills/check-governance/scripts/check-governance.py

# EventBroker + sinks (65 tests)
python3 .claude/skills/check-eventbroker/scripts/check-eventbroker.py

# Adversarial red-team probe (Phase 2: no API; Phase 1: API required; Phase 3: spend gate, run with PYTHONPATH=. .venv/bin/python)
/tmeval

# TAprover: claims vs ATT&CK; also doc stage-order claims (export manifest first, see taprover skill)
python3 .claude/skills/taprover/scripts/taprover.py --prove-docs report/stage_manifest.json --docs README.md docs/ARCHITECTURE.md

# DETECT coverage flywheel
python3 .claude/skills/detect-loop/scripts/detect-loop.py --observe-only

# Rule trend analysis
python3 .claude/skills/detect-trend/scripts/detect-trend.py --all

# ── MCP / connector ──────────────────────────────────────────────────────────
# MCP server — static validation (40 checks, no API needed)
python3 .claude/skills/check-mcp/scripts/check-mcp.py
python3 .claude/skills/check-mcp/scripts/check-mcp.py --live  # + live REST + MCP stdio

# MCP client simulator — integration persona testing (API must be running)
python3 mcp_server/client_sim.py --dry-run                       # protocol handshake only
python3 mcp_server/client_sim.py --all --arch <arch>             # all 6 benign personas live

# Connector layer (mcp_connector package + openapi.yaml + transport flag)
python3 .claude/skills/check-connector/scripts/check-connector.py          # static + live
python3 .claude/skills/check-connector/scripts/check-connector.py --static # no API needed

# ── SIP platform ──────────────────────────────────────────────────────────────
# Adapter registry, endpoints, TAclaw, CLI (15 static + 7 live)
python3 .claude/skills/check-sip/scripts/check-sip.py
python3 .claude/skills/check-sip/scripts/check-sip.py --live  # + REST API checks
```

---

## Leak guard (Entry 329, 330)

```bash
# Per-channel canary probe: plants random canaries in a sandbox, prints caught / clean / leaks / not probed. --deep adds analysis output, model prompts and the export. Exit shows no failure yet (CR-4 makes LEAKS fail)
PYTHONPATH=. .venv/bin/python scripts/leakguard/probe.py --deep --out docs/leakguard/probe_latest.json
# Decoy secret: create once with --ensure; the check exits 1 and lists files if the decoy appears anywhere watched
PYTHONPATH=. .venv/bin/python scripts/leakguard/decoy.py --ensure
PYTHONPATH=. .venv/bin/python scripts/leakguard/decoy.py
# Route probe: calls the API's read routes in-process with a canary in a diagram label; default = raw state, --redact = guarded state (needs report/03_aws_3tier)
PYTHONPATH=. .venv/bin/python scripts/leakguard/routes_probe.py --redact
# Secret scrub dry run (then --apply at the end of a session that touched keys)
python3 .claude/skills/secret-scrub/scripts/secret_scrub.py --patterns --also-tracked
```

## Change regime (Entry 330)

```bash
# Planted faults: break each guard, its tests must fail (exit 1 on a WEAK test). Local only (needs report/ data)
PYTHONPATH=. .venv/bin/python scripts/regime/fault_check.py
# Review record: what changed, what is unexplained or untested, is there a review for exactly this content
python3 scripts/regime/check.py            # --strict exits 1 without a record; --record KIND "note" writes one
# Standing leak check at session end (LEAKGUARD_APPLY=1 patches traces first); surfaces registry is in policies/leak_surfaces.yaml
LEAKGUARD_APPLY=1 bash scripts/leakguard/standing.sh
# Second detector (Betterleaks, pinned, no network, scan only; part of the standing check). Install once, then run alone if needed
bash scripts/leakguard/install_betterleaks.sh && PYTHONPATH=. .venv/bin/python scripts/leakguard/second_detector.py
# Bake-off of my detector against it on a seeded fake corpus (re-run after any detector change)
env -i PATH="$PATH" HOME="$HOME" PYTHONPATH=. .venv/bin/python scripts/leakguard/bakeoff.py --bl ~/.cache/ta/betterleaks/2.0.3/betterleaks
```

## Occasional checks

```bash
/session-cleanup      # master housekeeping: docs-health + repo-organise in one pass
/health-audit         # structural health: orphaned routes/adapters, DETECT coverage gaps, env-var drift
/check-skills         # supply-chain + phishing audit of .claude/skills/ corpus
/check-deprecation    # broken imports + anti-patterns — run after heavy refactoring
/skill-stress-test    # red-team a skill before finalising — pass skill name as arg
/langfuse-to-ocsf     # pipeline traces → OCSF events — requires LANGFUSE_* env vars
/repo-organise        # audit docs/tests/scripts/report — proposes, never auto-executes
/cost-estimate        # investment tier costs vs CIS/NIST/Gartner benchmarks
```
