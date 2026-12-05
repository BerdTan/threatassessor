# ThreatAssessor — Roadmap (open items only)

The single source for "what is next". `/recall` reads this file. Finished items are deleted, not ticked; git and DECISIONS.md hold the history.

**Line format:** `- [ID] status | label | file hint | needs: ID,ID | adr: N,N`
Status: `todo`, `doing`. Order within a section is build order. Rules: audit against `docs/PRINCIPLES.md` before any item; prepend a DECISIONS entry for real choices; delete the line when done.

## Next build: ManagedAgentHarness (gates AgentBench and flywheel)
First check whether managed-agent model-calling paths are spend-gated; apply Entry 226 constraints (bounded context, knowledge at rest) before the interface is set.
- [H9] todo | AgentPrepStage: policy load + credential provisioning (confirm_isolation wired) | chatbot/agents/managed/harness.py | needs: —; also: grant-style limits per Entry 302 (item 7, 8) | adr: 221,226
- [H10] todo | AgentExecuteStage: extract tool loop from ManagedAgent.run(); supervisor relay reused | chatbot/agents/managed/harness.py | needs: H9; block means a per-boundary result, never replay a ran tool (Entry 302 item 2) | adr: 221
- [H11] todo | AgentAuditStage: output scan + token budget + credential expiry | chatbot/agents/managed/harness.py | needs: H10; same per-boundary block rule (Entry 302 item 2) | adr: 221
- [H12] todo | AgentSynthStage: write report + signal EventBroker | chatbot/agents/managed/harness.py | needs: H11 | adr: 221
- [H13] todo | ManagedAgentHarness stage pipeline + BlockedAgentError | chatbot/agents/managed/harness.py | needs: H12 | adr: 221

## After the harness
- [AB-A] todo | AgentBench A: 4-primitive corpus (P39 seed + 4 other frameworks) | docs/agentbench/corpus/ | needs: H13 | adr: 233
- [AB-B] todo | AgentBench B: primitive scorer (binary coverage + gap classification) | .claude/skills/agentbench/scripts/agentbench-run.py | needs: AB-A | adr: 233
- [AB-C] todo | AgentBench C: run 5 frameworks; leaderboard entry for TA fleet | docs/agentbench/results/ | needs: AB-B | adr: 233
- [AB-D] todo | AgentBench D: publish leaderboard + TA entry; blog draft | docs/blog/drafts/ | needs: AB-C | adr: 233
- [FW-A] todo | Flywheel A: BouncerStage context-hash parity check | chatbot/harness/stages.py | needs: H13 | adr: 227
- [FW-B] todo | Flywheel B: SUCCEEDED auto-staging to synthetic MMD queue | chatbot/modules/perspective_runner.py | needs: FW-A | adr: 227
- [FW-C] todo | Flywheel C: continuous red-team harness | .claude/skills/check-detect/scripts/check-detect.py | needs: FW-A | adr: 227
- [FW-D] todo | Flywheel D: GymProposer, Brier-triggered harness edit candidates | chatbot/api/routes/gym.py | needs: FW-C | adr: 227
- [CB-1] todo | CoreBouncer: extract hardening layers from ManagedAgent base | chatbot/agents/managed/bouncer.py | needs: H13 | adr: 222
- [CB-2] todo | Cross-fleet gating rule: report-layer-only signal between fleets | chatbot/agents/managed/bouncer.py | needs: CB-1 | adr: 222
- [CB-3] todo | Human-in-the-loop threshold (confidence < 0.7 queues for approval) | chatbot/agents/managed/bouncer.py | needs: CB-2; reviewer failure fails closed to a human; test reviewer on adversarial input (Entry 302 item 7) | adr: 222
- [FL-1] todo | Second fleet agent (scope TBD) (first: qualify tool names, Entry 303) | chatbot/agents/managed/ | needs: CB-3
- [FL-2] todo | Fleet manifest report/fleet/<fleet_id>/manifest.json | chatbot/agents/managed/reporter.py | needs: FL-1
- [FL-3] todo | EventBroker events fleet_started / agent_triggered / fleet_blocked | chatbot/harness/event_broker.py | needs: FL-2
- [FL-4] todo | Fleet-level token budget across agent runs | chatbot/agents/managed/reporter.py | needs: FL-3
- [FL-5] todo | FleetCoordinator: trigger type to fleet | chatbot/agents/managed/coordinator.py | needs: FL-4

## TA-firewall and verifier hardening
- [FW-H] todo | TA-firewall hardening: steer-vs-block experiment, per-caller keys, run events for boxing/taco/perspective, verify_api_key on /analyze/artifact, MCP/CLI entry points, full_moe weight decision, new DETECT rules, TMeval Phase 3 throttle/replay cases | chatbot/harness/spend_gate.py + policies/soc_detection_rules.yaml | needs: H13; fail-closed audit of Bouncer/PolicyBroker/governance/critic parsing, observer-cannot-veto test, usage accounting rules (Entry 302 items 1,5,6) | adr: 264
- [PS-1] partial | Diagram-derived text is fenced as data in all six critics' prompts (architect, purple_teamer, red_teamer, blackhat, tester, scrum_master; tests check each). NOT measured: fence effect on review quality (needs a paid before/after TATB on one arch; user chose free-only 2026-11-29). Paraphrased injection still undetected upstream | chatbot/modules/agents/critics | needs: — | adr: 276, 280, 287
- [DR-1] doing | Decision record step 1 built and live-run checked 2026-12-05 (real app, real routes, breakglass included; Entry 304). Step 2 built: ledger totals stored, throttle replays (live-checked). Left: persist allow counts, count supervisor allows, optional hash chain; DW-1 reuses the writer | chatbot/harness/decision_record.py | needs: — | adr: 304,302
- [HT-1] todo | TAhoney: canary tripwires for managed agents. Canary list in policy (strings outside repo), deterministic check on prompts, tool args and outputs, a hit is a block verdict recorded by DR-1 and signalled on EventBroker. Tripwire, not model refusal (TA cannot make a model refuse). Step 1 = managed-agent supervisor; test on the real tool loop. Second direction later: recommend honeytokens as a control in generated threat models | chatbot/agents/managed/ + chatbot/harness/decision_record.py | needs: H10; plug-ins at H11 | adr: 305,304
- [RS-1] todo | TAResearcher: a managed agent in the TA harness that navigates TA knowledge via SAYP and, when needed, fetches from an author-approved trusted-site allowlist (enforced in code); fetched text fenced as data; every fetch spend-gated and recorded by DR-1; each finding tagged with its basis; advises only. Priority order to be re-looked after the break | chatbot/agents/managed/ | needs: SY-1, H13; HT-1 canaries | adr: 306,301,305
- [DW-1] todo | TADatawatch: one data_access(caller, store, purpose) function for brain/report/tmbench reads, local jsonl access log (class public/internal/sensitive), report of who reads what; Langfuse metadata-only mirror later (cloud, monthly cap + kill switch). Start with the brain files, no Langfuse in step 1. Observe first, restrict only the sensitive class after approval | chatbot/modules/ + .claude/skills/ (TBD) | needs: —; borrow the metadata-reader vs content-auditor split and same-transaction write (Entry 302 item 3) | adr: 294
- [SY-1] todo | SAYP (SA Yellow Pages; also the navigation map for the future TAResearcher, RS-1): one directory of every lookup source in TA (catalogs, stores, brain files, ID patterns), generated from the code and kept in step by a test; `where(id_or_term)` returns the source, its status (committed/local-only/licence), refresh command and next step; a miss says "no source", never a guess. Step 1 = schema + first pass over policies/frameworks and chatbot/data/*, plus a `ta where` CLI; fuzzy layer only if the directory proves not enough | policies/ + scripts/ | needs: author go-ahead | adr: 301

## Backlog (not priority)
- [V-1] todo | Verifier source-existence check: a claim's cited Entry / commit / test / file must exist (enforcement side of PRINCIPLES #10) | scripts/validation/ + taprover | needs: TP-1
- [V-2] todo | More --prove-docs claim types: route counts (18 spend routes), rule counts (70 DETECT) against code | taprover | needs: V-1
- [V-3] todo | Bring .claude/graphs/skills.mmd fully current | .claude/graphs/skills.mmd | needs: —
- [LS-1] todo | LangSmith spike (user rotates key into .env as LANGSMITH_API_KEY; check variable names only) | — | needs: —
- [EW-1] todo | EvalWatch: ingest AI Risk Explorer evals catalogue to DETECT coverage view; gated on FW-D | chatbot/modules/evalwatch.py | needs: FW-D | adr: 253
- [SQ-1] todo | Sequence Entries 243/244 (TMbench-gap pipeline roadmap, tiered arch weighting) into items | docs/DECISIONS.md | needs: — | adr: 243,244
- [EX-1] todo | ta-export version-stamp {model_id, routing_mode, skills_context} | chatbot/modules/ta_exporter.py | needs: — | adr: 225
- [EX-2] todo | skill-master: multi-location inventory + override detection + change-triggered re-scan | .claude/skills/skill-master/ | needs: EX-1 | adr: 225
- [EX-3] todo | Open Factory: ta-export reproducibility gap + interoperability steps | docs/DECISIONS.md | needs: EX-1 | adr: 224
- [MX-1] todo | ATT&CK v20.1 migration (needs approval); ATLAS upstream check | chatbot/data/ | needs: —
- [MX-3] todo | omnigent scratch experiment (check telemetry opt-out first) | — | needs: —
- [FV-1] todo | TAfutureview ("see far, fight far, defend smart"): forward view per architecture from data TA holds (ATT&CK catalog drift, brain gap patterns, ingested eval catalogue). Every forward claim carries confidence + basis (observed trend / upstream forecast / TA model); predictions scored later against outcomes via Brier. Audit vs PRINCIPLES 3,4 first. Inspired by gods-eye-view (fused live layers, shows others' forecasts) | chatbot/modules/ (TBD) | needs: FW-D,EW-1
- [PK-1] todo | Outward packaging so others can use TA without the repo: feasibility pass first (list repo imports each candidate must lose). Candidates: LLM spend-gate review skill, claim-audit skill, ATT&CK claim check (TAprover-lite; STIX fetch may trip Agensi network scan), roadmap-hygiene skill; plus taclaw PyPI and a reusable GitHub Action. Agensi: skills only (ZIP, SKILL.md, no executables/deps, <=100 files/5MB via agent, 70% payout, human review); read terms/policies before listing; start free; strip repo paths and Entry refs | .claude/skills/ + taclaw/ + .github/workflows/ta-review.yml | needs: —
- [BL-2] todo | Blog candidate (after the P44 draft publishes, which keeps the outside taxonomy unnamed; this one names PromptIntel with credit "PromptIntel by SecurityBreak" + link): "I pointed an outside taxonomy at my own detection rules and it found my bugs" (IoPC crosswalk: 4 wrong rows caught, 54/60 atlas_tactic values wrong since commit 1, a second dashboard table with a third numbering, check that tested presence not value; fixed and guarded in TW-3). Write after TW-3 lands so the fix is in the story; fits P44 theme "do not assume" | docs/blog/drafts/ | needs: — | adr: 267
- [BR-1] todo | Live TA brain was last rebuilt 42 days ago (flywheel reports stagnant when no TACO feedback): decide whether to run /brain-grow (API spend) or /brain-ingest | docs/DECISIONS.md | needs: — | adr: 277
- [P47] doing | Draft written (docs/blog/drafts/draft_2026-12-05_p47.md, score 12/12, 3 figures in docs/blog/assets/p47/, LinkedIn hook in docs/blog/linkedin/); awaits your read and edit, then publish; before publishing: push commits, upload images (relative paths). Delete this line once published. Original plan: Blog (own post; P45 and P46 are released by the author). Diagrams like P45 and P46. Planned figures: (1) OpenWorker borrow/reject map, (2) decision record flow with the two sinks and breakglass, (3) throttle replay before/after. Topic: the decision record (DR-1, Entry 304). Opening = OpenWorker as design checks, not a runtime (Entry 302: what was borrowed, what was rejected, credit with link; Entries 303 and 304 are what the borrowing produced). Hook = the replay finding (a throttle verdict cannot be re-derived because ledger counts were never stored); also breakglass that waives only the record requirement, and the test run that polluted the real audit trail. Throttle replay is now closed (write when ready) | docs/blog/drafts/ | needs: DR-1 | adr: 304
- [BL-1] todo | Blog candidate: "one home per kind of information" (roadmap hygiene). Before snapshot saved in memory (project_roadmap_hygiene.md); write after a few weeks of use | docs/blog/drafts/ | needs: —
