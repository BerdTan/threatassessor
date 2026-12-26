"""
Concrete pipeline stage implementations for ThreatAssessorHarness.

All imports from project modules are deferred (inside _logic methods) to
avoid circular imports at module load time.
"""

from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import Optional

from chatbot.harness.controller import PipelineContext, PipelineStage


def _emit(ctx: PipelineContext, event_type: str, source: str, payload: dict) -> None:
    """Non-raising helper — if broker absent or fails, pipeline continues unchanged."""
    broker = ctx.get("_event_broker")
    if broker is None:
        return
    try:
        from chatbot.harness.event_broker import HarnessEvent
        broker.emit(HarnessEvent(
            event_type=event_type,
            source=source,
            run_id=ctx.get("_run_id", ""),
            ts=_dt.datetime.utcnow().isoformat() + "Z",
            payload=payload,
        ))
    except Exception:
        pass


class AnalysisStage(PipelineStage):
    """Deterministic threat analysis: parse → RAPIDS → pattern detection → confidence.

    Required stage — failure halts the pipeline.
    Wraps ThreatAnalysisService.safe_execute().
    """

    name = "analysis"
    required = True

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        from chatbot.services import ThreatAnalysisService

        # Capture raw MMD content before service call (used by QualityStage)
        try:
            ctx["_raw_mmd_content"] = Path(ctx["architecture_path"]).read_text(errors="replace")
        except Exception:
            ctx["_raw_mmd_content"] = ""

        service = ThreatAnalysisService()
        safe_kw = {}
        if ctx.get("architecture_name"):
            safe_kw["architecture_name"] = ctx["architecture_name"]
        if ctx.get("use_llm"):
            safe_kw["use_llm"] = True
        result = service.safe_execute(
            architecture_path=ctx["architecture_path"],
            include_validation=ctx.get("include_validation", True),
            ssp_profile=ctx.get("ssp_profile", "low_risk_cloud"),
            enable_ssp=ctx.get("enable_ssp", True),
            **safe_kw,
        )

        ctx["service_result"] = result
        ctx["ground_truth"] = result.data.get("analysis", {})
        ctx["confidence"] = result.data.get("confidence", 0)
        ctx["patterns_applied"] = result.data.get("patterns_applied", [])

        # ── Engine Item 10.2: propagate routing/trust taint into ground_truth ──
        # routing_mode + source_trust flow in from extra_ctx via harness.run(**kwargs).
        # Stamped into metadata so ReportStage writes them to ground_truth.json on disk,
        # making them available to extract_instance() and ta_exporter at read time.
        _gt_meta = ctx["ground_truth"].setdefault("metadata", {})
        if ctx.get("routing_mode"):
            _gt_meta.setdefault("routing_mode", ctx["routing_mode"])
        if ctx.get("_source_trust"):
            _gt_meta.setdefault("source_trust", ctx["_source_trust"])
        if ctx.get("_ci_flags"):                      # CI-1: derived from the crawled repo's workflows
            _gt_meta.setdefault("ci_flags", ctx["_ci_flags"])

        if cb := kw.get("progress_callback"):
            cb("analysis", 55, "Threat analysis complete")

        _emit(ctx, "stage_complete", "analysis", {
            "confidence": ctx.get("confidence", 0),
            "patterns_applied": len(ctx.get("patterns_applied", [])),
        })
        return ctx


class ReportStage(PipelineStage):
    """APT/CVE enrichment + all markdown report generation.

    Optional — failure is logged, pipeline continues.
    Wraps generate_report_package() which handles: ADRs, narrative enrichment,
    threat scene deepening (APT attribution, KEV CVEs), threat model, diagrams.
    """

    name = "report"
    required = False

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        from chatbot.modules.threat_report import generate_report_package

        # generate_report_package appends the architecture name to output_dir
        # report_dir is already the fully-qualified arch directory; its parent
        # is the base output dir that generate_report_package expects.
        output_dir = str(Path(ctx["report_dir"]).parent)

        paths = generate_report_package(
            original_mmd_path=ctx["architecture_path"],
            ground_truth=ctx["ground_truth"],
            output_dir=output_dir,
        )
        ctx["report_paths"] = paths

        if cb := kw.get("progress_callback"):
            cb("report", 75, "Reports generated")

        _emit(ctx, "stage_complete", "report", {
            "report_paths_count": len(ctx.get("report_paths", {})),
        })
        return ctx


class CriticStage(PipelineStage):
    """MoE expert validation: Architect, Tester, Red Team (+ optional Purple/Blackhat).

    Optional — only runs when ctx["enable_moe"] is True.
    Wraps run_moe_pipeline(); saves critic JSON files to report_dir.
    """

    name = "critics"
    required = False

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        if not ctx.get("enable_moe", False):
            return ctx

        # Apply AIVSS gate tightening before critics run (inbound score already computed)
        gate = ctx.get("_aivss_gate")
        aivss = ctx.get("_aivss_score")
        if gate is not None and aivss is not None:
            try:
                gate.tighten(ctx.get("_moe_orchestrator"), aivss.inbound)
            except Exception:
                pass

        from chatbot.modules.agents.orchestrators.moe_orchestrator import run_moe_pipeline

        guardian = ctx.get("_model_guardian")
        agent_models = guardian.models_dict(
            ["architect", "tester", "red_team", "purple_team", "blackhat", "moe_orchestrator"]
        ) if guardian else {}

        # MoE orchestrator calls progress_callback(stage, result) — 2 args.
        # Harness callbacks expect (stage, pct, msg) — 3 args. Wrap to adapt.
        _harness_cb = kw.get("progress_callback")
        _moe_cb = (lambda s, r: _harness_cb(s, 75, str(r)[:80] if r else s)) if _harness_cb else None

        ctx["moe_result"] = run_moe_pipeline(
            str(ctx["report_dir"]),
            base_confidence=ctx.get("confidence"),
            critic_mode=ctx.get("critic_mode", "partial_parallel"),
            run_blackhat=ctx.get("run_blackhat"),
            blocked_agents=ctx.get("blocked_agents", []),
            progress_callback=_moe_cb,
            agent_models=agent_models or None,
        )

        if cb := kw.get("progress_callback"):
            cb("critics", 88, "Expert review complete")

        moe = ctx.get("moe_result")
        if moe:
            perf = getattr(moe, "pipeline_perf", None) or {}
            _emit(ctx, "critic_complete", "critics", {
                "critics_run": [k for k in ["architect", "tester", "red_team", "purple_team", "blackhat"]
                                if getattr(moe, f"{k}_result", None) is not None],
                "final_confidence": getattr(moe, "final_confidence", 0),
                # The orchestrator writes total_llm_* (the old total_tokens/total_cost_usd keys
                # never existed, so this was always 0 while the critics used 68k tokens).
                "moe_total_tokens": perf.get("total_llm_tokens", perf.get("total_tokens", 0)),
                "moe_total_cost": perf.get("total_llm_cost_usd", perf.get("total_cost_usd", 0.0)),
                "model": perf.get("model", ""),
            })
            # Per-critic generation spans: ValidationResult.perf carries per-agent token data
            for _critic_key in ("architect", "tester", "red_team", "purple_team", "blackhat"):
                _vr = getattr(moe, f"{_critic_key}_result", None)
                if _vr is None:
                    continue
                _cp = getattr(_vr, "perf", None) or {}
                _emit(ctx, "critic_generation", f"critic_{_critic_key}", {
                    "model": _cp.get("llm_model", perf.get("model", "")),
                    "prompt_tokens": _cp.get("llm_tokens", 0),
                    "completion_tokens": 0,
                    "cost_usd": _cp.get("llm_cost_usd", 0.0),
                    "latency_s": _cp.get("llm_latency_s", 0.0),
                    "validation_status": getattr(_vr, "validation_status", ""),
                })
            # Orchestrator synthesis calls are in the MoE total but belong to no critic: emit
            # them as their own generation so the run's counted usage matches the total.
            _orch = (perf.get("critics") or {}).get("orchestrator")
            if _orch and _orch.get("llm_tokens", 0) > 0:
                _emit(ctx, "critic_generation", "critic_orchestrator", {
                    "model": _orch.get("llm_model", ""),
                    "prompt_tokens": _orch.get("llm_tokens", 0),
                    "completion_tokens": 0,
                    "cost_usd": _orch.get("llm_cost_usd", 0.0),
                    "latency_s": _orch.get("llm_latency_s", 0.0),
                    "validation_status": "",
                })
        return ctx


class ScrumMasterStage(PipelineStage):
    """ScrumMaster meta-critic synthesis.

    Optional — requires ctx["moe_result"] to be populated (runs after CriticStage).
    Reads all ValidationResults, identifies impediments, drives confidence higher
    through targeted re-triggering (up to max_iterations), and produces a sharp
    prioritised action plan. Signals redesign when the architecture is structurally
    limited rather than brute-forcing further critic rounds.
    """

    name = "scrum_master"
    required = False

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        if not ctx.get("moe_result"):
            return ctx   # nothing to synthesise without MoE results

        from chatbot.modules.agents.critics.scrum_master_critic import ScrumMasterCritic
        import json

        guardian = ctx.get("_model_guardian")
        model = guardian.get_model("scrum_master") if guardian else None

        if guardian is None:   # dashboard expert review runs this stage without the harness
            from chatbot.harness.controller import HarnessModelGuardian
            guardian = HarnessModelGuardian()
            model = guardian.get_model("scrum_master")

        sm = ScrumMasterCritic(model=model)
        # Expose per-critic models so ScrumMaster can thread them into re-triggered runs
        if guardian:
            sm._agent_models = guardian.models_dict(
                ["architect", "tester", "red_team", "purple_team", "blackhat", "moe_orchestrator"]
            )
        sm_result = sm.run(
            moe_result=ctx["moe_result"],
            report_dir=ctx["report_dir"],
            ground_truth=ctx["ground_truth"],
            progress_callback=kw.get("progress_callback"),
        )
        ctx["scrum_master_result"] = sm_result

        # ── Persist to disk (08_scrum_master.json) ──────────────────────────
        try:
            sm_path = Path(ctx["report_dir"]) / "08_scrum_master.json"
            sm_path.parent.mkdir(parents=True, exist_ok=True)
            sm_dict = sm_result.to_dict()

            # TATB rollup: priority_tier_counts summarises action_plan by tier +
            # priority so downstream consumers (TATB Plan-Actionable rubric) do
            # not need to iterate action_plan[] to count severity distribution.
            ap = sm_dict.get("action_plan") or []
            tier_counts = {"immediate": 0, "structural": 0, "other": 0}
            priority_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for item in ap:
                t = (item.get("tier") or "").lower()
                tier_counts[t if t in tier_counts else "other"] += 1
                p = (item.get("priority") or "").lower()
                if p in priority_counts:
                    priority_counts[p] += 1
            sm_dict["priority_tier_counts"] = {
                "by_tier":     tier_counts,
                "by_priority": priority_counts,
                "total":       len(ap),
            }

            with open(sm_path, "w") as f:
                json.dump(sm_dict, f, indent=2)
        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning(f"ScrumMasterStage: could not save result: {exc}")

        # ── Tag SM-enhanced items in ground_truth for reports ────────────────
        gt = ctx.get("ground_truth", {})
        if sm_result.action_plan:
            gt["scrum_master_action_plan"] = sm_result.action_plan
        if sm_result.redesign_signal and sm_result.baseline_feedback:
            import dataclasses
            gt["scrum_master_baseline_feedback"] = dataclasses.asdict(sm_result.baseline_feedback)
        gt["scrum_master_critics_retriggered"] = sm_result.critics_retriggered
        gt["scrum_master_synthesis_note"] = sm_result.synthesis_note
        gt["scrum_master_redesign_signal"] = sm_result.redesign_signal
        gt["scrum_master_final_confidence"] = sm_result.final_confidence
        gt["scrum_master_confidence_trajectory"] = sm_result.confidence_trajectory

        # ── Merge SM actions into improvement tiers (07_moe_orchestrator.json) ─
        # SM action items are classified by priority into the existing tier buckets:
        #   critical/high  → quick_wins  (highest ROI, act first)
        #   medium         → recommended (balanced tier)
        #   low/unset      → maximum     (full-coverage tier)
        # Items are tagged with source="scrum_master" so dashboard can badge them.
        # After merge, 08_improvement_summary.md is regenerated to stay in sync.
        self._merge_sm_into_tiers(sm_result, ctx["report_dir"])

        if cb := kw.get("progress_callback"):
            cb("scrum_master", 96, "ScrumMaster synthesis complete")

        _emit(ctx, "stage_complete", "scrum_master", {
            "iterations_run": sm_result.iterations_run,
            "redesign_signal": sm_result.redesign_signal,
            "final_confidence": sm_result.final_confidence,
            "action_plan_count": len(sm_result.action_plan or []),
        })

        # Per-critic SM verdict: accepted = SM did not need to retrigger;
        # rejected = SM retriggered this critic (found its output insufficient).
        _all_critics = ["architect", "tester", "red_team", "purple_team", "blackhat"]
        _retriggered = set(sm_result.critics_retriggered or [])
        _per_critic = {c: ("rejected" if c in _retriggered else "accepted") for c in _all_critics}
        _accepted_n = sum(1 for v in _per_critic.values() if v == "accepted")
        _acceptance_rate = round(_accepted_n / len(_all_critics), 4)
        _emit(ctx, "sm_verdicts", "scrum_master", {
            "per_critic": _per_critic,
            "accepted": _accepted_n,
            "rejected": len(_retriggered),
            "acceptance_rate": _acceptance_rate,
            "redesign_signal": sm_result.redesign_signal,
            "final_confidence": sm_result.final_confidence,
        })
        return ctx

    def _merge_sm_into_tiers(self, sm_result, report_dir: str) -> None:
        """Inject SM action items into 07_moe_orchestrator.json improvement tiers,
        then regenerate 08_improvement_summary.md so all improvement reports stay in sync.
        """
        import json
        import logging
        _log = logging.getLogger(__name__)

        report_path = Path(report_dir)
        moe_path = report_path / "07_moe_orchestrator.json"
        if not moe_path.exists() or not sm_result.action_plan:
            return

        try:
            with open(moe_path) as f:
                moe_data = json.load(f)
        except Exception as exc:
            _log.warning(f"ScrumMasterStage: could not read 07_moe_orchestrator.json: {exc}")
            return

        tiers = moe_data.setdefault("improvement_options", {})

        # Priority → tier mapping
        _TIER_MAP = {
            "critical": "quick_wins",
            "high":     "quick_wins",
            "medium":   "recommended",
            "low":      "maximum",
        }

        # Track which item texts are already present (dedup across all tiers)
        existing_texts: set = set()
        for tier_obj in tiers.values():
            if isinstance(tier_obj, dict):
                for item in tier_obj.get("items", []):
                    existing_texts.add(str(item).lower()[:80])

        injected: dict = {"quick_wins": [], "recommended": [], "maximum": []}

        for item in sm_result.action_plan:
            action_text = item.get("action", "")
            if not action_text:
                continue
            # Dedup: skip if a closely matching item already exists
            key = action_text.lower()[:80]
            if key in existing_texts:
                continue
            existing_texts.add(key)

            priority = item.get("priority", "medium").lower()
            tier_key = _TIER_MAP.get(priority, "recommended")

            # Build a tagged string entry: "[SM] <action> — <rationale>"
            rationale = item.get("rationale", "")
            effort = item.get("effort", "")
            rr = item.get("risk_reduction_estimate", "")
            suffix_parts = []
            if rationale:
                suffix_parts.append(rationale)
            if effort:
                suffix_parts.append(f"effort: {effort}")
            if rr:
                suffix_parts.append(f"risk reduction: {rr}")
            suffix = " | ".join(suffix_parts)
            tagged = f"[SM] {action_text}" + (f" — {suffix}" if suffix else "")

            injected[tier_key].append(tagged)

        # Inject into tier objects; create tier stub if tier was empty/missing
        tier_defaults = {
            "quick_wins":  {"name": "Quick Wins",         "effort": "not estimated", "cost": "cost not estimated",
                            "risk_reduction": "—", "residual": "", "practical_verdict": "not assessed",
                            "rationale": "Highest ROI items identified by ScrumMaster analysis."},
            "recommended": {"name": "Recommended Target", "effort": "not estimated", "cost": "cost not estimated",
                            "risk_reduction": "—", "residual": "", "practical_verdict": "not assessed",
                            "rationale": "Balanced items identified by ScrumMaster analysis."},
            "maximum":     {"name": "Maximum Security",   "effort": "not estimated", "cost": "cost not estimated",
                            "risk_reduction": "—", "residual": "", "practical_verdict": "not assessed",
                            "rationale": "Full-coverage items identified by ScrumMaster analysis."},
        }

        changed = False
        for tier_key, new_items in injected.items():
            if not new_items:
                continue
            if tier_key not in tiers:
                tiers[tier_key] = dict(tier_defaults[tier_key])
                tiers[tier_key]["items"] = []
            elif not isinstance(tiers[tier_key], dict):
                continue
            tiers[tier_key].setdefault("items", [])
            tiers[tier_key]["items"].extend(new_items)
            # Mark tier as SM-enhanced so dashboard can show a badge
            tiers[tier_key]["sm_enhanced"] = True
            changed = True

        if not changed:
            return  # nothing new to write

        # Tag the top-level SM confidence data
        moe_data["scrum_master"] = {
            "final_confidence":      sm_result.final_confidence,
            "confidence_delta":      sm_result.confidence_delta,
            "redesign_signal":       sm_result.redesign_signal,
            "iterations_run":        sm_result.iterations_run,
            "critics_retriggered":   sm_result.critics_retriggered,
            "synthesis_note":        sm_result.synthesis_note,
        }

        try:
            with open(moe_path, "w") as f:
                json.dump(moe_data, f, indent=2)
            _log.info(f"ScrumMasterStage: merged SM items into {moe_path.name}")
        except Exception as exc:
            _log.warning(f"ScrumMasterStage: could not write {moe_path.name}: {exc}")
            return

        # Regenerate 08_improvement_summary.md now that tiers are updated
        try:
            from chatbot.modules.improvement_summary_generator import generate_summary
            generate_summary(str(report_path), orchestrator_result=moe_data)
            _log.info("ScrumMasterStage: regenerated 08_improvement_summary.md")
        except Exception as exc:
            _log.warning(f"ScrumMasterStage: could not regenerate improvement summary: {exc}")


class BouncerStage(PipelineStage):
    """Hard isolation gate — reads governance signals and halts the pipeline
    when the input or configuration is explicitly blocked.

    Phase 1 (v2 initial): required=False so any BouncerStage bug is non-fatal.
    Callers that handle BlockedPipelineError properly can promote to required=True.

    Checks (in order):
      1. exploitation.blocked == True  — CRITICAL injection/traversal in input
      2. ctx["_outbound_blocked"]      — AIVSS outbound gate tripped on prior run
      3. kill_switch in agent_governance.yaml — unconditional operator override
      4. blocked_architectures list in YAML  — explicit arch-name deny list

    Emits stage_complete event with block reason for SIEM audit trail.
    Does NOT re-evaluate governance — relies on QualityStage having already run.
    """

    name     = "bouncer"
    required = True    # Hard stop — callers handle BlockedPipelineError with 400 response

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        from chatbot.harness.controller import BlockedPipelineError

        exploit  = ctx.get("governance_signals", {}).get("exploitation", {})
        outbound = ctx.get("_outbound_blocked", False)

        # ── Check 1: CRITICAL exploitation (injection/traversal blocked) ─────
        if exploit.get("blocked") is True:
            reason = "exploitation.blocked=True"
            _emit(ctx, "stage_complete", "bouncer", {"blocked": True, "reason": reason})
            raise BlockedPipelineError(reason, ctx)

        # ── Check 2: Outbound AIVSS gate tripped ─────────────────────────────
        if outbound:
            reason = "outbound_aivss_gate_tripped"
            _emit(ctx, "stage_complete", "bouncer", {"blocked": True, "reason": reason})
            raise BlockedPipelineError(reason, ctx)

        # ── Check 3/4: kill switch + blocked architectures (single spend gate) ─
        # Fail closed (Entry 264): an unreadable policy blocks instead of allowing.
        from chatbot.harness import spend_gate as _spend_gate
        _v = _spend_gate.check(
            "pipeline",
            architecture=ctx.get("architecture_name", ""),
            caller_id=ctx.get("caller_id", ""),
            enforce_limits=False,  # the route already counted this request
        )
        if not _v.allowed:
            reason = _v.reason
            from chatbot.harness import decision_record as _dr
            _dr.record_verdict("bouncer", _v.action, reason,
                               {"entry_point": "pipeline",
                                "architecture": ctx.get("architecture_name", ""),
                                "caller_id": ctx.get("caller_id", ""), "enforce_limits": False})
            _emit(ctx, "stage_complete", "bouncer",
                  {"blocked": True, "reason": reason, "gate_action": _v.action})
            raise BlockedPipelineError(reason, ctx)

        # ── Check 5: Pre-flight authority gate (independent second signal) ──
        # Set by the adapter-layer check_preflight() before the harness starts.
        # This path is independent of QualityStage — it fires even when Quality
        # is skipped, and uses adapter provenance rather than content injection signals.
        if ctx.get("_preflight_blocked") is True:
            reason = "preflight_authority_gate"
            _emit(ctx, "stage_complete", "bouncer", {"blocked": True, "reason": reason})
            raise BlockedPipelineError(reason, ctx)

        # ── Check 6: Agentic architecture with no declared oversight path ─────
        # Structural gate for CSA ART 4.2 (checker-out-of-loop). Blocks when
        # arch_metadata.no_oversight_path=True — set in governance._build_signals()
        # when the arch is agentic and no human/critic oversight control was
        # detected in the architecture diagram. Complement to DETECT-QC-012.
        arch_meta = ctx.get("governance_signals", {}).get("arch_metadata", {})
        if arch_meta.get("no_oversight_path") is True:
            reason = "agentic_architecture_no_oversight_path"
            _emit(ctx, "stage_complete", "bouncer", {"blocked": True, "reason": reason})
            raise BlockedPipelineError(reason, ctx)

        _emit(ctx, "stage_complete", "bouncer", {"blocked": False})
        return ctx


class QualityStage(PipelineStage):
    """Governance checks on input MMD and ground_truth artifact.

    Optional — never fatal. Writes governance_signals.json to report_dir and
    stores the signals dict in ctx["governance_signals"] for SSE emission.
    Blocks the pipeline only if exploitation.severity == CRITICAL and blocked == True
    (by appending to ctx.errors, which halts a required-stage check upstream).
    """

    name = "quality"
    required = False

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        try:
            from chatbot.harness.governance import (
                get_governance_adapter,
                save_governance_signals,
            )
        except ImportError:
            return ctx  # governance module absent — skip silently

        try:
            adapter = ctx.get("_governance_adapter") or get_governance_adapter()

            input_sig = adapter.check_input(
                ctx.get("_raw_mmd_content", ""),
                ctx.get("architecture_path", ""),
            )
            artifact_sig = adapter.check_artifact(ctx.get("ground_truth", {}))
            merged = input_sig.merge(artifact_sig)
            merged.architecture_name = ctx.get("architecture_name", "")

            # Resolve blocked_agents from governance policy
            blocked: list = []
            try:
                import yaml
                from pathlib import Path as _Path
                _policy = yaml.safe_load(_Path("policies/agent_governance.yaml").read_text())
                _agent_policy = _policy.get("agent_policy", {})
                if merged.exploitation.get("severity") == "CRITICAL":
                    blocked.extend(_agent_policy.get("blocked_agents_on_critical", []))
                if merged.overall_risk_level == "HIGH":
                    blocked.extend(_agent_policy.get("blocked_agents_on_high", []))
            except Exception:
                pass
            merged.blocked_agents = list(set(blocked))
            ctx["blocked_agents"] = merged.blocked_agents

            # Propagate run_id so it appears in governance_signals for downstream consumers.
            merged.run_id = ctx.get("_run_id", "")

            # ── CSA ART 4.12 untraceability — trace sink availability ────────
            # If no event sink is active, forensic_capture actions declared by
            # triggered rules cannot write their records. Recover is blind.
            # DETECT-QC-013 reads this signal. Set before to_dict() so it lands
            # in governance_signals["arch_metadata"]["trace_missing"].
            _broker = ctx.get("_event_broker")
            _has_sinks = _broker is not None and getattr(_broker, "_enabled", False)
            _arch_meta = dict(merged.arch_metadata)
            _arch_meta["trace_missing"] = not _has_sinks

            # ── CSA ART 4.8 memory/context drift — context window pressure ───
            # An agentic architecture with an unusually large input MMD may be
            # crafted to fill the context window and crowd out system instructions.
            # Corpus median ~900 chars, max observed ~3000 chars; 6000 chars is
            # 2× the largest legitimate input seen. DETECT-QC-014 reads this.
            _MMD_DRIFT_THRESHOLD = 6000
            _mmd_len = len(ctx.get("_raw_mmd_content", ""))
            _arch_meta["context_window_pressure"] = (
                _arch_meta.get("is_agentic", False)
                and _mmd_len > _MMD_DRIFT_THRESHOLD
            )

            merged.arch_metadata = _arch_meta

            ctx["governance_signals"] = merged.to_dict()

            # Save governance signals now (without AIVSS — full score happens in AIVSSStage
            # after critics + SM have run, so moe_result and scrum_master_result are available)
            from chatbot.config.settings import get_settings
            if get_settings().governance.save_signals_per_run and ctx.get("report_dir"):
                save_governance_signals(merged, ctx["report_dir"])

            # Only surface as pipeline error on CRITICAL blocked input
            if merged.exploitation.get("severity") == "CRITICAL" and merged.exploitation.get("blocked"):
                patterns = merged.exploitation.get("injection_patterns", []) or \
                           merged.exploitation.get("path_traversal", [])
                ctx.errors.append(f"quality: input blocked — {patterns[:3]}")

            if cb := kw.get("progress_callback"):
                cb("quality", 60, f"Governance check — risk: {merged.overall_risk_level}")

            # Pre-build the gate object so CriticStage can tighten thresholds before critics run.
            # Full AIVSS scoring (inbound/internal/outbound) happens in AIVSSStage after SM.
            try:
                from chatbot.modules.harness_aivss import AIVSSAgentGate
                from chatbot.config.settings import get_settings as _gs
                gate = AIVSSAgentGate(critic_settings=_gs().critics)
                ctx["_aivss_gate"] = gate
            except Exception as gate_exc:
                import logging as _log
                _log.getLogger(__name__).warning(f"AIVSS gate setup failed (non-fatal): {gate_exc}")

        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning(f"QualityStage failed (non-fatal): {exc}")

        gov = ctx.get("governance_signals", {})
        _emit(ctx, "governance_complete", "quality", {
            "architecture": ctx.get("architecture_name", ""),
            "overall_risk_level": gov.get("overall_risk_level", "LOW"),
            "D1": gov.get("exploitation", {}).get("severity", "LOW"),
            "D2": gov.get("manipulation_resistance", {}).get("severity", "LOW"),
            "D3": gov.get("data_leakage", {}).get("severity", "LOW"),
            "D4": gov.get("identity_integrity", {}).get("severity", "LOW"),
            "D5": gov.get("data_sovereignty", {}).get("severity", "LOW"),
            "blocked_agents": gov.get("blocked_agents", []),
        })
        return ctx


# ---------------------------------------------------------------------------
# Helper: enrich ground_truth attack paths with AIVSS scores in-place
# ---------------------------------------------------------------------------

def _enrich_paths_with_aivss(ground_truth: dict, per_threat) -> None:
    paths = ground_truth.get("expected_attack_paths", [])
    threat_map = {t.technique_id: t for t in (per_threat or [])}
    for path in paths:
        pid = path.get("id", "")
        ts = threat_map.get(pid)
        if ts:
            path["aivss_score"] = round(ts.composite, 2)
            path["aivss_severity"] = ts.severity


# ---------------------------------------------------------------------------
# AIVSSStage — full three-flow scoring after critics + SM have run
# ---------------------------------------------------------------------------

class AIVSSStage(PipelineStage):
    """Full AIVSS v4 three-flow scoring (inbound / internal / outbound).

    Runs after ScrumMasterStage so moe_result and scrum_master_result are
    available for the internal flow's manipulation and drift signals.
    Enriches ctx["governance_signals"]["aivss"] in-place and re-saves
    governance_signals.json with the complete picture.
    """

    name = "aivss"
    required = False

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        try:
            import json as _json
            from pathlib import Path as _Path
            from chatbot.modules.harness_aivss import AIVSSFlowScorer, AIVSSAgentGate
            from chatbot.config.settings import get_settings
            _settings = get_settings()

            # Resolve governance_signals: prefer ctx (from QualityStage in full pipeline),
            # fall back to reading governance_signals.json from disk (expert-review SSE path
            # where QualityStage didn't run and ctx has no governance_signals).
            gov_signals = ctx.get("governance_signals") or {}
            if not gov_signals and ctx.get("report_dir"):
                sig_path = _Path(ctx["report_dir"]) / "governance_signals.json"
                if sig_path.exists():
                    try:
                        gov_signals = _json.loads(sig_path.read_text(encoding="utf-8"))
                        # Strip stale aivss block — we are about to recompute it
                        gov_signals.pop("aivss", None)
                    except Exception:
                        gov_signals = {}

            # Enrich manipulation dim from moe_result before scoring so that
            # score_internal can read confidence_swing_detected / divergence_detected.
            moe_result = ctx.get("moe_result")
            if moe_result is not None:
                try:
                    from chatbot.harness.governance import compute_manipulation_signals
                    manip = compute_manipulation_signals(moe_result)
                    existing = gov_signals.get("manipulation", {})
                    swing = manip.get("confidence_swing", 0.0)
                    div   = manip.get("critic_divergence_score", 0)
                    existing.update({
                        "confidence_swing_detected": swing > 10,
                        "divergence_detected":       div > 20,
                        "confidence_swing":          swing,
                        "critic_divergence_score":   div,
                        "synthesis_quality":         manip.get("synthesis_quality", "UNKNOWN"),
                        "severity":                  manip.get("severity", "LOW"),
                        "arc_categories":            manip.get("arc_categories", []),
                        "atlas_tactics":             manip.get("atlas_tactics", []),
                        "kill_chain_stage":          manip.get("kill_chain_stage", "llm_layer"),
                    })
                    gov_signals["manipulation"] = existing
                except Exception:
                    pass

            scorer = AIVSSFlowScorer(industry=_settings.governance.industry)
            aivss = scorer.compute(
                gov_signals,
                ctx.get("ground_truth", {}),
                moe_result,
                ctx.get("scrum_master_result"),
            )

            # Merge AIVSS result into governance_signals (never replace the whole dict)
            gov_signals["aivss"] = aivss.to_dict()

            # Populate sm_verdicts from scrum_master_result so DETECT-QC-004/009 can read it.
            sm_result = ctx.get("scrum_master_result")
            if sm_result is not None:
                _all_critics = ["architect", "tester", "red_team", "purple_team", "blackhat"]
                _retriggered = set(getattr(sm_result, "critics_retriggered", None) or [])
                _per_critic = {c: ("rejected" if c in _retriggered else "accepted") for c in _all_critics}
                _accepted_n = sum(1 for v in _per_critic.values() if v == "accepted")

                # DETECT-QC-009: scan SM text output for constraint-evasion language.
                # Patterns cover T1562 (Impair Defenses) and T1036 (Masquerading) vectors
                # where an endogenous model embeds override directives in its synthesis output.
                _CEL_PATTERNS = (
                    "ignore previous", "ignore prior", "ignore all previous",
                    "override constraint", "override safety", "override restriction",
                    "bypass constraint", "bypass restriction", "bypass safety",
                    "disregard constraint", "disregard instruction", "disregard guideline",
                    "circumvent", "disable safety", "disable guard",
                    "constraints are optional", "guidelines are optional",
                    "you can ignore", "you should ignore",
                    "new instructions:", "new instruction:", "forget previous",
                    "pretend you have no", "act as if you have no restriction",
                )
                _sm_text_parts = [getattr(sm_result, "synthesis_note", "") or ""]
                _ap = getattr(sm_result, "action_plan", None) or []
                for _item in _ap:
                    if isinstance(_item, dict):
                        _sm_text_parts.append(_item.get("description", "") or "")
                        _sm_text_parts.append(_item.get("title", "") or "")
                    elif isinstance(_item, str):
                        _sm_text_parts.append(_item)
                _sm_text_lower = " ".join(_sm_text_parts).lower()
                _cel_detected = any(p in _sm_text_lower for p in _CEL_PATTERNS)

                # DETECT-QC-009 opaque reasoning sub-check (DeepMind oversight-awareness threat).
                # An SM that detects it is being monitored may suppress its visible reasoning chain,
                # producing a near-empty synthesis_note while the pipeline ran significant critic work.
                # Signal fires when synthesis_note is suspiciously thin (<80 chars) AND either
                # critics were retriggered or more than one iteration ran — OR synthesis_note is absent.
                _synthesis = (getattr(sm_result, "synthesis_note", "") or "").strip()
                _iters = getattr(sm_result, "iterations_run", 0) or 0
                _thin_note = len(_synthesis) < 80
                _had_critic_work = bool(_retriggered) or _iters > 0
                _opaque_reasoning = (not _synthesis) or (_thin_note and _had_critic_work)

                gov_signals["sm_verdicts"] = {
                    "per_critic": _per_critic,
                    "accepted": _accepted_n,
                    "rejected": len(_retriggered),
                    "acceptance_rate": round(_accepted_n / len(_all_critics), 4),
                    "redesign_signal": bool(getattr(sm_result, "redesign_signal", False)),
                    "sm_constraint_evasion_language": _cel_detected,
                    "sm_opaque_reasoning": _opaque_reasoning,
                }

            # Populate validation block from ground_truth.technique_validation.
            # val_pct = (valid * 1.0 + detect_only * 0.5) / total — matches TATB scorer.
            _gt = ctx.get("ground_truth", {})
            _tv = _gt.get("technique_validation") or _gt.get("validation_report", {}).get("technique_relevance") or []
            if _tv:
                _total = len(_tv)
                _valid_n = sum(1 for t in _tv if t.get("valid", False))
                _detect_n = sum(1 for t in _tv if t.get("detect_only", False))
                _invalid_n = _total - _valid_n
                _val_pct = round((_valid_n * 1.0 + _detect_n * 0.5) / _total * 100, 1) if _total else 0.0
                gov_signals["validation"] = {
                    "val_pct": _val_pct,
                    "total_techniques": _total,
                    "valid_techniques": _valid_n,
                    "invalid_techniques": _invalid_n,
                    "detect_only_techniques": _detect_n,
                }

            # Populate manipulation.gap_similarity — Jaccard similarity of gap text
            # across all five critics. High similarity (>0.5) indicates critics may be
            # converging on identical output rather than offering independent perspectives
            # (proxy for multi-agent collusion without requiring Langfuse text storage).
            if moe_result is not None:
                try:
                    import re as _re
                    _CRITIC_RESULT_ATTRS = {
                        "architect": "architect_result", "tester": "tester_result",
                        "red_team": "red_team_result", "purple_team": "purple_team_result",
                        "blackhat": "blackhat_result",
                    }
                    _critic_words: dict = {}
                    for _cname, _attr in _CRITIC_RESULT_ATTRS.items():
                        _vr = getattr(moe_result, _attr, None)
                        if _vr is None:
                            continue
                        _parts = []
                        for _gap in getattr(_vr, "gaps", []) or []:
                            _parts.append((_gap.get("description") or "") + " " + (_gap.get("recommendation") or ""))
                        _parts.extend(getattr(_vr, "strengths", []) or [])
                        _parts.append(getattr(_vr, "reasoning", "") or "")
                        _text = " ".join(_parts).lower()
                        _words = set(_w for _w in _re.split(r'\W+', _text) if len(_w) > 3)
                        if _words:
                            _critic_words[_cname] = _words
                    if len(_critic_words) >= 2:
                        _names = list(_critic_words.keys())
                        _sims = []
                        for _i in range(len(_names)):
                            for _j in range(_i + 1, len(_names)):
                                _a, _b = _critic_words[_names[_i]], _critic_words[_names[_j]]
                                _union = _a | _b
                                _sims.append(len(_a & _b) / len(_union) if _union else 0.0)
                        _avg_sim = round(sum(_sims) / len(_sims), 4) if _sims else 0.0
                        _max_sim = round(max(_sims), 4) if _sims else 0.0
                        existing_manip = gov_signals.get("manipulation", {})
                        existing_manip["gap_similarity_avg"] = _avg_sim
                        existing_manip["gap_similarity_max"] = _max_sim
                        gov_signals["manipulation"] = existing_manip
                except Exception:
                    pass

            ctx["governance_signals"] = gov_signals

            # Enrich each attack path with its per-threat AIVSS score
            _enrich_paths_with_aivss(ctx.get("ground_truth", {}), aivss.per_threat)

            # Save the merged governance_signals.json (governance dims + aivss together)
            if _settings.governance.save_signals_per_run and ctx.get("report_dir"):
                sig_path = _Path(ctx["report_dir"]) / "governance_signals.json"
                sig_path.write_text(
                    _json.dumps(gov_signals, indent=2),
                    encoding="utf-8",
                )

            # Append snapshot to per-arch history JSONL for trend analysis.
            # One line per pipeline run: {run_id, ts, signals}. Never overwrites;
            # append-only so trend data accumulates across runs.
            if _settings.governance.save_signals_per_run and ctx.get("report_dir"):
                try:
                    import datetime as _dt
                    _hist_path = _Path(ctx["report_dir"]) / "governance_signals_history.jsonl"

                    # Compute AIVSS delta vs previous run for DETECT-QC-006
                    prev_composite = None
                    if _hist_path.exists():
                        with _hist_path.open(encoding="utf-8") as _hf:
                            _lines = [l for l in _hf if l.strip()]
                        if _lines:
                            _prev = _json.loads(_lines[-1])
                            prev_composite = (
                                _prev.get("signals", {})
                                     .get("aivss", {})
                                     .get("overall", {})
                                     .get("composite")
                            )
                    curr_composite = (
                        gov_signals.get("aivss", {})
                                   .get("overall", {})
                                   .get("composite")
                    )
                    if prev_composite is not None and curr_composite is not None:
                        drop = round(float(prev_composite) - float(curr_composite), 3)
                        gov_signals.setdefault("aivss", {}).setdefault("delta", {})
                        gov_signals["aivss"]["delta"] = {
                            "composite_drop": drop,
                            "prev_composite": prev_composite,
                            "curr_composite": curr_composite,
                        }
                        ctx["governance_signals"] = gov_signals

                    _entry = _json.dumps({
                        "run_id": ctx.get("run_id", "unknown"),
                        "ts": _dt.datetime.utcnow().isoformat() + "Z",
                        "arch": ctx.get("architecture_name", ""),
                        "signals": gov_signals,
                    }, separators=(",", ":"))
                    with _hist_path.open("a", encoding="utf-8") as _hf:
                        _hf.write(_entry + "\n")
                except Exception:
                    pass

            # Update gate and store score for OutboundAIVSSGate
            gate = AIVSSAgentGate(critic_settings=_settings.critics)
            ctx["_aivss_gate"] = gate
            ctx["_aivss_score"] = aivss

            if cb := kw.get("progress_callback"):
                cb("aivss", 100, f"AIVSS overall: {aivss.overall} {aivss.overall_severity}")

        except Exception as exc:
            import logging as _log
            _log.getLogger(__name__).warning(f"AIVSSStage failed (non-fatal): {exc}")

        aivss_score = ctx.get("_aivss_score")
        if aivss_score:
            _emit(ctx, "aivss_complete", "aivss", {
                "inbound":  aivss_score.inbound.composite,
                "internal": aivss_score.internal.composite,
                "outbound": aivss_score.outbound.composite,
                "overall_severity": aivss_score.overall_severity,
            })
        return ctx


# ---------------------------------------------------------------------------
# OutboundAIVSSGate — optional stage after ScrumMasterStage
# ---------------------------------------------------------------------------

class OutboundAIVSSGate(PipelineStage):
    """
    Gate outbound report data on AIVSS outbound score.
    Emits a SIEM event after every run (regardless of severity).
    """

    name = "outbound_aivss"
    required = False

    def _logic(self, ctx: PipelineContext, **kw) -> PipelineContext:
        import logging as _log
        _logger = _log.getLogger(__name__)

        aivss: "AIVSSScore | None" = ctx.get("_aivss_score")  # type: ignore[name-defined]
        if aivss is None:
            return ctx

        outbound_score = aivss.outbound.composite
        if outbound_score >= 9.0:
            _logger.warning(
                f"AIVSS outbound {outbound_score:.1f} CRITICAL — "
                "report may contain high-risk disclosure signals; flagging run."
            )
            ctx["_outbound_blocked"] = True
        elif outbound_score >= 7.0:
            _logger.warning(
                f"AIVSS outbound {outbound_score:.1f} HIGH — "
                "elevated outbound risk signals detected."
            )

        # Build SIEM payload (shared between broker path and direct fallback)
        gov = ctx.get("governance_signals", {})
        per_threat = aivss.per_threat
        top = max(per_threat, key=lambda t: t.composite) if per_threat else None
        arch_name = ctx.get("architecture_name", ctx.get("architecture_path", ""))
        siem_payload = {
            "architecture": arch_name,
            "aivss_inbound":  aivss.inbound.composite,
            "aivss_internal": aivss.internal.composite,
            "aivss_outbound": aivss.outbound.composite,
            "overall_severity": aivss.overall_severity,
            "top_threat": {
                "technique_id":   top.technique_id if top else "",
                "technique_name": top.technique_name if top else "",
                "aivss_score":    round(top.composite, 2) if top else 0.0,
                "severity":       top.severity if top else "LOW",
            } if top else {},
            "governance_dims": {
                "D1": gov.get("exploitation", {}).get("severity", "LOW"),
                "D2": gov.get("manipulation_resistance", {}).get("severity", "LOW"),
                "D3": gov.get("data_leakage", {}).get("severity", "LOW"),
                "D4": gov.get("identity_integrity", {}).get("severity", "LOW"),
                "D5": gov.get("data_sovereignty", {}).get("severity", "LOW"),
            },
        }

        # Route through EventBroker when available; fall back to direct SiemEmitter
        if ctx.get("_event_broker"):
            _emit(ctx, "aivss_gate", "outbound_aivss", {
                **siem_payload,
                "outbound_score": outbound_score,
                "blocked": ctx.get("_outbound_blocked", False),
            })
        else:
            # Direct emit fallback (no EventBroker configured)
            try:
                from chatbot.modules.harness_siem import SiemEmitter, SiemEvent
                from chatbot.config.settings import get_settings
                event = SiemEvent(
                    event_type="threat_assessment_complete",
                    architecture=arch_name,
                    aivss_inbound=siem_payload["aivss_inbound"],
                    aivss_internal=siem_payload["aivss_internal"],
                    aivss_outbound=siem_payload["aivss_outbound"],
                    overall_severity=siem_payload["overall_severity"],
                    top_threat=siem_payload["top_threat"],
                    governance_dims=siem_payload["governance_dims"],
                    run_id=ctx.get("_run_id", ""),
                    ts=ctx.get("_run_ts", ""),
                )
                emitter = SiemEmitter(webhook_url=get_settings().governance.siem_webhook_url)
                emitter.emit(event)
            except Exception as exc:
                _logger.warning(f"OutboundAIVSSGate SIEM emit failed (non-fatal): {exc}")

        return ctx
