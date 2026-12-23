"""
TAclaw — autonomous security assessment agent.

POST /api/v1/taclaw/run  — submit a target (directory or git URL), returns job_id
GET  /api/v1/taclaw/jobs/{job_id} — poll status/progress/result

TAclaw autonomously:
  1. Crawls the target for architecture artifacts (Terraform, CloudFormation, OpenAPI, prose)
  2. Runs each through the appropriate adapter → ArchitectureGraph
  3. Merges graphs into one composite architecture
  4. Runs the full TA pipeline (analyze + governance + export)
  5. Optionally cross-references GitHub Code Scanning alerts via POST /api/v1/enrich
"""

from __future__ import annotations

import asyncio
import json as _json_mod
import logging
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from chatbot.adapters.base import ArchitectureGraph
from chatbot.adapters.crawler import CrawledArtifact, RepoCrawler, clone_repo, validate_git_url
from chatbot.api.dependencies import verify_api_key, spend_gate
from chatbot.harness.caller_context import build_caller_context
from chatbot.api.job_store import Job, get_job_store
from chatbot.config import get_settings
from chatbot.modules.agent_passport import AgentPassport, mint_passport, validate_token as _validate_passport

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["taclaw"])


# ── request / response models ─────────────────────────────────────────────────

class TAClawRequest(BaseModel):
    target_type: Literal["directory", "git_url"] = "directory"
    target: str                                      # local path or git URL
    arch_name: Optional[str] = None                  # defaults to target basename
    ssp_profile: str = "low_risk_cloud"
    enrich_from_github: bool = False                 # cross-ref GitHub Code Scanning alerts
    github_repo: Optional[str] = None               # "owner/repo" for enrich_from_github


class TAClawJobStatus(BaseModel):
    job_id: str
    status: str                  # queued | running | completed | failed
    progress: int
    message: str
    artifacts_found: Optional[int] = None
    graphs_merged: Optional[int] = None
    gate: Optional[str] = None   # "PASS" | "BLOCK"
    arch_name: Optional[str] = None
    result: Optional[dict] = None
    error: Optional[str] = None


# ── job executor ──────────────────────────────────────────────────────────────

_VERDICT_KEYS = ("bouncer_reason", "investigation", "superseded_by")
_RUN_KEYS = ("run_id", "success", "status", "frozen", "tool_calls_made", "tokens_used", "output")  # harness synth stage


def _merge_agent_report(prev, new: dict, since: str) -> dict:
    """Keep what another writer put in the report file (the harness synth stage), but not an earlier run's verdict.
    `since` is when this job started: run results stamped before it belong to an earlier run."""
    if not isinstance(prev, dict):
        return new
    drop = _VERDICT_KEYS + (_RUN_KEYS if str(prev.get("generated_at", "")) < since else ())
    return {**{k: v for k, v in prev.items() if k not in drop}, **new}


def _supersede_incident(path: Path, job_id: str, gate: str, at: str) -> None:
    """A later run with no investigation leaves the earlier incident report in place; mark it as no longer current."""
    if not path.exists():
        return
    old = _json_mod.loads(path.read_text())
    if isinstance(old, dict):
        old["superseded_by"] = {"job_id": job_id, "gate": gate, "generated_at": at}
        path.write_text(_json_mod.dumps(old, indent=2))


async def _run_taclaw_job(
    job: Job,
    target_type: str,
    target: str,
    arch_name: str,
    ssp_profile: str,
    enrich_from_github: bool,
    github_repo: Optional[str],
    passport: Optional[AgentPassport] = None,
    passport_token: Optional[str] = None,
    caller: Optional[dict] = None,
) -> None:
    store = get_job_store()
    _tmpdir: Optional[str] = None

    # 0. Validate agent passport (defense-in-depth — token was just minted)
    _passport_valid = True
    _passport_reason = "ok"
    if passport_token:
        _passport_valid, _passport_reason, _ = _validate_passport(passport_token)
        if not _passport_valid:
            logger.warning(
                "TAclaw: passport validation failed for job %s: %s", job.job_id, _passport_reason
            )
    else:
        logger.warning("TAclaw: job %s has no passport token", job.job_id)
        _passport_valid = False
        _passport_reason = "missing_token"

    try:
        _started_at = datetime.now(timezone.utc).isoformat()
        store.update(job.job_id, status="running", progress=5, message="Preparing target")

        # 1. Resolve target directory
        if target_type == "git_url":
            _tmpdir = tempfile.mkdtemp(prefix="taclaw_")
            root = Path(_tmpdir)
            store.update(job.job_id, progress=10, message=f"Cloning {target}")
            try:
                await asyncio.get_event_loop().run_in_executor(
                    None, clone_repo, target, root
                )
            except RuntimeError as exc:
                store.update(job.job_id, status="failed", error=str(exc), progress=0)
                return
        else:
            root = Path(target)
            if not root.exists() or not root.is_dir():
                store.update(
                    job.job_id,
                    status="failed",
                    error=f"Directory not found: {target}",
                    progress=0,
                )
                return

        # 2. Crawl for artifacts
        store.update(job.job_id, progress=20, message="Crawling for artifacts")
        crawler = RepoCrawler()
        try:
            artifacts: List[CrawledArtifact] = await asyncio.get_event_loop().run_in_executor(
                None, crawler.crawl, root, (target if target_type == "git_url" else "")
            )
        except Exception as exc:
            store.update(job.job_id, status="failed", error=f"Crawl failed: {exc}", progress=0)
            return

        if not artifacts:
            store.update(
                job.job_id,
                status="failed",
                error="No architecture artifacts found. Check that the target contains .tf, .yaml, .mmd, or .md files.",
                progress=0,
                result={"artifacts_found": 0},
            )
            return

        store.update(
            job.job_id,
            progress=35,
            message=f"Found {len(artifacts)} artifact(s) — extracting architecture graphs",
        )

        # 3. Extract graphs
        graphs: List[ArchitectureGraph] = []
        for art in artifacts:
            try:
                graph = await asyncio.get_event_loop().run_in_executor(
                    None,
                    lambda a=art: a.adapter.extract(a.content, str(a.path)),
                )
                if graph.nodes:
                    graphs.append(graph)
            except Exception as exc:
                logger.warning("TAclaw: failed to extract %s: %s", art.path, exc)

        if not graphs:
            store.update(
                job.job_id,
                status="failed",
                error="All adapters produced empty graphs. Files may not contain architecture information.",
                progress=0,
                result={"artifacts_found": len(artifacts)},
            )
            return

        store.update(job.job_id, progress=50, message=f"Merging {len(graphs)} graph(s)")

        # 4. Merge graphs
        merged: ArchitectureGraph = await asyncio.get_event_loop().run_in_executor(
            None, crawler.merge_graphs, graphs
        )

        mmd_text = merged.to_mmd()

        # 4a. CI-1: derive the DETECT-SCT-008..011 flags from the repo's own workflows (deterministic).
        # A derivation fault must not stop the assessment; the flags are then simply absent.
        try:
            from chatbot.adapters.ci_workflows import derive_ci_flags as _derive_ci
            _ci_flags = (await asyncio.get_event_loop().run_in_executor(None, _derive_ci, root)).as_dict()
        except Exception as exc:
            logger.warning("TAclaw: CI flag derivation failed (%s); flags not set", type(exc).__name__)
            _ci_flags = {}

        # 4b. Pre-flight authority check (mirrors artifact.py pattern)
        from chatbot.harness.governance import get_governance_adapter as _get_gov
        _gov = _get_gov()
        _preflight_sig = _gov.check_preflight(merged)
        if _preflight_sig.preflight.get("blocked", False):
            store.update(
                job.job_id,
                status="failed",
                error=_preflight_sig.preflight.get("reason", "Pre-flight authority check failed"),
                progress=0,
            )
            return

        # 5. Smart routing — decide mode before harness runs
        from chatbot.harness.smart_router import select_mode as _select_mode
        from chatbot.config import get_settings
        settings = get_settings()
        report_dir = Path(settings.system.report_dir) / arch_name

        routing = _select_mode(arch_name)
        routing_mode = routing.mode

        # brain_fast: collect annotations then run api_only — brain informs routing,
        # never replaces the pipeline. The minimum output is always a fresh TM.
        _brain_annotations = None
        if routing_mode == "brain_fast":
            try:
                from chatbot.api.routes.streaming import _get_brain_annotations
                _brain_annotations = _get_brain_annotations(arch_name)
            except Exception:
                pass
            routing_mode = "api_only"
            logger.info("TAclaw: brain_fast → api_only for %s (annotations: %s)",
                        arch_name, "yes" if _brain_annotations else "no match")

        _blocked_exc = None  # set if BlockedPipelineError is raised
        store.update(job.job_id, progress=55, message=f"Running TA pipeline [{routing_mode}]")

        mmd_tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".mmd", delete=False, encoding="utf-8"
        )
        mmd_tmp.write(mmd_text)
        mmd_tmp.close()
        mmd_path = Path(mmd_tmp.name)

        try:
            from chatbot.harness.controller import ThreatAssessorHarness, PipelineRequest, BlockedPipelineError

            _routed_model = routing.model_id
            _agent_models = (
                {a: _routed_model for a in
                 ["architect", "tester", "red_team", "purple_team", "blackhat", "moe_orchestrator"]}
                if _routed_model else None
            )
            if _routed_model:
                logger.warning(
                    "TAclaw smart_router: %s → mode=%s model=%s (%s)",
                    arch_name, routing_mode, routing.model_alias, _routed_model,
                )

            def _run_pipeline():
                harness = ThreatAssessorHarness()
                req = PipelineRequest(
                    architecture_path=str(mmd_path),
                    report_dir=str(report_dir),
                    ssp_profile=ssp_profile,
                    architecture_name=arch_name,
                    enable_moe=routing_mode == "full_moe",
                    enable_scrum_master=routing_mode == "full_moe",
                    agent_models=_agent_models,
                    metadata={
                        # caller_id/session_id/source: without these the run reaches Langfuse
                        # with no user or session (found in the 2026-11-21 live check).
                        **(caller or {}),
                        "routing_mode": routing_mode,
                        "agent_passport_status": "valid" if _passport_valid else _passport_reason,
                        "agent_passport_id": passport.passport_id() if passport else "",
                        "_preflight_blocked": False,
                        "_source_trust": getattr(merged, "source_trust", "unverified"),
                        "_preflight_signals": _preflight_sig.preflight,
                        "_ci_flags": _ci_flags,
                    },
                )
                return harness.run_typed(req)

            store.update(job.job_id, progress=60, message=f"TA pipeline running [{routing_mode}]")
            pipeline_result = await asyncio.get_event_loop().run_in_executor(None, _run_pipeline)
            gate = "PASS"
        except Exception as exc:
            if "BlockedPipelineError" in type(exc).__name__ or "blocked" in str(exc).lower():
                gate = "BLOCK"
                pipeline_result = None
                _blocked_exc = exc  # preserve for investigation context
                logger.warning("TAclaw: pipeline blocked for %s: %s", arch_name, exc)
            else:
                store.update(job.job_id, status="failed", error=f"Pipeline failed: {exc}", progress=0)
                return
        finally:
            mmd_path.unlink(missing_ok=True)

        store.update(job.job_id, progress=83, message="Scoring TATB rubric")

        # 6a. Fetch TATB scores for this arch (non-fatal)
        tatb_scores: dict | None = None
        try:
            import importlib.util as _ilu
            import json as _json
            _skill_path = Path(__file__).parent.parent.parent.parent / ".claude/skills/tatb-score/scripts/tatb-score.py"
            if _skill_path.exists() and (report_dir / "ground_truth.json").exists():
                _spec = _ilu.spec_from_file_location("tatb_score_skill", _skill_path)
                _mod = _ilu.module_from_spec(_spec)
                _spec.loader.exec_module(_mod)
                _gt = _json.loads((report_dir / "ground_truth.json").read_text())
                _gov = _json.loads((report_dir / "governance_signals.json").read_text()) if (report_dir / "governance_signals.json").exists() else None
                _moe = _json.loads((report_dir / "07_moe_orchestrator.json").read_text()) if (report_dir / "07_moe_orchestrator.json").exists() else None
                _sm  = _json.loads((report_dir / "08_scrum_master.json").read_text()) if (report_dir / "08_scrum_master.json").exists() else None
                _tech_ids: set = set()
                for _ap in _gt.get("expected_attack_paths", []):
                    _tech_ids.update(_ap.get("techniques", []))
                _mitre_mits, _mit_names = _mod.fetch_mitre(list(_tech_ids))
                _t = _mod.score_threat(_gt)
                _ttp = _mod.score_ttp(_gt, _moe, _mitre_mits, _mit_names)
                _r = _mod.score_risk(_gt, _gov)
                _p = _mod.score_plan(_gt, _sm)
                _valid = [s["score"] for s in [_t, _ttp, _r, _p] if isinstance(s, dict) and s.get("score") is not None]
                tatb_scores = {"architectures": [{"name": arch_name, "overall": round(sum(_valid) / len(_valid)) if _valid else None, "threat": _t.get("score"), "ttp": _ttp.get("score"), "risk": _r.get("score"), "plan": _p.get("score")}]}
        except Exception as exc:
            logger.warning("TAclaw: tatb scoring failed (non-fatal): %s", exc)

        # 6b-pre. If passport was invalid, stamp identity.agent_passport_invalid into
        # governance_signals.json before build_export() reads it — so the DETECT-AGT-001
        # rule can fire from the export bundle's governance section.
        if not _passport_valid:
            _gov_path = report_dir / "governance_signals.json"
            if _gov_path.exists():
                try:
                    import json as _json_gov
                    _gov_data = _json_gov.loads(_gov_path.read_text())
                    _gov_data.setdefault("identity", {})["agent_passport_invalid"] = True
                    _gov_data["identity"]["agent_passport_reason"] = _passport_reason
                    _gov_path.write_text(_json_gov.dumps(_gov_data, indent=2))
                except Exception:
                    pass

        store.update(job.job_id, progress=85, message="Building export bundle")

        # 6b. Build export bundle
        export_data: dict = {}
        try:
            from chatbot.modules.ta_exporter import build_export
            # Enrich brain annotations with confirmed/novel/diverged if available
            if _brain_annotations:
                try:
                    import json as _json
                    _gt = _json.loads((report_dir / "ground_truth.json").read_text())
                    from chatbot.api.routes.streaming import _enrich_brain_annotations
                    _brain_annotations = _enrich_brain_annotations(_brain_annotations, _gt)
                except Exception:
                    pass
            export_data = build_export(
                arch_name, report_dir,
                tatb_scores=tatb_scores,
                brain_annotations=_brain_annotations,
            )
        except Exception as exc:
            logger.warning("TAclaw: export bundle failed: %s", exc)
            export_data = {"gate": {"result": gate}}

        # 6c. Inject agent passport provenance into export bundle
        if passport:
            export_data.setdefault("provenance", {})["agent_passport"] = passport.to_provenance()

        # Override gate from pipeline if we got a BLOCK exception
        if gate == "BLOCK":
            export_data.setdefault("gate", {})["result"] = "BLOCK"

        # 7. Auto brain-ingest (incremental — skips if arch already in corpus)
        store.update(job.job_id, progress=90, message="Ingesting into TA Brain")
        brain_insight: dict = {}
        try:
            from chatbot.modules.ta_brain_builder import build_brain
            from chatbot.modules.ta_brain_query import query_brain

            root_report_dir = Path(get_settings().system.report_dir)
            await asyncio.get_event_loop().run_in_executor(
                None,
                lambda: build_brain(report_dir=root_report_dir, incremental=True),
            )

            # 8. Infer from newly-learned patterns
            brain_insight = await asyncio.get_event_loop().run_in_executor(
                None,
                lambda: query_brain(mode="infer", arch_name=arch_name, caller_type="taclaw"),
            )

            # 8a. Build brain_quality from Brier scores for matched pattern
            _patterns = brain_insight.get("patterns_fired", [])
            if _patterns:
                try:
                    from chatbot.modules.ta_brain_benchmarks import BENCHMARKS_PATH
                    import json as _json2
                    if BENCHMARKS_PATH.exists():
                        _bscores = _json2.loads(BENCHMARKS_PATH.read_text()).get("brier_scores", {})
                        _pat_id = _patterns[0]
                        if _pat_id in _bscores:
                            _bs = _bscores[_pat_id]
                            export_data["brain_quality"] = {
                                "pattern_id": _pat_id,
                                "arch_type": _bs.get("arch_type", ""),
                                "brier_combined": _bs.get("brier_combined"),
                                "brier_technique": _bs.get("brier_technique"),
                                "brier_control": _bs.get("brier_control"),
                                "benchmark_confidence": _bs.get("benchmark_confidence_brier"),
                                "samples_used": _bs.get("samples_used", 0),
                            }
                except Exception:
                    pass

        except Exception as exc:
            logger.warning("TAclaw: brain ingest/infer failed (non-fatal): %s", exc)

        # 9. Managed investigation agent — activates only on gate=BLOCK
        investigation: dict = {}
        if gate == "BLOCK":
            store.update(job.job_id, progress=95, message="Running investigation agent")
            try:
                from chatbot.agents.managed.registry import get_registry

                # Build investigation context from blocked exception + merged graph metadata
                _bouncer_reason = getattr(_blocked_exc, "reason", "unknown") if _blocked_exc else "unknown"
                _blocked_ctx    = getattr(_blocked_exc, "ctx",    None)  if _blocked_exc else None
                _detect_summary = getattr(_blocked_ctx, "detect_summary", {}) if _blocked_ctx else {}
                _fired_rules    = _detect_summary.get("rules_fired", [])
                _max_sev        = next(
                    (r.get("severity", "") for r in _fired_rules if isinstance(r, dict)),
                    "",
                ) if _fired_rules and isinstance(_fired_rules[0], dict) else ""
                _fired_ids = [
                    r["rule_id"] if isinstance(r, dict) else str(r)
                    for r in _fired_rules
                ]

                inv_context = {
                    "job_id":             job.job_id,
                    "caller_id":          (caller or {}).get("caller_id", ""),
                    "arch_name":          arch_name,
                    "arch_type":          merged.adapter_metadata.get("primary_arch_type", ""),
                    "gate":               "BLOCK",
                    "bouncer_reason":     _bouncer_reason,
                    "fired_detect_rules": _fired_ids,
                    "max_severity":       _max_sev,
                    "pipeline_result":    {},
                }

                investigator = get_registry().get("taclaw_investigator")
                if investigator:
                    inv_result = await asyncio.get_event_loop().run_in_executor(
                        None, investigator.run, inv_context
                    )
                    if inv_result.success:
                        investigation = inv_result.output
                        investigation["_agent_meta"] = {
                            "tool_calls_made": inv_result.tool_calls_made,
                            "tokens_used":     inv_result.tokens_used,
                            "jev_gate_passed": inv_result.jev_gate_passed,
                        }
                    else:
                        investigation = {"skipped": True, "reason": inv_result.skip_reason}
            except Exception as exc:
                logger.warning("TAclaw: investigation agent failed (non-fatal): %s", exc)
                investigation = {"error": str(exc)}

        # Persist agent report: report/<agent_id>/<arch_name>.json
        # Structure: one subfolder per agent; one file per triggering incident.
        try:
            _agent_id = "taclaw_investigator" if investigation else "taclaw"
            _agent_dir = Path(get_settings().system.report_dir) / _agent_id
            _agent_dir.mkdir(parents=True, exist_ok=True)
            _tr_path = _agent_dir / f"{arch_name}.json"
            _tr_data: dict = {
                "agent_id": _agent_id,
                "arch_name": arch_name,
                "gate": gate,
                "routing_mode": routing_mode,
                "generated_at": datetime.now(timezone.utc).isoformat(),
            }
            if gate == "BLOCK":
                _tr_data["bouncer_reason"] = _bouncer_reason
                if investigation:
                    _tr_data["investigation"] = investigation
            # The harness synth stage may already have written this file (agent facts);
            # keep those keys and add the route's.
            try:
                _prev = _json_mod.loads(_tr_path.read_text()) if _tr_path.exists() else {}
                _tr_data = _merge_agent_report(_prev, _tr_data, _started_at)
            except Exception:
                pass
            _tr_path.write_text(_json_mod.dumps(_tr_data, indent=2))
            if _agent_id == "taclaw":
                _supersede_incident(_agent_dir.parent / "taclaw_investigator" / f"{arch_name}.json",
                                    job.job_id, gate, _tr_data["generated_at"])
        except Exception as _exc:
            logger.warning("TAclaw: agent report write failed (non-fatal): %s", _exc)

        store.update(
            job.job_id,
            status="completed",
            progress=100,
            message=f"TAclaw complete — gate={gate}, mode={routing_mode}, arch='{arch_name}'",
            result={
                "arch_name": arch_name,
                "gate": gate,
                "routing_mode": routing_mode,
                "passport_id": passport.passport_id() if passport else None,
                "artifacts_found": len(artifacts),
                "graphs_merged": len(graphs),
                "composite_nodes": len(merged.nodes),
                "composite_edges": len(merged.edges),
                "source_formats": merged.adapter_metadata.get("source_formats", []),
                "export": export_data,
                "adapter_metadata": merged.adapter_metadata,
                "brain_insight": brain_insight,
                "investigation": investigation,
            },
        )

    except Exception as exc:
        logger.exception("TAclaw job %s unexpected failure", job.job_id)
        store.update(job.job_id, status="failed", error=str(exc), progress=0)
    finally:
        if _tmpdir:
            import shutil
            shutil.rmtree(_tmpdir, ignore_errors=True)


# ── endpoints ─────────────────────────────────────────────────────────────────

@router.post("/taclaw/run", dependencies=[Depends(verify_api_key), Depends(spend_gate("taclaw-run"))])
async def taclaw_run(body: TAClawRequest, request: Request):
    """
    Submit a TAclaw autonomous security assessment job.

    Crawls the target (local directory or git URL), extracts architecture graphs,
    merges them, runs the full TA pipeline, and returns a job_id to poll.

    Poll GET /api/v1/taclaw/jobs/{job_id} for status and result.
    """
    if body.target_type == "git_url":
        if not body.target.startswith(("https://", "git@", "http://")):
            raise HTTPException(status_code=400, detail="git_url must start with https://, http://, or git@")
        try:
            validate_git_url(body.target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"git_url rejected: {exc}")
    else:
        root = Path(body.target)
        if not root.exists():
            raise HTTPException(status_code=400, detail=f"Directory not found: {body.target}")
        if not root.is_dir():
            raise HTTPException(status_code=400, detail=f"Target must be a directory: {body.target}")

    arch_name = body.arch_name or Path(body.target).stem.replace(" ", "_") or "taclaw_assessment"
    # Sanitize
    arch_name = "".join(c if c.isalnum() or c in "_-" else "_" for c in arch_name)[:64]

    store = get_job_store()
    job = store.create()
    store.update(
        job.job_id,
        message=f"TAclaw queued for {body.target_type}: {body.target[:60]}",
    )

    # Mint agent passport at job creation — gives every TAclaw run a signed identity token
    _passport, _passport_token = mint_passport(
        caller="taclaw",
        target=arch_name,
        job_id=job.job_id,
    )

    asyncio.create_task(
        _run_taclaw_job(
            job=job,
            target_type=body.target_type,
            target=body.target,
            arch_name=arch_name,
            ssp_profile=body.ssp_profile,
            enrich_from_github=body.enrich_from_github,
            github_repo=body.github_repo,
            passport=_passport,
            passport_token=_passport_token,
            caller=build_caller_context(
                request.headers, request.client.host if request.client else None, "taclaw"),
        )
    )

    return {
        "job_id": job.job_id,
        "status": "queued",
        "arch_name": arch_name,
        "target": body.target,
        "target_type": body.target_type,
        "passport_id": _passport.passport_id(),
        "poll_url": f"/api/v1/taclaw/jobs/{job.job_id}",
    }


@router.get("/taclaw/jobs", dependencies=[Depends(verify_api_key)])
async def taclaw_jobs_list():
    """List all active TAclaw jobs (queued, running, completed, failed) within TTL window."""
    store = get_job_store()
    jobs = store.list_all()
    def _investigation_summary(result: dict) -> dict:
        inv = result.get("investigation", {})
        if not inv or inv.get("skipped") or "error" in inv:
            return {}
        return {
            "block_summary": inv.get("block_summary", ""),
            "remediation_steps": inv.get("remediation_steps", []),
            "confidence": inv.get("confidence", ""),
            "agent_meta": inv.get("_agent_meta", {}),
        }

    def _brain_summary(result: dict) -> dict:
        bi = result.get("brain_insight", {})
        if not bi or not bi.get("had_match"):
            return {}
        preds = bi.get("predictions", {})
        return {
            "had_match": True,
            "confidence": bi.get("confidence", 0.0),
            "top_techniques": [t["id"] for t in preds.get("technique_top", [])[:3]],
            "detect_rules": preds.get("detect_rules", [])[:3],
            "aivss_floor": preds.get("aivss_floor"),
        }

    return {
        "jobs": [
            {
                "job_id": j.job_id,
                "status": j.status,
                "progress": j.progress,
                "message": j.message,
                "error": j.error,
                "arch_name": (j.result or {}).get("arch_name") if j.result else None,
                "artifacts_found": (j.result or {}).get("artifacts_found") if j.result else None,
                "graphs_merged": (j.result or {}).get("graphs_merged") if j.result else None,
                "composite_nodes": (j.result or {}).get("composite_nodes") if j.result else None,
                "gate": (j.result or {}).get("gate") if j.result else None,
                "source_formats": (j.result or {}).get("source_formats", []) if j.result else [],
                "brain_insight": _brain_summary(j.result or {}) if j.result else {},
                "investigation": _investigation_summary(j.result or {}) if j.result else {},
                "created_at": j.created_at,
                "updated_at": j.updated_at,
            }
            for j in sorted(jobs, key=lambda x: x.created_at, reverse=True)
        ],
        "total": len(jobs),
    }


@router.get("/taclaw/jobs/{job_id}", dependencies=[Depends(verify_api_key)])
async def taclaw_job_status(job_id: str) -> TAClawJobStatus:
    """Poll TAclaw job status. status ∈ {queued, running, completed, failed}."""
    store = get_job_store()
    job = store.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")

    result = job.result or {}
    return TAClawJobStatus(
        job_id=job.job_id,
        status=job.status,
        progress=job.progress,
        message=job.message,
        artifacts_found=result.get("artifacts_found"),
        graphs_merged=result.get("graphs_merged"),
        gate=result.get("gate"),
        arch_name=result.get("arch_name"),
        result=result if job.status == "completed" else None,
        error=job.error,
    )
