"""
ThreatAssessor Export Bundle — ta_export.json

Produces a single, versioned JSON file from all artefacts for one architecture.
Schema: ta-export/1.0

Consumers:
  - CI/CD gate: read gate.result (PASS|BLOCK|NOT ASSESSED) + gate.blocking_signals
  - Downstream threat tools: read otm.threats / otm.mitigations (OTM-compatible)
  - SIEM/SOAR: read detect_findings (OCSF DetectionFinding 2004)
  - Dashboards: read assessment, tatb, governance
  - MCP tool: export_assessment → returns this bundle as JSON
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from chatbot.modules.review_coverage import review_coverage


# ── helpers ──────────────────────────────────────────────────────────────────

def _read_json(path: Path) -> Dict:
    if path.exists():
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _read_ocsf(path: Path) -> List[Dict]:
    """Read ocsf_findings.json — may be a list or {findings: [...]}."""
    d = _read_json(path)
    if isinstance(d, list):
        return d
    return d.get("findings", [])


# ── section builders ──────────────────────────────────────────────────────────

def _build_architecture(arch_name: str, gt: Dict) -> Dict:
    meta = gt.get("metadata", {})
    return {
        "name":         arch_name,
        "type":         meta.get("architecture_type", "unknown"),
        "node_count":   meta.get("node_count", 0),
        "edge_count":   meta.get("edge_count", 0),
        "ssp_profile":  meta.get("ssp_profile", ""),
        "run_id":       meta.get("run_id", ""),
        # Engine Item 10.3: propagate pipeline provenance into export bundle
        "generated_by": meta.get("generated_by", "parser"),
        "pipeline_mode": meta.get("routing_mode") or meta.get("pipeline_mode") or "api_only",
        "source_trust": meta.get("source_trust", "unverified"),
    }


def _not_assessed_reasons(gt: Dict, gov: Dict) -> List[str]:
    """Why nothing was reviewed. Any one of these means the gate cannot answer PASS (CI-3)."""
    reasons = []
    if not (gt.get("metadata") or {}).get("node_count"):
        reasons.append("no components could be read from the diagram")
    elif not gt.get("expected_attack_paths"):
        reasons.append("the analysis found no attack paths")
    if not gov:
        reasons.append("the governance screen did not run")
    return reasons


def _build_gate(gt: Dict, gov: Dict, ocsf: List[Dict], moe: Optional[Dict] = None) -> Dict:
    exp = gov.get("exploitation", {})
    blocked = exp.get("blocked", False) or exp.get("severity") == "CRITICAL"
    risk = gov.get("overall_risk_level", "UNKNOWN")

    blocking = []
    if exp.get("severity") == "CRITICAL":
        blocking.append(f"exploitation.severity=CRITICAL")
    if gov.get("sovereignty", {}).get("flagged"):
        blocking.append("sovereignty.flagged=true")
    for f in ocsf:
        sev = str(f.get("severity") or "").upper()
        rule = f.get("unmapped", {}).get("rule_id", "")
        if sev in ("CRITICAL", "HIGH") and rule:
            blocking.append(f"detect:{rule}")

    reasons = _not_assessed_reasons(gt, gov)
    return {
        "result":           "BLOCK" if blocked else "NOT ASSESSED" if reasons else "PASS",
        "not_assessed":     reasons,
        "risk_level":       risk,
        "blocking_signals": list(dict.fromkeys(blocking)),  # dedupe, preserve order
        "warnings":         _review_warnings(moe),
    }


def _review_warnings(moe: Optional[Dict]) -> List[str]:
    """Critics that gave no answer: said on the gate, but a missing review does not block."""
    coverage = review_coverage((moe or {}).get("expert_validations"))
    return [f"critic_not_assessed:{name}" for name in coverage["failed"]]


def _attack_paths(gt: Dict) -> List[Dict]:
    """The engine writes `expected_attack_paths`; older/hand-built inputs use `attack_paths`."""
    return gt.get("expected_attack_paths") or gt.get("attack_paths") or []


def _techniques(gt: Dict) -> List[str]:
    """Flat technique list: engine output has none, so union the per-path techniques (sorted, unique)."""
    flat = gt.get("techniques")
    if isinstance(flat, list) and flat:
        return flat
    return sorted({t for ap in _attack_paths(gt) for t in ap.get("techniques", []) if isinstance(t, str)})


def _val_pct(gt: Dict, val: Dict):
    if val.get("val_pct") is not None:
        return val["val_pct"]
    tv = gt.get("technique_validation") or []
    return round(100 * sum(1 for v in tv if v.get("valid")) / len(tv), 1) if tv else None


def _confidence(gt: Dict):
    c = gt.get("confidence")
    if c is None:
        c = (gt.get("confidence_breakdown") or {}).get("final")
    return c


def _build_assessment(gt: Dict) -> Dict:
    aps = _attack_paths(gt)
    techs = _techniques(gt)
    controls = gt.get("control_recommendations", [])
    val = gt.get("validation", {}) or gt.get("validation_report", {}) or {}
    meta = gt.get("metadata", {})

    return {
        "risk_score_before":   gt.get("residual_risk_before") or gt.get("residual_risks_before") or None,
        "risk_score_after":    gt.get("residual_risk_after") or gt.get("residual_risks_after") or None,
        "confidence":          _confidence(gt),
        "val_pct":             _val_pct(gt, val),
        # Engine Item 10.3: pipeline provenance on assessment findings
        "pipeline_mode":       meta.get("routing_mode") or meta.get("pipeline_mode") or "api_only",
        "generated_by":        meta.get("generated_by", "parser"),
        "attack_paths": [
            {
                "id":         ap.get("id"),
                "entry":      ap.get("entry"),
                "target":     ap.get("target"),
                "criticality": ap.get("criticality_tier") or ap.get("criticality"),
                "techniques": ap.get("techniques", [])[:10],
                "hop_count":  ap.get("hop_count"),
            }
            for ap in aps
        ],
        "mitre_techniques":    techs if isinstance(techs, list) else [],
        "controls_recommended": [
            {
                "control":  c.get("control"),
                "priority": c.get("priority"),
                "score":    c.get("score"),
            }
            for c in controls[:20]
        ],
    }


def _build_tatb(tatb_scores: Optional[Dict], arch_name: str) -> Dict:
    if not tatb_scores:
        return {}
    archs = tatb_scores.get("architectures", [])
    row = next((a for a in archs if a.get("name") == arch_name), None)
    if not row:
        return {}
    return {
        "threat":  row.get("threat"),
        "ttp":     row.get("ttp"),
        "risk":    row.get("risk"),
        "plan":    row.get("plan"),
        "overall": row.get("overall"),
        "integrity": row.get("integrity"),
    }


def _build_governance(gov: Dict) -> Dict:
    aivss = gov.get("aivss", {})
    return {
        "aivss_composite":    aivss.get("overall", {}).get("composite"),
        "outbound_composite": aivss.get("outbound", {}).get("composite"),
        "risk_level":         gov.get("overall_risk_level"),
        "signals": {
            "exploitation_severity": gov.get("exploitation", {}).get("severity"),
            "manipulation_severity": gov.get("manipulation", {}).get("severity"),
            "leakage_flagged":       gov.get("leakage", {}).get("flagged"),
            "sovereignty_flagged":   gov.get("sovereignty", {}).get("flagged"),
            "cross_boundary_nodes":  gov.get("sovereignty", {}).get("cross_boundary_nodes", []),
        },
    }


def _build_posture_signal(gt: Dict, gov: Dict) -> Optional[Dict]:
    """Jev Phase 2 ❽: CISO risk posture noul.
    Returns {noul, consistent, ts} or None when Jev disabled/unreachable.
    """
    try:
        from chatbot.modules.jev_client import get_jev_client, jev_threshold
        _jev = get_jev_client()
        if not _jev.is_enabled("EXPORT_POSTURE"):
            return None

        meta = gt.get("metadata", {})
        arch_type = meta.get("architecture_type", "generic")
        techs = _techniques(gt)
        aps = _attack_paths(gt)
        critical_count = sum(
            1 for ap in aps
            if (ap.get("criticality_tier") or "").lower() in ("critical", "high")
        )
        aivss = gov.get("aivss", {})
        risk_composite = aivss.get("overall", {}).get("composite")
        risk_level = gov.get("overall_risk_level", "unknown")

        state = {
            "arch_type": arch_type,
            "technique_count": len(techs),
            "attack_path_count": len(aps),
            "critical_path_count": critical_count,
            "risk_level": risk_level,
            "risk_composite": risk_composite,
        }
        answers = _jev.ask(
            state=state,
            questions={
                "posture_consistent": {
                    "type": "noul",
                    "instructions": (
                        f"Is this {arch_type} architecture's overall threat profile "
                        f"({len(aps)} attack paths, {critical_count} critical/high, "
                        f"risk level {risk_level}) consistent with an appropriate "
                        "security posture for its deployment context?"
                    ),
                }
            },
        )
        noul = answers.get("posture_consistent", {}).get("noul")
        if noul is None:
            return None

        return {
            "noul": round(float(noul), 4),
            "consistent": float(noul) >= jev_threshold("EXPORT_POSTURE"),
            "ts": datetime.now(timezone.utc).isoformat(),
        }
    except Exception:
        return None


def _build_moe_consensus(moe: Dict) -> Dict:
    if not moe:
        return {}
    coverage = review_coverage(moe.get("expert_validations"))
    confidence = moe.get("confidence")
    if isinstance(confidence, dict):
        confidence = confidence.get("final")
    return {
        # null when a core critic gave no answer: the figure would be the engine's, not the critics'
        "confidence":        None if coverage["core_missing"] else confidence,
        "redesign_required": moe.get("redesign_required", False),
        "review_coverage":   coverage,
        "critics": {
            k: {
                "status":     v.get("validation_status"),
                "confidence_adjustment": v.get("confidence_adjustment"),
                "top_gap":    _gap_text((v.get("gaps") or [None])[0]),
            }
            for k, v in (moe.get("expert_validations") or {}).items()
        },
    }


def _gap_text(gap) -> Optional[str]:
    if isinstance(gap, dict):
        return gap.get("description")
    return str(gap) if gap else None


def _build_otm(gt: Dict, arch_name: str) -> Dict:
    """
    OTM-compatible section.
    Maps TA artefacts to Open Threat Model (OTM) concepts:
      assets     → parsed_nodes from metadata
      threats    → attack_paths
      mitigations → control_recommendations
    """
    meta = gt.get("metadata", {})
    nodes = meta.get("parsed_nodes", {})

    assets = [
        {"id": k, "name": v.get("label", k), "type": v.get("shape", "component")}
        for k, v in nodes.items()
    ]

    aps = _attack_paths(gt)
    threats = [
        {
            "id":          ap.get("id", f"TH-{i+1:03d}"),
            "name":        f"{ap.get('entry','?')} → {ap.get('target','?')}",
            "description": ap.get("rationale", ""),
            "risk":        ap.get("criticality_tier") or ap.get("criticality"),
            "mitre_techniques": ap.get("techniques", []),
            "affected_assets":  list({n for n in (ap.get("path") or "").split("→") if n.strip()})
                                if isinstance(ap.get("path"), str) else [],
        }
        for i, ap in enumerate(aps)
    ]

    controls = gt.get("control_recommendations", [])
    mitigations = [
        {
            "id":          f"MIT-{i+1:03d}",
            "name":        c.get("control", ""),
            "priority":    c.get("priority"),
            "mitre_mitigations": [(m.get("id") if isinstance(m, dict) else m) for m in (c.get("mitigations") or [])
                                  if (m.get("id") if isinstance(m, dict) else m)],  # engine writes plain "M1015" strings
        }
        for i, c in enumerate(controls[:20])
    ]

    return {
        "otm_version": "0.2.0",
        "project":     {"name": arch_name, "id": arch_name},
        "assets":      assets,
        "threats":     threats,
        "mitigations": mitigations,
    }


# ── main export ───────────────────────────────────────────────────────────────

def build_export(
    arch_name: str,
    report_dir: Path,
    tatb_scores: Optional[Dict] = None,
    brain_quality: Optional[Dict] = None,
    brain_annotations: Optional[Dict] = None,
    tawatch_annotations: Optional[Dict] = None,
    promptintel_translations: Optional[list] = None,
) -> Dict[str, Any]:
    """
    Assemble ta_export.json for one architecture.

    Args:
        arch_name:          Architecture directory name.
        report_dir:         Path to report/<arch_name>/.
        tatb_scores:        Optional pre-fetched tatb-corpus response dict.
        brain_quality:      Optional Brier calibration dict from post-ingest query.
        brain_annotations:  Optional brain routing annotation: expected/confirmed/novel/diverged
                            technique sets produced when brain_fast routing was selected.
                            Present only on brain_fast-routed runs; absent otherwise.

    Returns:
        Export bundle dict (schema ta-export/1.0).
    """
    gt  = _read_json(report_dir / "ground_truth.json")
    gov = _read_json(report_dir / "governance_signals.json")
    moe = _read_json(report_dir / "07_moe_orchestrator.json")
    ocsf = _read_ocsf(report_dir / "ocsf_findings.json")

    export = {
        "schema":       "ta-export/1.0",
        "exported_at":  datetime.now(timezone.utc).isoformat(),
        "architecture": _build_architecture(arch_name, gt),
        "gate":         _build_gate(gt, gov, ocsf, moe),
        "assessment":   _build_assessment(gt),
        "tatb":         _build_tatb(tatb_scores, arch_name),
        "brain_quality": brain_quality or {},
        "governance":   _build_governance(gov),
        "posture_signal": _build_posture_signal(gt, gov),
        "moe_consensus": _build_moe_consensus(moe),
        "detect_findings": [f for f in ocsf if f.get("class_uid") == 2004],
        "security_findings": [f for f in ocsf if f.get("class_uid") == 2001],
        "otm":          _build_otm(gt, arch_name),
    }
    # PromptIntel citations (PI-1): ids/versions/URLs only, no feed content (licence, Entry 267)
    try:
        from chatbot.modules.promptintel import export_block
        fired = [f.get("unmapped", {}).get("rule_id") for f in export["detect_findings"]]
        pi_block = export_block([r for r in fired if r], promptintel_translations)
        if pi_block:
            export["promptintel"] = pi_block
    except Exception:
        pass

    if brain_annotations:
        export["brain_annotations"] = brain_annotations

    # TAwatch — real-world incident correlation (populated when corpus is loaded)
    if tawatch_annotations:
        export["threat_watch"] = tawatch_annotations
    else:
        try:
            from chatbot.modules.tawatch import get_tawatch
            tw = get_tawatch()
            if tw.corpus_loaded:
                gt = export.get("assessment", {})
                sector = gt.get("sector") or ""
                models = [c.get("name", "") for c in gt.get("components", []) if c.get("type") == "llm"]
                model_fam = models[0].lower() if models else None
                is_agentic = export.get("architecture", {}).get("is_agentic", False)
                matches = tw.match_architecture(sector=sector or None, model_family=model_fam, is_agentic=is_agentic)
                sector_prof = tw.sector_risk_profile(sector) if sector else {}
                export["threat_watch"] = {
                    "matched_incidents":    [m["id"] for m in matches[:5]],
                    "match_count":          len(matches),
                    "sector_incident_rate": sector_prof.get("incident_count", 0),
                    "sector_top_tactics":   sector_prof.get("top_tactics", []),
                    "mean_sophistication":  sector_prof.get("mean_sophistication"),
                    "corpus_size":          tw.incident_count,
                }
        except Exception:
            pass

    # LG-5 (Entry 329): the export is the file that gets shared; a secret that came in through a diagram label or an
    # IaC value must not leave inside it. Known values and key shapes are replaced; the schema is unchanged.
    from agentic.redact import redact_obj
    export, _removed = redact_obj(export)
    if _removed:
        import logging
        logging.getLogger(__name__).warning("ta-export %s: %d secret value(s) redacted (%s)", arch_name, len(_removed), ", ".join(sorted(set(_removed))))
    # LG-8: text that looks like a secret nobody registered is flagged for a human, never rewritten (kinds and counts only)
    from agentic.redact import suspicious
    _sus = suspicious(json.dumps(export, default=str))
    if _sus:
        import logging
        logging.getLogger(__name__).warning("ta-export %s: %d string(s) look like unregistered secrets (%s); review", arch_name, len(_sus), ", ".join(sorted({k for k, _ in _sus})))

    # TAchannel:out stamp (CH-4): record only, the bundle itself is unchanged (schema 1.0)
    from chatbot.adapters.channel import stamp
    stamp(json.dumps(export, sort_keys=True, default=str).encode(), channel="ta-export",
          fmt="ta-export/1.0", destination=f"report:{arch_name}")

    return export


def save_export(arch_name: str, report_dir: Path, tatb_scores: Optional[Dict] = None) -> Path:
    """Write ta_export.json to report_dir. Returns the path."""
    bundle = build_export(arch_name, report_dir, tatb_scores)
    out = report_dir / "ta_export.json"
    with open(out, "w") as f:
        json.dump(bundle, f, indent=2)
    return out
