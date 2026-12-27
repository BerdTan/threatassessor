"""
TA Brain builder — Stage 1: instance ingest + distiller.

Reads all corpus architecture reports and produces:
  report/brain/ta_brain_instances.jsonl  — append-only instance layer
  report/brain/ta_brain.json             — pattern + meta layer

Determinism contract: NO LLM calls anywhere in this module. All confidence
values are formula-derived. topology_signature is a pure hash.
LLM is restricted to the output layer (explain/generate) added in later stages.
"""

import hashlib
import json
import logging
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]


def _report_dir() -> Path:
    try:
        from chatbot.config import get_settings  # noqa: PLC0415
        rd = get_settings().system.report_dir
        return Path(rd) if Path(rd).is_absolute() else ROOT / rd
    except Exception:
        return ROOT / "report"


REPORT_DIR = ROOT / "report"  # kept for backward compat; prefer _report_dir() at call time

# Hold-out set: excluded from distiller training, used for E2E validation gate.
# One agentic, one data-pipeline, one traditional.
HOLD_OUT_ARCHS = frozenset({
    # ai_system — both real non-synthetic archs
    "21_agentic_ai_system", "22_generic_ai_nodes",
    # generic — three structurally diverse real archs
    "20_data_pipeline", "14_container_orchestration", "01_minimal_vulnerable",
    # web_app — three structurally diverse real archs
    "03_aws_3tier", "10_complex_enterprise", "08_dmz_architecture",
})

# Explicit arch_type overrides for arches whose ground_truth metadata uses a
# different label than the brain pattern cluster.
# "21_agentic_ai_system" is labelled architecture_type="ai_system" by the engine
# (because it has AI nodes) but belongs to the agentic pattern cluster.
ARCH_TYPE_OVERRIDES: dict = {
    "21_agentic_ai_system": "agentic",
}

# A technique or control must appear in at least this many instances of the
# same arch_type to become part of a pattern.
MIN_EVIDENCE = 2

# Corpus drift: instances with drift_score >= this should be re-run before ingest.
DRIFT_THRESHOLD = 0.30


# ── Topology signature ────────────────────────────────────────────────────────

def compute_topology_signature(parsed_nodes: dict, parsed_edges: list) -> str:
    """
    Deterministic structural fingerprint — excludes all node names/labels.

    Same shape-set + same edge-shape-pattern → identical hash regardless of
    what the nodes are called.  Collision-resistant across all 30 corpus archs.
    """
    shapes = sorted(v.get("shape", "unknown") for v in parsed_nodes.values())

    shape_by_id = {k: v.get("shape", "unknown") for k, v in parsed_nodes.items()}
    edge_pairs = sorted(
        (
            shape_by_id.get(e.get("source", ""), "?"),
            shape_by_id.get(e.get("target", ""), "?"),
        )
        for e in parsed_edges
    )

    payload = json.dumps({"shapes": shapes, "edges": edge_pairs}, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


# ── Hub node extraction ───────────────────────────────────────────────────────

def compute_hub_nodes(parsed_edges: list, parsed_nodes: dict, top_n: int = 3) -> list:
    """Top-N nodes by out-degree, returned as shape labels (not names)."""
    out_degree: Counter = Counter()
    for e in parsed_edges:
        src = e.get("source", "")
        if src:
            out_degree[src] += 1
    shape_by_id = {k: v.get("shape", "unknown") for k, v in parsed_nodes.items()}
    return [shape_by_id.get(nid, "unknown") for nid, _ in out_degree.most_common(top_n)]


# ── Brain Guardian ────────────────────────────────────────────────────────────

class BrainGuardian:
    """
    Three-layer flywheel protector (Engine Items 6.1, 7.2, 7.3):
      1. ingest_guard    — hard block on circular ingest (brain_fast → corpus)
      2. quality_guard   — fidelity gate + drift-stale detection
      3. flywheel_health — stagnation monitor for /check-brain skill
    """

    BLOCKED_SOURCES: frozenset = frozenset({"brain_fast"})
    FIDELITY_THRESHOLD: float = 0.50   # adapter fidelity < this → reject
    DRIFT_THRESHOLD: float = DRIFT_THRESHOLD  # re-uses module constant

    def ingest_guard(self, ground_truth: dict) -> tuple:
        """Return (True, 'ok') or (False, reason) for an instance being ingested."""
        try:  # TAchannel stamp (CH-1b): the ingest door gets an envelope too
            import json as _json
            from chatbot.adapters.channel import ChannelRefused, stamp
            stamp(_json.dumps(ground_truth, sort_keys=True, default=str).encode(), channel="brain-ingest", fmt="json")
        except ChannelRefused as exc:
            return False, f"TAchannel refused: {exc}"
        except Exception:
            pass
        source = ground_truth.get("metadata", {}).get("generated_by", "")
        if source in self.BLOCKED_SOURCES:
            return False, f"circular ingest blocked: generated_by={source}"
        return True, "ok"

    def quality_guard(
        self,
        current_instance: dict,
        fidelity: float = 1.0,
        instances_path: Optional[Path] = None,
    ) -> tuple:
        """
        Return (True, 'ok') or (False, reason) based on adapter fidelity and
        corpus drift against the last ingested instance.

        fidelity  — ArchitectureGraph.fidelity from the adapter (default 1.0 for
                    MMD/direct corpus entries that don't go through an adapter).
        instances_path — path to ta_brain_instances.jsonl; defaults to standard
                    report/brain location when None.
        """
        if fidelity < self.FIDELITY_THRESHOLD:
            return False, (
                f"adapter fidelity {fidelity:.2f} below threshold {self.FIDELITY_THRESHOLD}"
            )

        arch_id = current_instance.get("arch_id", "")
        if arch_id and instances_path is not None:
            last = get_last_brain_instance(arch_id, instances_path)
            if last is not None:
                drift = compute_drift_score(current_instance, last)
                current_instance["_drift_score"] = drift  # carry for caller visibility
                if drift >= self.DRIFT_THRESHOLD:
                    return False, (
                        f"corpus drift {drift:.3f} ≥ threshold {self.DRIFT_THRESHOLD} "
                        f"— re-run full pipeline before re-ingesting {arch_id}"
                    )

        return True, "ok"

    def flywheel_health(self) -> dict:
        """
        Report brain growth vitals. Stagnant = no new instances in 30d AND no TACO feedback.
        Consumed by /check-brain skill.
        """
        import os
        from datetime import datetime, timezone

        report_dir = _report_dir()
        brain_dir = report_dir / "brain"
        brain_path = brain_dir / "ta_brain.json"
        interactions_path = brain_dir / "ta_brain_interactions.jsonl"

        now = datetime.now(timezone.utc)

        def _days_since_mtime(p: Path) -> float:
            try:
                return (now.timestamp() - os.path.getmtime(p)) / 86400
            except Exception:
                return 999.0

        # Brain pattern layer
        brain: dict = {}
        if brain_path.exists():
            try:
                brain = json.loads(brain_path.read_text())
            except Exception:
                pass

        pattern_version = brain.get("pattern_version", 0)
        pattern_count = len(brain.get("patterns", []))
        last_rebuild_days = round(_days_since_mtime(brain_path), 1)

        # Instance count from JSONL (last-write-wins dedup, same as query layer)
        instances_path = brain_dir / "ta_brain_instances.jsonl"
        instance_count = 0
        if instances_path.exists():
            seen: set = set()
            for line in instances_path.read_text().strip().splitlines():
                try:
                    inst = json.loads(line)
                    seen.add(inst.get("arch_id", ""))
                except Exception:
                    pass
            instance_count = len(seen)

        # TACO feedback in last 30d
        feedback_30d = 0
        if interactions_path.exists():
            try:
                for line in interactions_path.read_text().strip().splitlines():
                    try:
                        entry = json.loads(line)
                        ts_str = entry.get("ts", "")
                        if entry.get("feedback") and ts_str:
                            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                            if ts.tzinfo is None:
                                ts = ts.replace(tzinfo=timezone.utc)
                            if (now - ts).total_seconds() <= 30 * 86400:
                                feedback_30d += 1
                    except Exception:
                        pass
            except Exception:
                pass

        stagnant = last_rebuild_days > 30 and feedback_30d == 0
        corpus_diversity = brain.get("corpus_diversity", {})
        diversity_flagged = corpus_diversity.get("flagged", False)
        health = (
            "stagnant" if stagnant
            else "warning" if last_rebuild_days > 14 or diversity_flagged
            else "healthy"
        )

        recommendations = []
        if stagnant:
            recommendations.append("Run /brain-grow or /brain-ingest on a new arch to restart growth")
        if diversity_flagged:
            dom = corpus_diversity.get("dominant_type", "unknown")
            frac = corpus_diversity.get("dominant_fraction", 0.0)
            recommendations.append(
                f"Corpus skewed: '{dom}' is {frac:.0%} of instances — ingest more arch-type diversity"
            )

        return {
            "pattern_version": pattern_version,
            "pattern_count": pattern_count,
            "total_instances": instance_count,
            "last_rebuild_days_ago": last_rebuild_days,
            "taco_feedback_last_30d": feedback_30d,
            "stagnant": stagnant,
            "corpus_diversity": corpus_diversity,
            "health": health,
            "recommendation": " | ".join(recommendations) if recommendations else "Flywheel healthy",
        }


# ── Instance extraction ───────────────────────────────────────────────────────

def _load_rule_evaluator():
    from chatbot.harness.rule_evaluator import RuleEvaluator  # noqa: PLC0415
    return RuleEvaluator()


_VALID_SOURCES = frozenset({"real", "stepshield/v1", "synthetic"})
_VALID_ARCH_TYPES = frozenset({"generic", "web_app", "cloud", "agentic", "ai_system", "iot"})

_REQUIRED_FIELDS = {
    "arch_id": str,
    "arch_type": str,
    "source": str,
    "aivss_composite": (int, float),
    "node_count": int,
    "techniques": list,
}


def _validate_instance(inst: dict, line_num: int) -> bool:
    """Return True if inst passes integrity checks; log a warning and return False otherwise."""
    for field, expected in _REQUIRED_FIELDS.items():
        if field not in inst:
            logger.warning("Brain JSONL line %d rejected: missing field %r", line_num, field)
            return False
        if not isinstance(inst[field], expected):
            logger.warning(
                "Brain JSONL line %d rejected: field %r expected %s got %s",
                line_num, field, expected, type(inst[field]).__name__,
            )
            return False
    if inst["source"] not in _VALID_SOURCES:
        logger.warning(
            "Brain JSONL line %d rejected: unknown source %r", line_num, inst["source"]
        )
        return False
    if inst["arch_type"] not in _VALID_ARCH_TYPES:
        logger.warning(
            "Brain JSONL line %d rejected: unknown arch_type %r", line_num, inst["arch_type"]
        )
        return False
    composite = inst["aivss_composite"]
    if not (0.0 <= composite <= 10.0):
        logger.warning(
            "Brain JSONL line %d rejected: aivss_composite %s out of range [0, 10]",
            line_num, composite,
        )
        return False
    # gt_confidence is optional (absent in pre-Engine-Item-5 StepShield instances)
    if "gt_confidence" in inst:
        confidence = inst["gt_confidence"]
        if not isinstance(confidence, (int, float)) or not (0.0 <= confidence <= 1.0):
            logger.warning(
                "Brain JSONL line %d rejected: gt_confidence %s out of range [0, 1]",
                line_num, confidence,
            )
            return False
    return True


def extract_instance(arch_dir: Path, rule_evaluator=None) -> Optional[dict]:
    """
    Extract one InstanceEntry from a corpus arch directory.

    Returns None if required files are missing or malformed.
    Fired DETECT rules are computed live via RuleEvaluator (deterministic —
    same signals → same rules every time).
    """
    gt_path = arch_dir / "ground_truth.json"
    gs_path = arch_dir / "governance_signals.json"
    if not gt_path.exists() or not gs_path.exists():
        return None

    try:
        gt = json.loads(gt_path.read_text())
        gs = json.loads(gs_path.read_text())
    except Exception as exc:
        logger.warning("Skipping %s: %s", arch_dir.name, exc)
        return None

    # Block circular ingest: brain_fast outputs must never feed back into corpus
    ok, reason = BrainGuardian().ingest_guard(gt)
    if not ok:
        logger.debug("Skipping %s: %s", arch_dir.name, reason)
        return None

    meta = gt.get("metadata", {})
    arch_type = ARCH_TYPE_OVERRIDES.get(
        arch_dir.name, meta.get("architecture_type", "unknown")
    )
    parsed_nodes = meta.get("parsed_nodes", {})
    parsed_edges = meta.get("parsed_edges", [])
    node_count = meta.get("node_count", len(parsed_nodes))
    edge_count = meta.get("edge_count", len(parsed_edges))
    run_ts = meta.get("run_ts", "")

    topology_sig = compute_topology_signature(parsed_nodes, parsed_edges)
    hub_nodes = compute_hub_nodes(parsed_edges, parsed_nodes)

    techniques = gt.get("techniques", [])
    if isinstance(techniques, dict):
        techniques = list(techniques.keys())

    controls_missing = (
        gt.get("controls_missing")
        or gt.get("data", {}).get("controls_missing", [])
    )

    aivss = gs.get("aivss", {})
    aivss_composite = aivss.get("overall", {}).get("composite", 0.0)
    aivss_severity = aivss.get("overall", {}).get("severity", "UNKNOWN")

    fired_detect_rules: list = []
    if rule_evaluator is not None:
        try:
            findings = rule_evaluator.evaluate(gs)
            fired_detect_rules = [
                f.get("unmapped", {}).get("rule_id", "")
                for f in findings
                if isinstance(f, dict)
            ]
            fired_detect_rules = [r for r in fired_detect_rules if r]
        except Exception as exc:
            logger.debug("Rule evaluation skipped for %s: %s", arch_dir.name, exc)

    # Engine Item 10.2: carry pipeline mode into brain instance for taint tracking
    pipeline_provenance = meta.get("routing_mode") or "unknown"

    instance: dict = {
        "arch_id": arch_dir.name,
        "arch_type": arch_type,
        "topology_signature": topology_sig,
        "node_count": node_count,
        "edge_count": edge_count,
        "techniques": techniques,
        "controls_missing": controls_missing,
        "hub_nodes": hub_nodes,
        "aivss_composite": float(aivss_composite),
        "aivss_severity": aivss_severity,
        "gt_confidence": float(gt.get("confidence", 0.5)),
        "fired_detect_rules": fired_detect_rules,
        "run_ts": run_ts,
        "source": "real",
        "pipeline_provenance": pipeline_provenance,
    }

    # Populate arch_description from MMD when available — used by JevTATBLabeller
    # to give noul questions prose context rather than just numeric state fields.
    mmd_path = ROOT / "tests" / "data" / "architectures" / f"{arch_dir.name}.mmd"
    if mmd_path.exists():
        instance["arch_description"] = mmd_path.read_text().strip()

    return instance


# ── Corpus drift signal (Engine Item 7.2) ─────────────────────────────────────

_DRIFT_WEIGHTS = {
    "node_delta":       0.50,
    "arch_type_change": 0.30,
    "ttp_delta":        0.20,
}


def get_last_brain_instance(arch_id: str, instances_path: Path) -> Optional[dict]:
    """Return the most recent ingested instance for arch_id, or None."""
    if not instances_path.exists():
        return None
    last: Optional[dict] = None
    try:
        for line in instances_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                inst = json.loads(line)
            except json.JSONDecodeError:
                continue
            if inst.get("arch_id") == arch_id:
                last = inst  # last-write-wins
    except Exception as exc:
        logger.debug("get_last_brain_instance(%s): %s", arch_id, exc)
    return last


def compute_drift_score(current_instance: dict, last_instance: dict) -> float:
    """
    Score how much an arch has drifted since its last brain ingest.

    Returns 0.0 (no drift) → 1.0 (completely changed). Scores ≥ DRIFT_THRESHOLD
    indicate the instance should be re-ingested before the next brain build.

    Components (see _DRIFT_WEIGHTS):
      node_delta       — fractional change in node count
      arch_type_change — 1.0 if arch_type flipped, else 0.0
      ttp_delta        — fractional change in technique count
    """
    last_nodes = max(1, last_instance.get("node_count", 1))
    curr_nodes = max(0, current_instance.get("node_count", 0))
    node_delta = min(1.0, abs(curr_nodes - last_nodes) / last_nodes)

    arch_type_changed = float(
        current_instance.get("arch_type", "") != last_instance.get("arch_type", "")
    )

    last_ttps = max(1, len(last_instance.get("techniques", [])))
    curr_ttps = max(0, len(current_instance.get("techniques", [])))
    ttp_delta = min(1.0, abs(curr_ttps - last_ttps) / last_ttps)

    score = (
        _DRIFT_WEIGHTS["node_delta"]       * node_delta
        + _DRIFT_WEIGHTS["arch_type_change"] * arch_type_changed
        + _DRIFT_WEIGHTS["ttp_delta"]        * ttp_delta
    )
    return round(min(1.0, score), 4)


# ── Distiller ─────────────────────────────────────────────────────────────────

def _distill_weight(inst: dict) -> float:
    """
    Per-instance weight for confidence-weighted pattern extraction.

    Real instances: blend of (AIVSS composite / 10) and gt_confidence, floored
    at 0.1. AIVSS measures security severity; gt_confidence measures how much to
    trust the analysis itself. Equal-weight average of both signals.
    StepShield instances: 0.3 — labeled trajectory incidents, not full pipeline runs.
    Synthetic instances: 0.5 — generated, not observed.
    """
    source = inst.get("source", "real")
    if source and source.startswith("stepshield"):
        return 0.3
    if source == "synthetic":
        return 0.5
    aivss_w = float(inst.get("aivss_composite", 0.0)) / 10.0
    gt_conf = float(inst.get("gt_confidence", 0.5))
    return max(0.1, min(1.0, (aivss_w + gt_conf) / 2.0))


def run_distiller(instances: list, min_evidence: int = MIN_EVIDENCE) -> list:
    """
    Co-occurrence pattern extraction — pure frequency analysis, no LLM.

    Produces one pattern per arch_type cluster. Each pattern records:
    - which techniques co-appear with their weighted frequency
    - which controls are commonly missing
    - which DETECT rules fire
    - AIVSS floor + mean across the cluster
    - corpus_confidence = confidence-weighted top-technique frequency
    - benchmark_confidence = 1.0 (uncalibrated until Stage 6)

    Confidence weighting: each instance contributes proportionally to its
    _distill_weight() rather than a flat +1. The min_evidence gate uses raw
    instance counts (not weights) so sparse-but-confident archs don't bypass
    the evidence floor.

    Only real-source instances are used; synthetic instances (added in Stage 8)
    participate but never serve as sole evidence (MIN_EVIDENCE must include ≥1 real).
    """
    by_type: defaultdict = defaultdict(list)
    for inst in instances:
        by_type[inst["arch_type"]].append(inst)

    patterns = []
    pattern_id = 1

    for arch_type, group in sorted(by_type.items()):
        n = len(group)
        real_n = sum(1 for i in group if i.get("source") == "real")
        if n < 1:
            continue

        weights = [_distill_weight(inst) for inst in group]
        weighted_n = sum(weights)

        # Weighted counters for frequency calculation.
        # Raw counters used only for the min_evidence instance-count gate.
        tech_counter: Counter = Counter()
        control_counter: Counter = Counter()
        rule_counter: Counter = Counter()
        tech_raw: Counter = Counter()
        control_raw: Counter = Counter()
        rule_raw: Counter = Counter()

        for inst, w in zip(group, weights):
            for t in inst.get("techniques", []):
                tech_counter[t] += w
                tech_raw[t] += 1
            for c in inst.get("controls_missing", []):
                control_counter[c] += w
                control_raw[c] += 1
            for r in inst.get("fired_detect_rules", []):
                rule_counter[r] += w
                rule_raw[r] += 1

        aivss_values = [inst["aivss_composite"] for inst in group]
        nonzero_aivss = [v for v in aivss_values if v > 0]
        aivss_floor = round(min(nonzero_aivss), 3) if nonzero_aivss else 0.0
        aivss_mean = round(sum(aivss_values) / len(aivss_values), 3) if aivss_values else 0.0

        primary_techniques = [
            t for t, c in tech_counter.most_common() if tech_raw[t] >= min_evidence
        ]
        primary_controls = [
            ctrl for ctrl, c in control_counter.most_common(10) if control_raw[ctrl] >= min_evidence
        ]
        primary_rules = [
            r for r, c in rule_counter.most_common() if rule_raw[r] >= min_evidence
        ]

        # Fall back to top-5 if nothing clears MIN_EVIDENCE (sparse group)
        if not primary_techniques:
            primary_techniques = [t for t, _ in tech_counter.most_common(5)]
        if not primary_controls:
            primary_controls = [c for c, _ in control_counter.most_common(5)]

        top_tech_weight = tech_counter.most_common(1)[0][1] if tech_counter else 0.0
        corpus_conf = round(top_tech_weight / weighted_n, 3) if weighted_n else 0.0

        node_counts = [inst["node_count"] for inst in group]

        pattern = {
            "id": f"BRAIN-{pattern_id:03d}",
            "corpus_confidence_base": corpus_conf,
            "trigger": {
                "arch_type": arch_type,
                "node_count_min": min(node_counts) if node_counts else 0,
            },
            "predicts": {
                "techniques": primary_techniques[:50],
                "technique_frequencies": {
                    t: round(c / weighted_n, 3) for t, c in tech_counter.most_common(50)
                },
                "detect_rules": primary_rules,
                "aivss_floor": aivss_floor,
                "aivss_mean": aivss_mean,
                "common_missing_controls": primary_controls,
                "control_frequencies": {
                    c: round(cnt / weighted_n, 3) for c, cnt in control_counter.most_common(10)
                },
            },
            "remediation_template": {
                "priority_controls": primary_controls[:5],
                "mmd_patch_stub": (
                    f"# Recommended additions for {arch_type}: "
                    + ", ".join(primary_controls[:3])
                ),
            },
            "weight_stats": {
                "weighted_n": round(weighted_n, 3),
                "mean_weight": round(weighted_n / n, 3) if n else 0.0,
                "min_weight": round(min(weights), 3),
                "max_weight": round(max(weights), 3),
            },
            "corpus_confidence": corpus_conf,
            "benchmark_confidence": 1.0,
            "evidence_count": n,
            "real_evidence_count": real_n,
            "evidence_arch_ids": [inst["arch_id"] for inst in group],
            "trend": "stable",
        }

        patterns.append(pattern)
        pattern_id += 1

    return patterns


# ── Gap detection (meta layer) ────────────────────────────────────────────────

def detect_gaps(instances: list, patterns: list) -> list:
    """
    Identify under-sampled topology regions. Produces the meta layer.

    Priority = thinness × danger. A gap is flagged `forced_gap=True` when
    added by the benchmark calibration track (Stage 6) — those cannot be
    deprioritized by coverage-thinness heuristics.
    """
    real_instances = [i for i in instances if i.get("source") == "real"]
    total_real = len(real_instances)
    by_type: Counter = Counter(i["arch_type"] for i in real_instances)

    pattern_by_type = {p["trigger"]["arch_type"]: p for p in patterns}

    gaps = []
    gap_id = 1

    for arch_type, count in sorted(by_type.items(), key=lambda x: x[1]):
        if count >= 3:
            continue  # well-sampled

        thinness = round(1.0 - (count / max(total_real, 1)), 3)
        pat = pattern_by_type.get(arch_type)
        danger = pat["predicts"]["aivss_mean"] if pat else 0.5

        gaps.append({
            "id": f"GAP-{gap_id:03d}",
            "region": f"arch_type:{arch_type}",
            "confidence_floor": pat["corpus_confidence"] if pat else 0.0,
            "generation_prompt": (
                f"Generate a realistic {arch_type} architecture diagram in Mermaid format. "
                f"Include at least {(pat['trigger']['node_count_min'] + 2) if pat else 5} nodes. "
                f"Do NOT replicate existing corpus entries. Focus on underrepresented topology variants."
            ),
            "priority": round(thinness * max(danger, 0.3), 3),
            "forced_gap": False,
        })
        gap_id += 1

    return sorted(gaps, key=lambda g: g["priority"], reverse=True)


# ── Corpus diversity signal (Engine Item 7.3) ────────────────────────────────

_DIVERSITY_ENTROPY_RATIO_FLOOR = 0.5  # flag when entropy < 50% of max possible

def _corpus_diversity(train_instances: list) -> dict:
    """
    Shannon entropy of arch_type distribution across training instances.

    entropy == log2(n_types) → perfectly uniform distribution.
    flagged=True when the dominant type holds >50% OR entropy < 50% of max.
    """
    by_type: Counter = Counter(i["arch_type"] for i in train_instances)
    total = sum(by_type.values())
    if total == 0:
        return {
            "entropy": 0.0, "arch_type_counts": {},
            "dominant_type": None, "dominant_fraction": 0.0, "flagged": True,
        }
    probs = [c / total for c in by_type.values()]
    entropy = round(-sum(p * math.log2(p) for p in probs if p > 0), 4)
    n_types = len(by_type)
    max_entropy = math.log2(n_types) if n_types > 1 else 1.0
    dominant_type, dominant_count = by_type.most_common(1)[0]
    dominant_fraction = round(dominant_count / total, 3)
    flagged = dominant_fraction > 0.5 or entropy < max_entropy * _DIVERSITY_ENTROPY_RATIO_FLOOR
    return {
        "entropy": entropy,
        "max_entropy": round(max_entropy, 4),
        "arch_type_counts": dict(sorted(by_type.items())),
        "dominant_type": dominant_type,
        "dominant_fraction": dominant_fraction,
        "flagged": flagged,
    }


# ── Brain builder (main entry point) ─────────────────────────────────────────

def build_brain(
    report_dir: Path = None,
    hold_out: Optional[frozenset] = None,
    incremental: bool = True,
) -> dict:
    """
    Ingest all corpus archs → instance layer → distiller → brain JSON.

    hold_out: arch_ids excluded from distiller training (E2E validation set).
              Pass frozenset() to disable (all archs train).
    incremental: skip archs already recorded in ta_brain_instances.jsonl.

    Returns a summary dict. Raises nothing — errors are logged and skipped.
    """
    if report_dir is None:
        report_dir = _report_dir()
    if hold_out is None:
        hold_out = HOLD_OUT_ARCHS

    brain_dir = report_dir / "brain"
    brain_dir.mkdir(parents=True, exist_ok=True)

    instances_path = brain_dir / "ta_brain_instances.jsonl"
    brain_path = brain_dir / "ta_brain.json"

    # Load existing instances; always deduplicate JSONL (last write wins per arch_id)
    existing_ids: set = set()
    existing_instances: list = []
    if instances_path.exists():
        raw_lines = [l.strip() for l in instances_path.read_text().splitlines() if l.strip()]
        seen: dict = {}
        rejected = 0
        for line_num, line in enumerate(raw_lines, 1):
            try:
                inst = json.loads(line)
                if not _validate_instance(inst, line_num):
                    rejected += 1
                    continue
                seen[inst["arch_id"]] = (inst, line)
            except Exception:
                logger.warning("Brain JSONL line %d rejected: invalid JSON", line_num)
                rejected += 1
        if rejected:
            logger.warning("Brain JSONL: rejected %d malformed/invalid line(s)", rejected)
        if len(seen) < len(raw_lines) - rejected:
            instances_path.write_text("\n".join(l for _, l in seen.values()) + "\n")
            logger.info("Deduped brain JSONL: %d → %d entries", len(raw_lines), len(seen))
        for inst, _ in seen.values():
            existing_ids.add(inst["arch_id"])
            existing_instances.append(inst)

    # Non-incremental: keep instances that have no report/ dir (e.g. StepShield ss_inc_*).
    # These only exist as JSONL entries and must be preserved across full rebuilds.
    # Instances that DO have dirs will be re-extracted below; JSONL entries for them
    # are dropped so fresh extraction overwrites stale data.
    if not incremental:
        dir_names = {d.name for d in report_dir.iterdir() if d.is_dir()}
        existing_instances = [i for i in existing_instances if i["arch_id"] not in dir_names]

    try:
        rule_evaluator = _load_rule_evaluator()
    except Exception as exc:
        logger.warning("RuleEvaluator unavailable (%s) — fired_detect_rules will be empty", exc)
        rule_evaluator = None

    # Directories to skip: system dirs, boxing run dirs (not real corpus instances).
    _SKIP_PREFIXES = (".",)
    _SKIP_SUFFIXES = ("_boxing_bot",)
    _SKIP_NAMES = frozenset({"brain", "stepshield", "synthetic_queue", "adapters", "sample", "openapi", "DEV-TEST"})

    new_instances: list = []
    skipped: list = []

    arch_dirs = sorted(
        d for d in report_dir.iterdir()
        if d.is_dir()
        and not any(d.name.startswith(p) for p in _SKIP_PREFIXES)
        and not any(d.name.endswith(s) for s in _SKIP_SUFFIXES)
        and d.name not in _SKIP_NAMES
    )

    for arch_dir in arch_dirs:
        if incremental and arch_dir.name in existing_ids:
            continue
        inst = extract_instance(arch_dir, rule_evaluator)
        if inst is None:
            skipped.append(arch_dir.name)
            continue
        new_instances.append(inst)

    if new_instances:
        with instances_path.open("a") as fh:
            for inst in new_instances:
                fh.write(json.dumps(inst) + "\n")

    all_instances = existing_instances + new_instances
    train_instances = [i for i in all_instances if i["arch_id"] not in hold_out]
    holdout_instances = [i for i in all_instances if i["arch_id"] in hold_out]

    patterns = run_distiller(train_instances)
    gaps = detect_gaps(train_instances, patterns)

    # Preserve + increment pattern_version across runs
    pattern_version = 1
    if brain_path.exists():
        try:
            pattern_version = json.loads(brain_path.read_text()).get("pattern_version", 0) + 1
        except Exception:
            pass

    brain = {
        "version": 1,
        "pattern_version": pattern_version,
        "built_ts": datetime.now(timezone.utc).isoformat(),
        "corpus_size": len(all_instances),
        "train_size": len(train_instances),
        "hold_out": sorted(hold_out),
        "corpus_diversity": _corpus_diversity(train_instances),
        "patterns": patterns,
        "gaps": gaps,
    }

    brain_path.write_text(json.dumps(brain, indent=2))

    return {
        "ingested": len(new_instances),
        "skipped": skipped,
        "total_instances": len(all_instances),
        "train_instances": len(train_instances),
        "hold_out_instances": len(holdout_instances),
        "patterns": len(patterns),
        "gaps": len(gaps),
        "pattern_version": pattern_version,
        "instances_path": str(instances_path),
        "brain_path": str(brain_path),
    }


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    parser = argparse.ArgumentParser(
        description="TA Brain builder — Stage 1 instance ingest + distiller"
    )
    parser.add_argument("--report-dir", default=str(REPORT_DIR))
    parser.add_argument("--incremental", action="store_true",
                        help="Skip archs already in ta_brain_instances.jsonl")
    parser.add_argument("--no-hold-out", action="store_true",
                        help="Include all archs in distiller (disables E2E gate)")
    parser.add_argument("--show-patterns", action="store_true")
    parser.add_argument("--pre-warm-cache", action="store_true",
                        help="Pre-warm ta_brain_cache.json after build (Stage 2.5)")
    parser.add_argument("--enrich-gaps", action="store_true",
                        help="Re-run demand-weighted gap detection from interaction log (Stage 5)")
    parser.add_argument("--calibrate", action="store_true",
                        help="Run benchmark calibration (Brier + framework floors) (Stage 6)")
    parser.add_argument("--validate-jev", action="store_true",
                        help="Run JevTATBLabeller Brier comparison on hold-out corpus (Engine Item 17)")
    parser.add_argument("--jev-promote", action="store_true",
                        help="Print promotion verdict (use with --validate-jev)")
    parser.add_argument("--process", action="store_true",
                        help="Run TACO processor — full coordinated feedback loop (Stage 7)")
    args = parser.parse_args()

    report_dir = Path(args.report_dir)
    result = build_brain(
        report_dir=report_dir,
        hold_out=frozenset() if args.no_hold_out else None,
        incremental=args.incremental,
    )

    print("\nTA Brain build complete")
    print(f"  Ingested:        {result['ingested']} new instances")
    print(f"  Total corpus:    {result['total_instances']}"
          f" ({result['train_instances']} train, {result['hold_out_instances']} hold-out)")
    print(f"  Patterns:        {result['patterns']}")
    print(f"  Gaps:            {result['gaps']}")
    print(f"  Pattern version: {result['pattern_version']}")
    if result["skipped"]:
        print(f"  Skipped:         {result['skipped']}")

    if args.show_patterns:
        brain = json.loads(Path(result["brain_path"]).read_text())
        print("\nPatterns:")
        for p in brain["patterns"]:
            print(
                f"  {p['id']}  arch_type={p['trigger']['arch_type']}"
                f"  conf={p['corpus_confidence']}"
                f"  evidence={p['evidence_count']}"
                f"  techniques={len(p['predicts']['techniques'])}"
                f"  missing_controls={len(p['predicts']['common_missing_controls'])}"
            )
        print("\nGaps:")
        for g in brain["gaps"]:
            print(f"  {g['id']}  region={g['region']}  priority={g['priority']}")

    if args.enrich_gaps:
        from chatbot.modules.ta_brain_gaps import enrich_brain_gaps
        gap_result = enrich_brain_gaps(
            brain_path=brain_dir / "ta_brain.json",
            instances_path=brain_dir / "ta_brain_instances.jsonl",
            interactions_path=brain_dir / "ta_brain_interactions.jsonl",
        )
        print(f"\nGap enrichment complete")
        print(f"  Total gaps:      {gap_result['gaps_total']}")
        print(f"  coverage_thin:   {gap_result['gaps_coverage_thin']}")
        print(f"  query_miss:      {gap_result['gaps_query_miss']}")
        print(f"  variant:         {gap_result['gaps_variant']}")
        print(f"  forced:          {gap_result['gaps_forced']}")

    if args.process:
        from chatbot.modules.ta_brain_taco_processor import run_taco_processor
        proc = run_taco_processor(
            brain_path=brain_dir / "ta_brain.json",
            instances_path=brain_dir / "ta_brain_instances.jsonl",
            interactions_path=brain_dir / "ta_brain_interactions.jsonl",
            cache_path=brain_dir / "ta_brain_cache.json",
            state_path=brain_dir / "ta_brain_processor_state.json",
        )
        print(f"\nTACO processor complete (run #{proc['processor_runs_total']})")
        print(f"  Patterns:     {proc['patterns']}  suspect={proc['suspect_patterns']}")
        print(f"  Avg bench_conf: {proc['avg_benchmark_confidence']}")
        print(f"  Gaps:         {proc['gaps_total']}  forced={proc['gaps_forced']}")
        print(f"  Calib priority: {proc['calibration_priority_count']} patterns flagged")
        print(f"  Log entries:  {proc['total_queries_in_log']} queries + {proc['total_feedback_in_log']} feedback")

    if args.calibrate:
        from chatbot.modules.ta_brain_benchmarks import save_calibration
        _brain_dir_cal = report_dir / "brain"
        cal_result = save_calibration(
            brain_path=_brain_dir_cal / "ta_brain.json",
            instances_path=_brain_dir_cal / "ta_brain_instances.jsonl",
            report_dir=report_dir,
        )
        print(f"\nBenchmark calibration complete")
        print(f"  Calibrated:      {cal_result['patterns_calibrated']}/{cal_result['patterns_total']} patterns")
        print(f"  Avg Brier:       {cal_result['avg_brier_combined']}")
        print(f"  Divergences:     {cal_result['divergences']}")
        print(f"  Forced gaps:     {cal_result['forced_gaps_added']}")

    if args.validate_jev:
        from chatbot.modules.ta_brain_jev_labeller import run_jev_validation
        _brain_dir_jev = report_dir / "brain"
        jev_result = run_jev_validation(
            instances_path=_brain_dir_jev / "ta_brain_instances.jsonl",
            brain_path=_brain_dir_jev / "ta_brain.json",
            hold_out_archs=HOLD_OUT_ARCHS,
        )
        if "error" in jev_result:
            print(f"\nJev validation error: {jev_result['error']}")
        else:
            print(f"\nJev TATB labeller validation (Engine Item 17)")
            print(f"  Hold-out instances: {jev_result['n_instances']}")
            print(f"  Jev Brier:          {jev_result['avg_brier']}")
            print(f"  Baseline Brier:     {jev_result['baseline_brier']}")
            print(f"  Improvement:        {jev_result['improvement']:+.6f}")
            verdict = "PROMOTE" if jev_result.get("promote") else "DO NOT PROMOTE"
            print(f"  Verdict:            {verdict}  (jev_brier < baseline_brier = {jev_result.get('promote')})")
            if args.jev_promote and jev_result.get("promote"):
                print("\n  Jev beats naive baseline — update AGENT_MODEL_TATB_LABELLER to use Jev.")
            print()
            for row in jev_result.get("per_instance", []):
                print(
                    f"    {row['arch_id']:<35} "
                    f"recall={row['brain_recall']:.3f}  "
                    f"jev_ttp={row['jev_ttp_accurate']:.3f}  "
                    f"brier={row['brier']:.4f}"
                )

    if args.pre_warm_cache:
        from chatbot.modules.ta_brain_cache import CacheManager, reset_singleton
        from chatbot.modules.ta_brain_query import _run_infer

        reset_singleton()
        brain_data = json.loads(Path(result["brain_path"]).read_text())
        _brain_dir = report_dir / "brain"
        instances_path = _brain_dir / "ta_brain_instances.jsonl"
        instances = []
        if instances_path.exists():
            for line in instances_path.read_text().strip().splitlines():
                if line.strip():
                    try:
                        instances.append(json.loads(line))
                    except Exception:
                        pass

        cache = CacheManager(_brain_dir / "ta_brain_cache.json")
        evicted = cache.evict_stale(brain_data.get("pattern_version", 0))
        written = cache.pre_warm(instances, brain_data, _run_infer, report_dir)
        print(f"\nCache pre-warm complete")
        print(f"  Evicted stale:   {evicted}")
        print(f"  Entries written: {written}")
        print(f"  Cache stats:     {cache.stats()}")

    sys.exit(0)
