"""
Improvement Summary Generator - Phase 3D Week 3

Generates human-readable improvement summaries from MoE orchestrator consensus.

Updates (Week 3):
- Remove cryptic dict strings (fixes Phase 2 Issue #3)
- Cross-reference 00_executive_dashboard.md (single source of truth)
- Integrate confidence scores from dashboard
- Professional business-friendly output

Outputs: 08_improvement_summary.md

Version: 2.0 (Phase 3D Week 3 - Enhanced for dashboard integration)
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime

from chatbot.modules.review_coverage import coverage_line, recovery_line, review_coverage

logger = logging.getLogger(__name__)


def generate_summary(report_dir: str, orchestrator_result: Optional[Dict] = None) -> str:
    """
    Generate human-readable improvement summary from orchestrator consensus.

    Args:
        report_dir: Path to report directory
        orchestrator_result: Optional orchestrator result dict (will read from file if not provided)

    Returns:
        Path to generated summary file
    """
    report_path = Path(report_dir)

    # Load orchestrator report if not provided
    if orchestrator_result is None:
        orch_file = report_path / "07_orchestrator_report.json"
        if not orch_file.exists():
            logger.warning(f"Orchestrator report not found: {orch_file}")
            return None

        with open(orch_file, 'r') as f:
            orchestrator_result = json.load(f)

    # Load ground truth for additional context
    gt_file = report_path / "ground_truth.json"
    ground_truth = {}
    if gt_file.exists():
        with open(gt_file, 'r') as f:
            ground_truth = json.load(f)

    # Extract key metrics (supports both MoE and legacy formats)
    arch_name = orchestrator_result.get("architecture", "Unknown")

    # Check if MoE format (Phase 3D)
    if "expert_validations" in orchestrator_result:
        # MoE format: Use confidence and extract scores from expert_validations
        confidence_data = orchestrator_result.get("confidence", {})
        confidence = confidence_data.get("final", 0)

        expert_validations = orchestrator_result.get("expert_validations", {})
        arch_score = expert_validations.get("architect", {}).get("original_score", 0)
        test_score = expert_validations.get("tester", {}).get("original_score", 0)
        red_exploit = expert_validations.get("red_team", {}).get("original_score", 0)
        red_defense = 100 - red_exploit

        coverage = review_coverage(expert_validations)

        # Use confidence as composite equivalent
        composite_score = int(confidence)
        composite_rating = confidence_data.get("interpretation", "GOOD").split(" - ")[0]
    else:
        # Legacy format (Phase 3C): Use composite scores
        composite = orchestrator_result.get("composite", {})
        composite_score = composite.get("score", 0)
        composite_rating = composite.get("rating", "UNKNOWN")

        individual_scores = orchestrator_result.get("individual_scores", {})
        arch_score = individual_scores.get("architect", {}).get("score", 0)
        test_score = individual_scores.get("tester", {}).get("score", 0)
        red_team = individual_scores.get("red_team", {})
        red_exploit = red_team.get("exploit_score", 0)
        red_defense = red_team.get("defense_score", 0)

        confidence = orchestrator_result.get("confidence", {}).get("final", 0)

    # A failed critic has no score: its placeholder 0 must not read as a result
    coverage = coverage if "expert_validations" in orchestrator_result else review_coverage({})
    failed = coverage["failed"]
    unscored = coverage["core_missing"]   # no overall score without the three core critics
    arch_text = "not assessed" if "architect" in failed else f"{arch_score}/100"
    test_text = "not assessed" if "tester" in failed else f"{test_score}/100"
    defense_text = ("not assessed" if "red_team" in failed
                    else f"{red_defense}/100 (exploit difficulty: {red_exploit}/100)")
    gap_note = coverage_line(coverage)
    review_banner = f"\n> ⚠️ **Review incomplete.** {gap_note}\n" if gap_note else ""
    if recovery_line(coverage):
        review_banner += f"\n> ℹ️ {recovery_line(coverage)}\n"

    # Get roadmap items
    unified_roadmap = orchestrator_result.get("unified_roadmap", [])
    recommended_target = orchestrator_result.get("recommended_target", {})

    # Count controls from ground truth
    controls_present = ground_truth.get("controls_present", [])
    control_recommendations = ground_truth.get("control_recommendations", [])

    # Get improvement options
    improvement_options = orchestrator_result.get("improvement_options", {})
    consensus_recs = orchestrator_result.get("consensus_recommendations", {})

    # Read MoE orchestrator file for blackhat adjustment (prefer moe over legacy)
    moe_orch = {}
    for fname in ("07_moe_orchestrator.json", "07_orchestrator_report.json"):
        p = report_path / fname
        if p.exists():
            try:
                with open(p) as f:
                    moe_orch = json.load(f)
                break
            except Exception:
                pass
    bh_adjustment = moe_orch.get("confidence", {}).get("adjustments", {}).get("blackhat", None)

    # Build summary content (Week 3 enhanced format)
    content = f"""# Technical Implementation Guide

**Architecture:** {arch_name}
**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M')}
**Analysis Confidence:** {confidence:.1f}%{" (engine only, not critic-validated)" if unscored else ""}
{review_banner}
> This report summarises what the critics reviewed and which improvements to prioritise.
> For the underlying threat analysis, see [`09_threat_model.md`](09_threat_model.md) (RAPIDS scores,
> threat actors, trust boundaries) and [`10_adr_report.md`](10_adr_report.md) (per-path control decisions).
> For the phased implementation schedule, see [`03_action_plan.md`](03_action_plan.md).

---

## Quick Reference

**Overall Assessment:**
- **Final Confidence:** {confidence:.1f}% — {composite_rating}
- **Design Quality (Architect):** {arch_text}
- **MITRE Validation (Tester):** {test_text}
- **Defense Strength (Red Team):** {defense_text}

**Key Insight:** {"No overall judgement: the review is incomplete." if unscored else _generate_key_finding(composite_score, arch_score, test_score, red_defense)}

**Recommended Next Step:** Review [{len(consensus_recs.get('critical', []))} critical items](00_executive_dashboard.md#-critical-all-3-experts-agree--high-confidence) in executive dashboard

---

## Current State Assessment

### Strengths

{_generate_strengths(orchestrator_result, controls_present)}

### Critical Gaps

{_generate_gaps(orchestrator_result, unified_roadmap)}

---

## Improvement Paths

{"Not scored: the review is incomplete. The controls to apply are in [`03_action_plan.md`](03_action_plan.md)." if unscored else _generate_improvement_paths(orchestrator_result, unified_roadmap, composite_score)}

---

## Consensus Recommendations

Items all 3 agents agree on (highest confidence):

{_generate_consensus_table(unified_roadmap)}

---

## Implementation Roadmap

{"Not scored: the review is incomplete." if unscored else _generate_roadmap(unified_roadmap, composite_score, recommended_target)}

---

## Visual Comparisons

**Before (Current State):**
- Controls present: {len(controls_present)}
- Composite score: {"not assessed" if unscored else f"{composite_score}/100"}
- Exploit difficulty: {"not assessed" if "red_team" in failed else f"{red_exploit}/100 ({_interpret_exploit_score(red_exploit)})"}

**After (Recommended Target):**
- Additional controls: {len(control_recommendations)}
- Target composite: {recommended_target.get('score', 'N/A')}/100
- Target exploit: {recommended_target.get('exploit_score', 'N/A')}/100
- Risk reduction: {"not assessed" if unscored else f"{_calculate_risk_reduction(composite_score, recommended_target.get('score', composite_score))}%"}

---

## Next Steps

1. Review improvement options with stakeholders
2. Select target (Quick Wins / Recommended / Maximum Security)
3. Review corresponding diagram files:
   - `08a_quick_wins.mmd` - Critical items only (1-2 weeks)
   - `08b_recommended_target.mmd` - Critical + High (1-3 months) ⭐ **RECOMMENDED**
   - `08c_maximum_security.mmd` - All improvements (6+ months)
4. Prioritize controls based on budget and timeline
5. Begin implementation

---

Generated by: ThreatAssessor v1.3
**Orchestrator Report:** 07_orchestrator_report.json
**Architecture:** {arch_name}
**Confidence:** {confidence}%
"""

    # --- Layer 2E: Blackhat section (appended when 06c_blackhat_critique.json exists) ---
    bh_path = report_path / "06c_blackhat_critique.json"
    # A failed Blackhat saves no file; its model-free findings are in ground_truth, marked ERROR
    bh_unjudged = ground_truth.get("blackhat_critique") or {}
    if bh_unjudged.get("rating") != "ERROR":
        bh_unjudged = {}
    if bh_path.exists() or bh_unjudged:
        try:
            if bh_unjudged:
                bh = {"score": 0, "rating": "ERROR", "breakdown": bh_unjudged}
            else:
                with open(bh_path) as f:
                    bh = json.load(f)
            bh_score = bh.get("score", 0)
            bh_rating = bh.get("rating", "UNKNOWN")
            breakdown = bh.get("breakdown", {})
            chains = breakdown.get("chained_exploit_findings", [])
            stealth = breakdown.get("stealth_score", 0)
            stealthy_techs = breakdown.get("stealthy_techniques", [])
            gaps = breakdown.get("mitigation_gaps_for_chains", [])
            unique = breakdown.get("uniqueness_vs_critics", {})
            new_findings = unique.get("new_findings_not_in_redteam", [])
            shared_nodes = breakdown.get("shared_nodes", {})

            # Confidence impact sentence
            if bh_unjudged:
                conf_impact = "No confidence adjustment applied."
            elif bh_adjustment is not None and bh_adjustment != 0.0:
                adj_pct = abs(bh_adjustment * 100)
                conf_impact = (
                    f"This finding reduced final confidence by **{adj_pct:.0f}%** "
                    f"(from the base Layer 2A–2C result)."
                )
            elif bh_adjustment == 0.0:
                conf_impact = "Cross-chain risk is within acceptable bounds — no confidence adjustment applied."
            else:
                conf_impact = ""

            # Chain difficulty framing
            if bh_score <= 30:
                chain_framing = "low — cross-path chaining is difficult with current controls"
            elif bh_score <= 60:
                chain_framing = "moderate — some paths share nodes an attacker could pivot through"
            else:
                chain_framing = "high — attacker can chain paths with minimal additional effort"

            score_line = (
                "**Cross-chain score:** not assessed. The reviewer gave no usable answer; "
                "the findings below are computed without a model."
                if bh_unjudged else
                f"**Cross-chain score:** {bh_score}/100 ({bh_rating}) — chain risk is {chain_framing}."
            )

            bh_section = f"""
---

## Layer 2E: Blackhat Cross-Path Analysis

> The Blackhat critic analyses all attack paths together, looking for chain-exploitation risk
> that single-path critics (Architect, Tester, Red Team) cannot see. It is the only agent
> that reasons about an attacker pivoting from one path to another via shared nodes.

{score_line}
{conf_impact}

"""
            if shared_nodes:
                pivot_list = ", ".join(
                    f"`{node}` (on {len(paths)} path(s))"
                    for node, paths in list(shared_nodes.items())[:4]
                )
                bh_section += f"**Pivot nodes (shared across paths):** {pivot_list}\n\n"

            if chains:
                bh_section += f"**Chained exploit paths identified ({len(chains)}):**\n"
                for c in chains[:5]:
                    bh_section += f"- {c}\n"
                bh_section += "\n"

            if stealth > 0:
                tech_str = f" ({', '.join(stealthy_techs)})" if stealthy_techs else ""
                bh_section += (
                    f"**Stealth score:** {stealth} Defense Evasion technique(s) in chains{tech_str}. "
                    f"{'An attacker using these techniques would evade detection controls on individual paths.' if stealth >= 2 else ''}\n\n"
                )

            if gaps:
                bh_section += "**Cross-path gaps not addressed by single-path controls:**\n"
                for g in gaps[:5]:
                    bh_section += f"- {g}\n"
                bh_section += "\n"

            if new_findings:
                bh_section += "**Findings unique to Blackhat (not raised by Red Team):**\n"
                for nf in new_findings[:3]:
                    bh_section += f"- {nf}\n"
                bh_section += "\n"

            bh_section += (
                "_These findings are reflected in [`09_threat_model.md`](09_threat_model.md), "
                "[`threatmodel_adr.mmd`](threatmodel_adr.mmd) (ThreatModel+ADR diagram), "
                "and [`after_bh.mmd`](after_bh.mmd) (hardened architecture + BH chain overlay). "
                "When Blackhat ran, [`threatmodel_adr_bh.mmd`](threatmodel_adr_bh.mmd) shows "
                "the BH chain subgraphs appended to the ThreatModel+ADR view._\n"
            )

            # --- Enrichment: connect BH findings to improvement tiers ---
            lrp = breakdown.get("least_resistance_paths", [])

            tier_lines = []
            if gaps:
                gap_names = [g if isinstance(g, str) else str(g) for g in gaps[:3]]
                gap_str = ", ".join(f"_{n}_" for n in gap_names)
                tier_lines.append(
                    f"The **Quick Win** tier should include cross-path gap controls "
                    f"({gap_str}). "
                    f"These gaps represent **new attack paths not covered by per-path controls** — "
                    f"they only become exploitable when an attacker pivots across paths."
                )
            if lrp:
                tier_lines.append(
                    "The **Recommended** tier should additionally address the least-resistance "
                    "pivot chains identified below, which represent the most likely attacker routes."
                )
            tier_lines.append(
                "The diagram [`after_bh.mmd`](after_bh.mmd) shows these chain controls "
                "overlaid on the hardened architecture."
            )

            bh_section += "\n**What this means for your improvement tiers**\n\n"
            bh_section += "  ".join(tier_lines) + "\n\n"

            # --- Enrichment: New attack paths table (or bullet list fallback) ---
            bh_section += "**New attack paths identified by Blackhat (beyond per-path analysis)**\n\n"
            if lrp:
                bh_section += "| Chain | Criticality | Pivot Node | Action |\n"
                bh_section += "|-------|-------------|------------|--------|\n"
                for entry in lrp:
                    if isinstance(entry, dict):
                        chain_nodes = entry.get("chain", [])
                        chain_str = " → ".join(str(n) for n in chain_nodes) if chain_nodes else "N/A"
                        criticality = entry.get("chain_criticality", "UNKNOWN")
                        pivot = entry.get("pivot", "N/A")
                        action = "Add cross-path control at pivot node"
                        bh_section += f"| {chain_str} | {criticality} | `{pivot}` | {action} |\n"
                    else:
                        # Fallback: string entry
                        bh_section += f"| {entry} | UNKNOWN | N/A | Review manually |\n"
                bh_section += "\n"
            elif chains:
                for c in chains:
                    bh_section += f"- {c}\n"
                bh_section += "\n"
            else:
                bh_section += "_No new cross-path attack paths identified._\n\n"

            content += bh_section
        except Exception as exc:
            logger.warning(f"Blackhat section skipped in 08: {exc}")

    # --- ScrumMaster section (appended when 08_scrum_master.json exists) ----
    sm_path = report_path / "08_scrum_master.json"
    if sm_path.exists():
        try:
            with open(sm_path) as f:
                sm = json.load(f)

            sm_conf0  = sm.get("initial_confidence", 0)
            sm_confF  = sm.get("final_confidence", 0)
            sm_delta  = sm.get("confidence_delta", 0)
            sm_iter   = sm.get("iterations_run", 0)
            sm_traj   = sm.get("confidence_trajectory", [sm_conf0])
            sm_trigg  = sm.get("critics_retriggered", [])
            sm_redesign = sm.get("redesign_signal", False)
            sm_note   = sm.get("synthesis_note", "")
            sm_plan   = sm.get("action_plan", [])
            sm_imps   = sm.get("impediments_found", [])
            sm_bf     = sm.get("baseline_feedback") or {}

            harmony_label = (
                "◑ Not judged: the critic review is incomplete" if unscored else
                "🔴 Redesign recommended" if sm_redesign else
                "✅ Harmony reached (≥90%)" if sm_confF >= 90 else
                "◑ Near-harmony"
            )
            traj_str = " → ".join(f"{v:.1f}%" for v in sm_traj)

            sm_section = f"""
---

## ScrumMaster — Harmony Synthesis

> ScrumMaster reads all critic findings, identifies what's blocking a higher score,
> and works to resolve it through targeted critic re-triggering.

**Harmony state:** {harmony_label}
**Confidence trajectory:** {traj_str}
"""
            if sm_iter:
                sm_section += f"**Iterations run:** {sm_iter}  \n"
            if sm_trigg:
                sm_section += f"**Critics re-triggered:** {', '.join(sm_trigg)}  \n"
            if sm_delta != 0:
                sign = "+" if sm_delta > 0 else ""
                sm_section += f"**Confidence gain:** {sign}{sm_delta:.1f}%  \n"

            n_imps = len(sm_imps)
            n_unresolvable = sum(1 for i in sm_imps if not i.get("resolvable", True))
            if n_imps:
                sm_section += f"**Impediments found:** {n_imps} ({n_unresolvable} structurally unresolvable)  \n"

            if sm_note:
                sm_section += f"\n> {sm_note}\n"

            if sm_redesign:
                sm_section += (
                    "\n> ⚠ **Architectural Redesign Recommended.** Incremental controls alone "
                    "cannot close the identified gaps. The ScrumMaster has flagged structural "
                    "changes as necessary.\n"
                )

            if sm_plan:
                sm_section += "\n### ScrumMaster Priority Actions\n\n"
                sm_section += "_These items have been merged into the Improvement Tiers above and `03_action_plan.md`._\n\n"
                prio_sym = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
                backlog = sum(1 for item in sm_plan if item.get("backlog"))
                for i, item in enumerate((item for item in sm_plan if not item.get("backlog")), 1):
                    sym = prio_sym.get(item.get("priority", "medium").lower(), "•")
                    sm_section += f"{i}. {sym} **{item.get('action', '')}**"
                    if item.get("effort"):
                        sm_section += f" _{item['effort']}_"
                    sm_section += "\n"
                    if item.get("rationale"):
                        sm_section += f"   > {item['rationale']}\n"

            if sm_plan and backlog:
                sm_section += f"\n_{backlog} more lower-severity items are in the backlog in `03_action_plan.md`._\n"

            weak_controls = sm_bf.get("weak_controls", [])
            pattern_gaps  = sm_bf.get("pattern_gaps", [])
            gt_gaps       = sm_bf.get("ground_truth_gaps", [])
            if weak_controls or pattern_gaps or gt_gaps:
                sm_section += "\n### Engine Improvement Notes\n\n"
                sm_section += "_Structured feedback for the next analysis pass — not immediate action items._\n\n"
                for c in weak_controls[:5]:
                    sm_section += f"- ⚠ Weak control (too generic): {c}\n"
                for g in pattern_gaps[:5]:
                    sm_section += f"- 🔍 Pattern gap: {g}\n"
                for g in gt_gaps[:3]:
                    sm_section += f"- 📊 Baseline gap: {g}\n"

            content += sm_section
        except Exception as exc:
            logger.warning(f"ScrumMaster section skipped in 08: {exc}")

    # Write summary file
    output_file = report_path / "08_improvement_summary.md"
    with open(output_file, 'w') as f:
        f.write(content)

    logger.info(f"Generated improvement summary: {output_file}")
    return str(output_file)


def _generate_key_finding(composite: int, arch: int, test: int, defense: int) -> str:
    """Generate 1-2 sentence key finding."""
    if composite < 50:
        return f"Architecture has significant security gaps. Design quality ({arch}/100) and validation ({test}/100) are acceptable, but defense strength ({defense}/100) needs immediate improvement."
    elif composite < 70:
        return f"Architecture is moderately secure with {composite}/100 composite score. Primary focus should be on enhancing defense mechanisms (currently {defense}/100 strength)."
    else:
        return f"Architecture is well-defended with {composite}/100 composite score. Focus on incremental improvements to reach excellence (90+)."


def _generate_strengths(orch: Dict, controls_present: List[str]) -> str:
    """Extract strengths from all agents — supports both MoE and legacy formats."""
    strengths = []

    if "expert_validations" in orch:
        # MoE format: pull top strength from each critic's strengths list
        ev = orch.get("expert_validations", {})
        for critic_key, critic_label in [
            ("architect", "Design"), ("tester", "MITRE accuracy"), ("red_team", "Control bypass depth")
        ]:
            critic_data = ev.get(critic_key, {})
            critic_strengths = critic_data.get("strengths", [])
            if critic_strengths:
                s = critic_strengths[0]
                text = s.get("description", str(s)) if isinstance(s, dict) else str(s)
                if len(text) > 120:
                    text = text[:117] + "..."
                strengths.append(f"- **{critic_label}:** {text}")
    else:
        # Legacy format
        arch_roadmap = orch.get("individual_scores", {}).get("architect", {}).get("roadmap", [])
        if arch_roadmap:
            strengths.append(f"- **Design:** {arch_roadmap[0].get('strength', 'Well-structured architecture')}")

        red_team = orch.get("individual_scores", {}).get("red_team", {})
        if red_team.get("defense_score", 0) > 40:
            strengths.append("- **Defense Depth:** Multiple layers of defense make exploitation difficult")

    if len(controls_present) > 5:
        strengths.append(f"- **Existing Controls:** {len(controls_present)} security controls already implemented")

    return "\n".join(strengths) if strengths else "- Basic security posture established"


def _generate_gaps(orch: Dict, roadmap: List[Dict]) -> str:
    """Extract critical gaps from all agents — supports both MoE and legacy formats."""
    gaps = []

    # MoE format: consensus_recommendations.critical[] in expert_validations
    if "expert_validations" in orch:
        consensus = orch.get("consensus_recommendations", {})
        critical_items = consensus.get("critical", [])
        for item in critical_items[:5]:
            source = item.get("source", item.get("critic", "Expert panel"))
            action = item.get("description", item.get("action", "N/A"))
            if len(action) > 150:
                action = action[:147] + "..."
            gaps.append(f"- **{source}:** {action}")
        # Also surface blindspots as gaps
        blindspots = consensus.get("blindspots", [])
        for bs in blindspots[:2]:
            desc = bs.get("description", str(bs)) if isinstance(bs, dict) else str(bs)
            if len(desc) > 150:
                desc = desc[:147] + "..."
            gaps.append(f"- **Blindspot:** {desc}")
    else:
        # Legacy format: unified_roadmap with priority=CRITICAL
        critical_items = [item for item in roadmap if item.get("priority") == "CRITICAL"]
        for item in critical_items[:5]:
            source = item.get("source", "Unknown")
            action = item.get("action", "N/A")
            if len(action) > 150:
                action = action[:147] + "..."
            gaps.append(f"- **{source}:** {action}")

    return "\n".join(gaps) if gaps else "- No critical gaps identified"


def _generate_improvement_paths(orch: Dict, roadmap: List[Dict], current_score: int) -> str:
    """Generate 3 improvement path options."""

    # Quick wins (CRITICAL only)
    critical_items = [item for item in roadmap if item.get("priority") == "CRITICAL" and item.get("quick_win")]
    quick_target = min(current_score + 10, 100)
    quick_effort = "1-2 weeks"
    quick_cost = "$10K-$50K"

    # Recommended (CRITICAL + some HIGH)
    rec_target = orch.get("recommended_target", {}).get("score", current_score + 20)
    rec_effort = "1-3 months"
    rec_cost = "$75K-$200K"

    # Maximum (all items)
    max_target = min(current_score + 30, 95)
    max_effort = "6+ months"
    max_cost = "$300K-$600K"

    return f"""> **Programme cost estimates** are indicative ranges based on: SANS Security Spending Survey (2025);
> Gartner Market Guide for Security Tools (2025); CIS Controls v8 IG1–IG3 implementation tiers.
> Actual spend depends on team size, existing tooling, and environment complexity.

### Option 1: Quick Wins ({quick_effort}, {quick_cost})

**Target:** {current_score} → {quick_target} composite (+{quick_target - current_score} points)

**Changes:**
- Fix {len(critical_items)} critical validation gaps
- Address high-priority security holes
- Low-hanging fruit with immediate impact

**Diagram:** See `08a_quick_wins.mmd`

**ROI:** **High** — Low cost, immediate security improvement. Aligns with CIS Controls v8 IG1 priority safeguards.

---

### Option 2: Recommended Target ({rec_effort}, {rec_cost}) ⭐ **RECOMMENDED**

**Target:** {current_score} → {rec_target} composite (+{rec_target - current_score} points)

**Changes:**
- All critical items from Option 1
- High-priority controls validated by all 3 agents
- Key design improvements

**Diagram:** See `08b_recommended_target.mmd`

**ROI:** **Excellent** — Balanced cost/benefit, realistic timeline. Aligns with CIS Controls v8 IG2 safeguards.

---

### Option 3: Maximum Security ({max_effort}, {max_cost})

**Target:** {current_score} → {max_target} composite (+{max_target - current_score} points)

**Changes:**
- Everything from Option 2
- Medium-priority enhancements
- Advanced security features

**Diagram:** See `08c_maximum_security.mmd`

**ROI:** **Diminishing returns** — Only for high-security or regulated environments (CIS Controls v8 IG3 / NIST SP 800-53 High baseline)."""


def _generate_consensus_table(roadmap: List[Dict]) -> str:
    """Generate table of consensus recommendations."""
    if not roadmap:
        return "No consensus items identified."

    rows = []
    rows.append("| Priority | Recommendation | Source | Effort | Impact |")
    rows.append("|----------|----------------|--------|--------|--------|")

    for item in roadmap[:10]:  # Top 10
        priority = item.get("priority", "N/A")
        action = item.get("action", "N/A")
        source = item.get("source", "N/A")
        effort = item.get("effort", "N/A")
        impact = item.get("impact", "N/A")

        # Truncate long text
        if len(action) > 50:
            action = action[:47] + "..."
        if len(impact) > 30:
            impact = impact[:27] + "..."

        rows.append(f"| {priority} | {action} | {source} | {effort} | {impact} |")

    return "\n".join(rows)


def _generate_roadmap(roadmap: List[Dict], current_score: int, rec_target: Dict) -> str:
    """Generate implementation timeline."""

    # Group by priority
    critical = [item for item in roadmap if item.get("priority") == "CRITICAL"]
    high = [item for item in roadmap if item.get("priority") == "HIGH"]
    medium = [item for item in roadmap if item.get("priority") == "MEDIUM"]

    target1 = min(current_score + 10, 100)
    target2 = rec_target.get("score", current_score + 20)
    target3 = min(current_score + 30, 95)

    sections = []

    if critical:
        sections.append(f"""1. **Week 1-2:** Quick wins (critical gaps)
   - [ ] {len(critical)} critical items
   - Expected: {current_score} → {target1}""")

    if high:
        sections.append(f"""2. **Month 1-3:** Recommended target
   - [ ] All critical items from Week 1-2
   - [ ] {len(high)} high-priority items
   - Expected: {current_score} → {target2}""")

    if medium:
        sections.append(f"""3. **Month 3-6:** Maximum security (optional)
   - [ ] All items from Month 1-3
   - [ ] {len(medium)} medium-priority enhancements
   - Expected: {current_score} → {target3}""")

    return "\n\n".join(sections) if sections else "No specific roadmap items."


def _interpret_exploit_score(exploit: int) -> str:
    """Interpret exploit difficulty score."""
    if exploit < 30:
        return "very difficult"
    elif exploit < 50:
        return "difficult"
    elif exploit < 70:
        return "moderate"
    else:
        return "easy"


def _calculate_risk_reduction(current: int, target: int) -> int:
    """Calculate % risk reduction."""
    if current == 0:
        return 0
    reduction = ((target - current) / (100 - current)) * 100
    return max(0, int(reduction))
