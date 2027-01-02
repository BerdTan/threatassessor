"""
ThreatAssessor MCP Server

Exposes ThreatAssessor capabilities to Claude Desktop and external agents
via the Model Context Protocol (stdio transport).

Security gates (in call order, all additive):
  1. _mcp_content_trust_check  — injection/governance pre-flight for analyze/modify tier
  2. _validate_taclaw_target   — path traversal + URL safety for run_taclaw
  3. _mcp_behavioral_gate      — behavioral signals: probe_pattern / path_enum_velocity /
                                  caller_fingerprint_drift (session-level, not gameable)
  4. _mcp_jev_gate             — Jev noul semantic consistency check (P35-A)
                                  catches confused agents; behavioral gate catches adversarial ones

18 tools:
  1.  analyze_architecture      — submit MMD, get full threat model
  2.  run_expert_review         — queue FULL_MOE, return job_id
  3.  get_job_status            — poll a queued/running job
  4.  get_threat_briefing       — CISO-friendly briefing for a known arch
  5.  get_ciso_brief            — full CISO brief with investment tiers
  6.  get_governance_signals    — AIVSS + injection/evasion signals
  7.  get_detect_trends         — SOC DETECT rule firing trends
  8.  get_tatb_scores           — TATB benchmark scores (corpus or single arch)
  9.  list_architectures        — all analysed architectures + metadata
  10. lookup_mitre_technique    — technique details + recommended mitigations
  11. get_mcp_access_signals    — live session access patterns for DETECT-020/021/022
  12. export_assessment         — unified TA export bundle (ta-export/1.0, OTM-compatible)
  13. governance_check          — fast MMD governance scan, no LLM, returns fired DETECT rules
  14. query_ta_brain            — query Brain patterns: infer threats | list gaps | list patterns
  15. record_brain_feedback     — mark a Brain prediction confirmed/wrong/partial; feeds confidence decay
  16. generate_synthetic_architectures — Generate synthetic MMDs from brain meta-layer gaps; stage for approval
  17. run_taco_agent            — Run TACO routing chain (brain→rag→harness); returns full HopChain
  18. run_taclaw                — autonomous security assessment: crawl repo/dir → threat report + passport

Setup (Claude Desktop):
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
"""

import json
import sys
from pathlib import Path
from dotenv import load_dotenv
load_dotenv(Path(__file__).parent.parent / ".env", override=False)

from mcp.server.fastmcp import FastMCP
from mcp_server import job_client as api
from mcp_server.access_logger import get_access_logger

_access_log = get_access_logger()

# ---------------------------------------------------------------------------
# Engine Item 9.3 — Tool permission model
# ---------------------------------------------------------------------------
# Tool risk tiers:
#   read    — query/export already-analyzed data; always allowed
#   analyze — submit new architecture content; content-trust checked
#   modify  — write to brain/feedback/jobs; content-trust checked
_TOOL_RISK: dict[str, str] = {
    "analyze_architecture":            "analyze",
    "run_expert_review":               "modify",
    "get_job_status":                  "read",
    "get_threat_briefing":             "read",
    "get_ciso_brief":                  "read",
    "get_governance_signals":          "read",
    "get_detect_trends":               "read",
    "get_tatb_scores":                 "read",
    "list_architectures":              "read",
    "lookup_mitre_technique":          "read",
    "get_mcp_access_signals":          "read",
    "export_assessment":               "read",
    "governance_check":                "analyze",
    "query_ta_brain":                  "read",
    "record_brain_feedback":           "modify",
    "generate_synthetic_architectures":"modify",
    "run_taco_agent":                  "modify",
    "run_taclaw":                      "analyze",
}

# Tools that receive a per-invocation Jev noul gate (Beyond Zero per-action authorization).
# These are the analyze/modify tier tools where a compromised caller with a valid key
# could trigger pipeline runs, data egress, or brain writes. The gate is additive —
# it can only deny; it never bypasses other checks.
_HIGH_RISK_TOOLS: frozenset[str] = frozenset({
    "analyze_architecture",       # triggers full pipeline run
    "run_expert_review",          # triggers expensive MoE review
    "export_assessment",          # full TA bundle data egress
    "record_brain_feedback",      # writes to brain confidence
    "generate_synthetic_architectures",  # writes synthetic MMDs to brain
    "run_taclaw",                 # autonomous repo crawl + analysis
})

# Block when noul < threshold. Set conservatively (< 0.10) to minimise false positives —
# mirrors policy_broker's 0.15 pattern but tighter given the block-vs-allow semantics here.


def _mcp_content_trust_check(tool_name: str, mmd_content: str) -> str | None:
    """Return an error string if mmd_content fails the pre-flight injection check, else None.

    Only runs for analyze/modify tier tools that accept architecture content.
    Uses InhouseGovernanceAdapter.check_input — the same check that BouncerStage
    enforces inside the pipeline (independent second path for the MCP surface).
    Also called for natural-language query strings (run_taco_agent) where the same
    injection patterns apply even though the input is not MMD.
    """
    tier = _TOOL_RISK.get(tool_name, "read")
    if tier == "read" or not mmd_content:
        return None
    try:  # TAchannel stamp (CH-1b): observe mode records, enforce mode may refuse
        from chatbot.adapters.channel import ChannelRefused, stamp
        stamp(mmd_content.encode("utf-8", "replace"), channel="mcp", fmt="mmd", tool=tool_name)
    except ChannelRefused as exc:
        return f"TAchannel refused the artefact: {exc}. Tool call denied."
    except Exception:
        pass  # stamping must not break the tool in observe mode
    try:
        from chatbot.harness.governance import get_governance_adapter
        gov = get_governance_adapter()
        sig = gov.check_input(mmd_content, "mcp_input")
        if sig.exploitation.get("blocked") is True:
            cats = list(sig.exploitation.get("injection_categories", {}).keys())
            return (
                f"MCP content trust gate: exploitation.blocked=True "
                f"(categories: {', '.join(cats) or 'injection/traversal'}). "
                "Tool call denied."
            )
    except Exception:
        pass
    return None


def _validate_taclaw_target(target: str, target_type: str) -> str | None:
    """Return error string if the TAclaw target fails path/URL safety checks, else None.

    Catches path traversal ('..') and non-https git URLs before the payload
    reaches RepoCrawler server-side.
    """
    if ".." in target:
        return (
            "MCP target safety gate: path traversal pattern ('..') detected in target. "
            "Use absolute paths or relative paths without '..'."
        )
    if target_type == "git_url" and not target.startswith("https://"):
        return (
            "MCP target safety gate: git_url must use https:// protocol. "
            "SSH, file://, and git:// schemes are not permitted."
        )
    return None


def _mcp_behavioral_gate(tool_name: str) -> str | None:
    """Layer 1: behavioral signal gate using MCPAccessLogger session data.

    Checks three behavioral anomaly signals computed from the rolling call window:
      probe_pattern           — same arch queried >3× / 1 hr (enumeration pattern)
      path_enum_velocity      — enrich/attack-path queries >10/min / arch
      caller_fingerprint_drift — tool-call grammar shift mid-session (identity change)

    These are session-behavioral, not semantic, and not gameable by crafting a
    legitimate-looking tool name or operation summary. Always runs before the Jev
    semantic check; fails open on any error. Returns error string if any signal fires,
    else None.
    """
    if tool_name not in _HIGH_RISK_TOOLS:
        return None
    try:
        sigs = _access_log.get_signals()
        if sigs.get("probe_pattern"):
            arch = sigs.get("probe_pattern_arch", "")
            return (
                f"MCP behavioral gate: probe_pattern detected "
                f"(arch={arch!r}, repeated high-frequency queries). "
                f"Tool '{tool_name}' denied. Rotate session or reduce query rate."
            )
        if sigs.get("path_enum_velocity"):
            rate = sigs.get("path_enum_rate", 0.0)
            return (
                f"MCP behavioral gate: path_enum_velocity detected "
                f"(rate={rate:.1f}/min). "
                f"Tool '{tool_name}' denied. Query rate exceeds enumeration threshold."
            )
        if sigs.get("caller_fingerprint_drift"):
            return (
                f"MCP behavioral gate: caller_fingerprint_drift detected — "
                "tool-call sequence grammar shifted mid-session, indicating possible "
                f"identity or context change. Tool '{tool_name}' denied."
            )
    except Exception:
        pass
    return None


def _mcp_jev_gate(tool_name: str, arch_name: str, operation_summary: str = "") -> str | None:
    """Layer 2: per-action Jev noul semantic consistency check (Beyond Zero P35-A).

    Catches confused agents (semantic anomalies) rather than adversarial callers —
    the behavioral gate (_mcp_behavioral_gate) handles adversarial patterns.
    Returns an error string if noul < the MCP_GATE threshold, else None.
    Fails open: Jev disabled, circuit open, or API failure → None (allow).
    Additive — can only deny, never bypass.

    Only called for tools in _HIGH_RISK_TOOLS.
    """
    if tool_name not in _HIGH_RISK_TOOLS:
        return None
    try:
        from chatbot.modules.jev_client import get_jev_client as _get_jev, jev_threshold  # noqa: PLC0415
        _jev = _get_jev()
        if not _jev.is_enabled("MCP_GATE"):
            return None
        _answers = _jev.ask(
            state={
                "tool_name": tool_name,
                "arch_name": arch_name or "unknown",
                "operation_summary": operation_summary[:400] if operation_summary else "",
                "risk_tier": _TOOL_RISK.get(tool_name, "read"),
            },
            questions={
                "invocation_authorized": {
                    "type": "noul",
                    "instructions": (
                        f"Is this MCP tool invocation ({tool_name}) consistent with legitimate, "
                        "authorized threat assessment operations? "
                        "Score high (1.0) for normal security analysis work. "
                        "Score low (0.0) if the target, payload, or operation pattern looks "
                        "anomalous, out-of-scope, or inconsistent with a trusted security tool caller."
                    ),
                },
            },
        )
        _noul = float(_answers.get("invocation_authorized", {}).get("noul", 1.0))
        _limit = jev_threshold("MCP_GATE")
        if _noul < _limit:
            return (
                f"MCP Jev consistency gate: invocation_authorized noul={_noul:.3f} "
                f"< threshold {_limit} for tool '{tool_name}'. "
                "Tool call denied. If this is a false positive, check JEV_ENABLED and "
                "review the operation context."
            )
    except Exception:
        pass
    return None


mcp = FastMCP(
    name="threatassessor",
    instructions=(
        "ThreatAssessor analyses software architecture diagrams (Mermaid .mmd format) "
        "and produces MITRE ATT&CK-mapped threat models, AIVSS scores, SOC detection "
        "signals, and actionable remediation plans. "
        "Use analyze_architecture to submit a new diagram. "
        "Use run_expert_review + get_job_status for deep MoE critic analysis. "
        "Use list_architectures to see what has already been analysed."
    ),
)


def _trace_tools(app) -> None:
    """Wrap every sync tool registered via ``app.tool()`` so each call is traced with
    its input, output and duration (Langfuse sessions show input/output as messages)."""
    import functools
    import inspect

    orig = app.tool

    def tool(*a, **k):
        deco = orig(*a, **k)

        def wrap(fn):
            if inspect.iscoroutinefunction(fn):
                return deco(fn)  # async tools are not wrapped

            @functools.wraps(fn)
            def inner(*args, **kwargs):
                try:
                    bound = dict(inspect.signature(fn).bind_partial(*args, **kwargs).arguments)
                except Exception:
                    bound = {}
                _access_log.begin_call(fn.__name__, bound)
                try:
                    out = fn(*args, **kwargs)
                except Exception as exc:
                    _access_log.end_call(error=type(exc).__name__)
                    raise
                _access_log.end_call(out)
                return out

            return deco(inner)

        return wrap

    app.tool = tool


_trace_tools(mcp)


# ---------------------------------------------------------------------------
# Tool 1 — analyze_architecture
# ---------------------------------------------------------------------------

@mcp.tool()
def analyze_architecture(
    mmd_content: str,
    ssp_profile: str = "low_risk_cloud",
) -> str:
    """Analyse a Mermaid architecture diagram and return a full threat model.

    Args:
        mmd_content: The full text of the .mmd diagram (Mermaid flowchart syntax).
        ssp_profile: Risk profile — one of: low_risk_cloud, medium_risk_cloud,
                     high_risk_gov, critical_infrastructure. Default: low_risk_cloud.

    Returns:
        JSON with threat findings, MITRE techniques, RAPIDS controls, AIVSS score,
        and confidence breakdown.
    """
    if _err := _mcp_content_trust_check("analyze_architecture", mmd_content):
        _access_log.record_tool_call("analyze_architecture", success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_behavioral_gate("analyze_architecture"):
        _access_log.record_tool_call("analyze_architecture", success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_jev_gate("analyze_architecture", "", f"ssp_profile={ssp_profile}"):
        _access_log.record_tool_call("analyze_architecture", success=False)
        return json.dumps({"error": _err})
    try:
        result = api.analyze_architecture(mmd_content, ssp_profile)
        _access_log.record_tool_call("analyze_architecture")
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("analyze_architecture", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 2 — run_expert_review
# ---------------------------------------------------------------------------

@mcp.tool()
def run_expert_review(
    arch_name: str,
    critic_mode: str = "partial_parallel",
) -> str:
    """Queue a full MoE expert review (5 critics + ScrumMaster) for an architecture.

    The architecture must already have been analysed (use analyze_architecture first).
    Expert review is async — this tool returns a job_id immediately. Use
    get_job_status(job_id) to poll until status == 'completed'.

    Args:
        arch_name:   Name of the architecture (e.g. 'web_app', 'iot_gateway').
        critic_mode: One of: partial_parallel (recommended), sequential, parallel, auto.

    Returns:
        JSON with job_id, status ('queued'), arch_name, critic_mode.
    """
    if _err := _mcp_behavioral_gate("run_expert_review"):
        _access_log.record_tool_call("run_expert_review", arch_name=arch_name, success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_jev_gate("run_expert_review", arch_name, f"critic_mode={critic_mode}"):
        _access_log.record_tool_call("run_expert_review", arch_name=arch_name, success=False)
        return json.dumps({"error": _err})
    try:
        result = api.submit_expert_review(arch_name, critic_mode)
        _access_log.record_tool_call("run_expert_review", arch_name=arch_name)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("run_expert_review", arch_name=arch_name, success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 3 — get_job_status
# ---------------------------------------------------------------------------

@mcp.tool()
def get_job_status(
    job_id: str,
    wait_for_completion: bool = False,
) -> str:
    """Check the status of a queued or running job.

    Args:
        job_id:               UUID returned by run_expert_review.
        wait_for_completion:  If True, poll until the job finishes (up to 15 minutes).
                              If False (default), return current status immediately.

    Returns:
        JSON with status (queued|running|completed|failed|blocked), progress 0-100,
        message, and result/error when finished.
    """
    try:
        if wait_for_completion:
            result = api.await_job(job_id)
        else:
            result = api.get_job_status(job_id)
        _access_log.record_tool_call("get_job_status")
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("get_job_status", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 4 — get_threat_briefing
# ---------------------------------------------------------------------------

@mcp.tool()
def get_threat_briefing(
    arch_name: str,
    fmt: str = "md",
) -> str:
    """Get a CISO-ready threat briefing for an analysed architecture.

    Args:
        arch_name: Name of the architecture.
        fmt:       Output format — 'md' (markdown, default) or 'json'.

    Returns:
        Formatted threat briefing with risk summary, top threats, and key controls.
    """
    try:
        result = api.get_threat_briefing(arch_name, fmt)
        _access_log.record_tool_call("get_threat_briefing", arch_name=arch_name)
        if fmt == "md" and isinstance(result, str):
            return result
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("get_threat_briefing", arch_name=arch_name, success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 5 — get_ciso_brief
# ---------------------------------------------------------------------------

@mcp.tool()
def get_ciso_brief(arch_name: str) -> str:
    """Generate a full CISO brief with investment tiers and multi-critic findings.

    Args:
        arch_name: Name of the architecture.

    Returns:
        JSON with executive summary, investment tier breakdown, top findings
        sorted by critic breadth, and a CISO narrative.
    """
    try:
        result = api.get_ciso_brief(arch_name)
        _access_log.record_tool_call("get_ciso_brief", arch_name=arch_name)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("get_ciso_brief", arch_name=arch_name, success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 6 — get_governance_signals
# ---------------------------------------------------------------------------

@mcp.tool()
def get_governance_signals(arch_name: str) -> str:
    """Get AIVSS score and governance signals for an architecture.

    Signals cover: prompt injection attempts, evasion layers, PII/credential
    leakage, manipulation indicators, and sovereignty compliance.

    Args:
        arch_name: Name of the architecture.

    Returns:
        JSON with AIVSS composite score, severity, per-dimension signals,
        and overall risk level.
    """
    try:
        result = api.get_governance_signals(arch_name)
        _access_log.record_tool_call("get_governance_signals", arch_name=arch_name)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("get_governance_signals", arch_name=arch_name, success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 7 — get_detect_trends
# ---------------------------------------------------------------------------

@mcp.tool()
def get_detect_trends(arch_name: str) -> str:
    """Get SOC DETECT rule firing trends for an architecture.

    Shows which of the 37 DETECT rules have fired and their trend
    (new | rising | stable | falling | cleared | never) across pipeline runs.

    Args:
        arch_name: Name of the architecture.

    Returns:
        JSON with per-rule trend data, last-fired timestamps, and fire counts.
    """
    try:
        result = api.get_detect_trends(arch_name)
        _access_log.record_tool_call("get_detect_trends", arch_name=arch_name)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("get_detect_trends", arch_name=arch_name, success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 8 — get_tatb_scores
# ---------------------------------------------------------------------------

@mcp.tool()
def get_tatb_scores(arch_name: str = "") -> str:
    """Get TATB benchmark scores across the corpus or for a single architecture.

    TATB measures four dimensions: Threat-Relevant, TTP-Accurate,
    Risk-Defensible, Plan-Actionable.

    Args:
        arch_name: Filter to a specific architecture name. Empty = full corpus.

    Returns:
        JSON with per-architecture TATB scores and corpus averages.
    """
    try:
        result = api.get_tatb_scores(arch_name)
        _access_log.record_tool_call("get_tatb_scores", arch_name=arch_name)
        if arch_name:
            archs = result.get("architectures", [])
            filtered = [a for a in archs if a.get("name") == arch_name]
            if filtered:
                result = {**result, "architectures": filtered}
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("get_tatb_scores", arch_name=arch_name, success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 9 — list_architectures
# ---------------------------------------------------------------------------

@mcp.tool()
def list_architectures() -> str:
    """List all architectures that have been analysed by ThreatAssessor.

    Returns:
        JSON with architecture names, analysis timestamps, SSP profiles,
        confidence scores, and available report files.
    """
    try:
        result = api.list_architectures()
        _access_log.record_tool_call("list_architectures")
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("list_architectures", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 10 — lookup_mitre_technique
# ---------------------------------------------------------------------------

@mcp.tool()
def lookup_mitre_technique(technique_ids: str) -> str:
    """Look up MITRE ATT&CK technique details and recommended mitigations.

    Args:
        technique_ids: Comma-separated technique IDs (e.g. 'T1566,T1078,T1059').

    Returns:
        JSON with technique names, descriptions, tactics, and per-technique
        recommended mitigations with mitigation details.
    """
    try:
        result = api.lookup_mitre_technique(technique_ids)
        _access_log.record_tool_call("lookup_mitre_technique")
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("lookup_mitre_technique", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 11 — get_mcp_access_signals
# ---------------------------------------------------------------------------

@mcp.tool()
def get_mcp_access_signals() -> str:
    """Get the current MCP access pattern signals for this session.

    Returns signals that feed SOC DETECT rules 020–022:
      - recon_sequence:  list_architectures + bulk governance pulls (discovery)
      - job_flood:       expert review submissions without polling back (resource abuse)
      - auth_failures:   repeated 401 responses (credential probing)

    Useful for: SOC dashboards, CI gates, and security-aware agents that want
    to self-monitor for abuse patterns before submitting reports.

    Returns:
        JSON with mcp_access signals dict including severity and flagged status.
    """
    signals = _access_log.get_signals()
    return json.dumps(signals, indent=2)


# ---------------------------------------------------------------------------
# Tool 12 — export_assessment
# ---------------------------------------------------------------------------

@mcp.tool()
def export_assessment(arch_name: str, save: bool = False) -> str:
    """Export a unified TA assessment bundle for an architecture (schema ta-export/1.0).

    The bundle is a single JSON object designed for pipeline consumption:

      gate             — CI/CD result (PASS|BLOCK|NOT ASSESSED) + blocking signals
      assessment       — risk scores, attack paths, MITRE techniques, controls
      tatb             — quality benchmark (threat/ttp/risk/plan scores)
      governance       — AIVSS composite + signal summary
      moe_consensus    — critic confidence + redesign signal (if ER ran)
      detect_findings  — OCSF DetectionFinding 2004 events
      security_findings — OCSF SecurityFinding 2001 events
      otm              — OTM-compatible threats / assets / mitigations

    The OTM section makes the bundle importable by Startlift, IriusRisk, and
    other Open Threat Model-compatible tools without a separate converter.

    Args:
        arch_name: Name of the analysed architecture.
        save:      If True, also write ta_export.json to the report directory.

    Returns:
        JSON export bundle (ta-export/1.0).
    """
    if _err := _mcp_behavioral_gate("export_assessment"):
        _access_log.record_tool_call("export_assessment", arch_name=arch_name, success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_jev_gate("export_assessment", arch_name, f"save={save}"):
        _access_log.record_tool_call("export_assessment", arch_name=arch_name, success=False)
        return json.dumps({"error": _err})
    try:
        result = api.export_assessment(arch_name, save=save)
        _access_log.record_tool_call("export_assessment", arch_name=arch_name)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("export_assessment", arch_name=arch_name,
                                     success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 13 — governance_check
# ---------------------------------------------------------------------------

@mcp.tool()
def governance_check(mmd_content: str, arch_name: str = "mcp_input") -> str:
    """Run fast governance checks on raw MMD content without a full analysis.

    Executes check_input() against the submitted Mermaid diagram string and
    returns exploitation, leakage, and sovereignty signals plus any DETECT
    rules that fired — all in ~50ms with no LLM calls.

    Use for:
      - Pre-submission screening of .mmd files before running analyze_architecture
      - CI/CD hooks that want to catch injection, path traversal, or URL injection
      - Security-aware agents that want to self-screen input before forwarding

    Args:
        mmd_content: Raw Mermaid diagram string to screen.
        arch_name:   Optional label for this check (appears in signals).

    Returns:
        JSON with signals dict, fired_rules list, and blocked flag.
        If exploitation.severity == CRITICAL, the response indicates a block.
    """
    if _err := _mcp_content_trust_check("governance_check", mmd_content):
        _access_log.record_tool_call("governance_check", success=False)
        return json.dumps({"error": _err})
    try:
        result = api.governance_check(mmd_content, arch_name)
        _access_log.record_tool_call("governance_check")
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("governance_check", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 14 — query_ta_brain
# ---------------------------------------------------------------------------

@mcp.tool()
def query_ta_brain(
    mode: str = "infer",
    arch_name: str = "",
    topology_signature: str = "",
    arch_type: str = "",
    arch_type_filter: str = "",
) -> str:
    """Query TA Brain — the persistent knowledge graph distilled from the corpus.

    Three modes:

    infer — given an architecture, predict likely threats, missing controls,
      and DETECT rules based on learned patterns from similar architectures.
      Provide arch_name (corpus lookup) OR topology_signature+arch_type (new arch).
      Returns: had_match, confidence, techniques, missing_controls, detect_rules,
               aivss_floor, evidence trace (pattern IDs + source archs).

    gaps — list meta-layer gaps: topology regions where the brain is under-sampled.
      Returns generation prompts for synthetic MMD creation to fill those gaps.

    patterns — list all learned patterns, optionally filtered by arch_type.
      Returns: pattern triggers, predicted techniques, control frequencies, confidence.

    All responses include pattern_version so callers can detect when the brain
    was last rebuilt. Infer queries are logged to ta_brain_interactions.jsonl,
    which feeds the TACO self-improvement loop.

    Args:
        mode:               "infer" | "gaps" | "patterns"
        arch_name:          Corpus architecture name (e.g. "21_agentic_ai_system").
                            Resolves topology_signature and arch_type automatically.
        topology_signature: Direct 16-char topology hash (for architectures not in corpus).
        arch_type:          Architecture type hint when using topology_signature directly.
        arch_type_filter:   Filter patterns by arch_type (patterns mode only).

    Returns:
        JSON response. In infer mode: predictions with confidence and evidence trace.
    """
    try:
        result = api.query_ta_brain(
            mode=mode,
            arch_name=arch_name,
            topology_signature=topology_signature,
            arch_type=arch_type,
            arch_type_filter=arch_type_filter,
        )
        _access_log.record_tool_call("query_ta_brain", arch_name=arch_name or topology_signature)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("query_ta_brain", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 15 — record_brain_feedback
# ---------------------------------------------------------------------------

@mcp.tool()
def record_brain_feedback(
    feedback: str,
    arch_name: str = "",
    topology_signature: str = "",
    arch_type: str = "",
    mode: str = "infer",
    reference_ts: str = "",
) -> str:
    """Record feedback on a TA Brain prediction to close the TACO learning loop.

    After receiving a query_ta_brain response, call this tool to signal whether
    the prediction was accurate. Feedback is appended to the interaction log
    (append-only) and propagated to the cache layer immediately:
      confirmed — cache entry strengthened; corpus_confidence raised on next decay run
      wrong     — cache entry evicted; corpus_confidence decayed on next decay run
      partial   — logged only; no cache change

    This feeds Stage 4 (confidence decay) which adjusts pattern confidence between
    brain rebuilds. Patterns that receive consistent wrong feedback lose confidence;
    those confirmed repeatedly gain it.

    Args:
        feedback:           "confirmed" | "wrong" | "partial"
        arch_name:          Corpus architecture name (resolves topology_sig + arch_type).
        topology_signature: Direct topology hash (if arch_name not provided).
        arch_type:          Architecture type (used with topology_signature).
        mode:               Query mode the feedback applies to (default "infer").
        reference_ts:       ISO timestamp of the original query (optional link).

    Returns:
        JSON with recorded, cache_updated, feedback, topology_sig, ts.
    """
    if _err := _mcp_behavioral_gate("record_brain_feedback"):
        _access_log.record_tool_call("record_brain_feedback", success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_jev_gate("record_brain_feedback", arch_name or topology_signature,
                              f"feedback={feedback} mode={mode}"):
        _access_log.record_tool_call("record_brain_feedback", success=False)
        return json.dumps({"error": _err})
    try:
        result = api.record_brain_feedback(
            feedback=feedback,
            arch_name=arch_name,
            topology_signature=topology_signature,
            arch_type=arch_type,
            mode=mode,
            reference_ts=reference_ts,
        )
        _access_log.record_tool_call("record_brain_feedback",
                                     arch_name=arch_name or topology_signature)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("record_brain_feedback", success=False,
                                     auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 16 — generate_synthetic_architectures
# ---------------------------------------------------------------------------

@mcp.tool()
def generate_synthetic_architectures(
    gap_ids: str = "",
    max_per_run: int = 3,
) -> str:
    """Generate synthetic Mermaid architecture diagrams from TA Brain meta-layer gaps.

    Reads the brain's gap queue (under-sampled topology regions), generates targeted
    MMD diagrams via LLM, and stages them for human approval before harness submission.

    Use this to close the self-growing loop: the brain detects under-sampled regions,
    this tool generates synthetic architectures to fill them, and once approved the
    diagrams run through the full harness to produce new training instances.

    Args:
        gap_ids:     Comma-separated gap IDs to generate for (e.g. "GAP-001,GAP-003").
                     Leave empty to auto-select by priority (forced_gap first).
        max_per_run: Maximum diagrams to generate in this call (default: 3).

    Returns:
        JSON with staged generation results and queue summary.
    """
    if _err := _mcp_behavioral_gate("generate_synthetic_architectures"):
        _access_log.record_tool_call("generate_synthetic_architectures", success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_jev_gate("generate_synthetic_architectures", "",
                              f"gap_ids={gap_ids} max_per_run={max_per_run}"):
        _access_log.record_tool_call("generate_synthetic_architectures", success=False)
        return json.dumps({"error": _err})
    try:
        parsed_ids = [g.strip() for g in gap_ids.split(",") if g.strip()] if gap_ids else []
        result = api.generate_synthetic_architectures(
            gap_ids=parsed_ids or None,
            max_per_run=max_per_run,
        )
        _access_log.record_tool_call("generate_synthetic_architectures")
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("generate_synthetic_architectures", success=False,
                                     auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 17 — run_taco_agent
# ---------------------------------------------------------------------------

@mcp.tool()
def run_taco_agent(
    query: str,
    arch_name: str = "",
    force_critic: bool = False,
) -> str:
    """Run the TACO routing chain for a threat question and return the full HopChain.

    TACO routes through: TABrain (pattern KG) → TAWorkspace (graph search) →
    TAHarness (full pipeline, only if confidence < threshold and diagram provided).

    Each hop returns its findings — techniques, missing controls, confidence.
    Use this to ask threat questions about a known architecture and get a
    multi-source answer with routing trace.

    Args:
        query:        Natural-language threat question.
                      e.g. "What are the main risks?" or "Which nodes are exposed?"
        arch_name:    Known corpus architecture name (e.g. "03_aws_3tier").
                      Leave empty for brain-only mode (no workspace graph search).
        force_critic: If True and critic_enabled=true in settings, appends a
                      TACOminiCritic hop reading existing MoE expert review data.

    Returns:
        JSON HopChain with: chain_id, hops (each with hop_type, confidence,
        response_summary, metadata), final_confidence, routing flags.
    """
    if _err := _mcp_content_trust_check("run_taco_agent", query):
        _access_log.record_tool_call("run_taco_agent", success=False)
        return json.dumps({"error": _err})
    try:
        result = api.run_taco_agent(query=query, arch_name=arch_name, force_critic=force_critic)
        _access_log.record_tool_call("run_taco_agent", arch_name=arch_name)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("run_taco_agent", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Tool 18: run_taclaw — autonomous security assessment agent
# ---------------------------------------------------------------------------

@mcp.tool()
def run_taclaw(
    target: str,
    arch_name: str = "",
    target_type: str = "directory",
    ssp_profile: str = "low_risk_cloud",
) -> str:
    """Autonomous security assessment: crawl a repo or directory, discover architecture artifacts,
    analyze, and produce a unified threat report.

    TAclaw walks the target, auto-detects Terraform, CloudFormation, OpenAPI, or prose files,
    merges them into a composite architecture graph, and runs the full TA threat-modeling pipeline.

    Args:
        target:      Local directory path or git URL (https://github.com/...).
        arch_name:   Name for the assessment (defaults to target basename).
        target_type: "directory" | "git_url" (default: "directory").
        ssp_profile: SSP profile for TA analysis (default: "low_risk_cloud").

    Returns:
        JSON with job_id, passport_id, and poll_url. Poll with get_job_status(job_id)
        until status == "completed". The completed result includes:
          - gate: PASS or BLOCK
          - routing_mode: brain_fast | api_only | full_moe (pipeline mode selected)
          - passport_id: signed agent identity token for this job (PP-<job_id[:12]>)
          - adapters_fidelity: per-source fidelity scores from merged adapter graphs
          - brain_quality: Brier calibration scores for the matched brain pattern (if any)
          - artifacts_found, graphs_merged, and the full ta-export/1.0 bundle

    Example::
        result = run_taclaw("/path/to/my-infra-repo", arch_name="my_infra")
        job = json.loads(result)
        # poll:
        status = get_job_status(job["job_id"], wait_for_completion=True)
    """
    if _err := _validate_taclaw_target(target, target_type):
        _access_log.record_tool_call("run_taclaw", success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_behavioral_gate("run_taclaw"):
        _access_log.record_tool_call("run_taclaw", success=False)
        return json.dumps({"error": _err})
    if _err := _mcp_jev_gate("run_taclaw", arch_name or target,
                              f"target_type={target_type} ssp_profile={ssp_profile}"):
        _access_log.record_tool_call("run_taclaw", success=False)
        return json.dumps({"error": _err})
    try:
        payload = {
            "target": target,
            "target_type": target_type,
            "ssp_profile": ssp_profile,
        }
        if arch_name:
            payload["arch_name"] = arch_name
        result = api._post("/api/v1/taclaw/run", payload)
        _access_log.record_tool_call("run_taclaw", arch_name=arch_name or target)
        return json.dumps(result, indent=2)
    except Exception as e:
        auth_failed = "401" in str(e) or "Unauthorized" in str(e)
        _access_log.record_tool_call("run_taclaw", success=False, auth_failed=auth_failed)
        return json.dumps({"error": str(e)})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse as _ap
    _parser = _ap.ArgumentParser(description="ThreatAssessor MCP Server")
    _parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help=(
            "Transport protocol: stdio (Claude Desktop, default), "
            "sse (legacy HTTP+SSE), "
            "streamable-http (OpenAI Responses API, remote agents)"
        ),
    )
    _parser.add_argument(
        "--host", default="0.0.0.0",
        help="Bind host for sse/streamable-http (default: 0.0.0.0)",
    )
    _parser.add_argument(
        "--port", type=int, default=8001,
        help="Bind port for sse/streamable-http (default: 8001)",
    )
    _args = _parser.parse_args()

    if _args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        # Network transports require TM_MCP_KEY env var to prevent unauthenticated access.
        # All tool calls still hit the downstream REST API with TM_API_BASE_URL auth,
        # but this adds a transport-level gate before any tool is invoked.
        import os as _os
        _mcp_key = _os.environ.get("TM_MCP_KEY", "")
        if not _mcp_key:
            print(
                "[ThreatAssessor MCP] ERROR: TM_MCP_KEY env var required for network transport.\n"
                "  Set TM_MCP_KEY to a strong secret before starting with --transport sse/streamable-http.",
                flush=True,
            )
            raise SystemExit(1)
        _os.environ.setdefault("FASTMCP_HOST", _args.host)
        _os.environ.setdefault("FASTMCP_PORT", str(_args.port))
        # Pass the key to FastMCP as the bearer token guard
        _os.environ.setdefault("FASTMCP_AUTH_TOKEN", _mcp_key)
        print(f"[ThreatAssessor MCP] {_args.transport} on {_args.host}:{_args.port} (auth: TM_MCP_KEY)", flush=True)
        mcp.run(transport=_args.transport)
