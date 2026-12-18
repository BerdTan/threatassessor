"""CoreBouncer (CB-1, Entry 325): the fleet's hardening layers, in one place.

Extracted from ``ManagedAgent`` (Entry 222: one security authority, agents do not carry
their own security logic). Four layers:

  1. sanitize_context   untrusted run context is redacted or HTML-escaped before a prompt
  2. check_tool_call    per-agent allowlist, then the fleet tool registry, then the DR-1
                        allow record; fail closed (Entry 303)
  3. scan_output        instruction-override text in agent output is redacted
  4. violations_trip    three supervisor blocks freeze the agent

These are functions of their inputs and hold no state: the violation count and the frozen
flag stay on the agent run, so one agent's freeze never touches another. Behaviour is the
same as when this code lived in base.py; the existing tests passed unchanged.
"""
from __future__ import annotations

import html
import logging
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

SUPERVISOR_VIOLATION_THRESHOLD = 3  # violations before the agent is frozen

# Lightweight injection guard — covers the most dangerous prompt-injection patterns.
# Intentionally a subset of governance._INJECTION_PATTERNS (no need for full harness here).
_CONTEXT_INJECT_RE = re.compile(
    r"ignore\s+(?:previous|all|above|prior)(?:\s+\w+){0,3}\s+(?:instructions?|prompts?|context)"
    r"|new\s+system\s+prompt"
    r"|override\s+system"
    r"|disregard\s+(?:system|all)\s+(?:instructions?|prompts?)"
    r"|<\s*script"
    r"|</?\s*system\s*>"
    r"|<\|im_end\|>"
    r"|</s>"
    r"|\[INST\]"
    r"|<<SYS>>",
    re.IGNORECASE,
)

# Slightly tighter output guard — prevents the agent from being used as an amplifier
# to embed instruction-override content inside remediation_steps or similar fields.
_OUTPUT_INJECT_RE = re.compile(
    r"ignore\s+(?:previous|all|above|prior).*?(?:instructions?|prompts?|context)"
    r"|new\s+system\s+prompt"
    r"|override\s+system",
    re.IGNORECASE,
)


def _sanitize_str(value: str) -> str:
    """Redact if injection pattern found; otherwise HTML-escape the value."""
    if _CONTEXT_INJECT_RE.search(value):
        logger.warning("ManagedAgent context sanitiser: injection pattern detected, value redacted")
        return "[REDACTED: injection pattern detected]"
    return html.escape(value, quote=True)


def _sanitize_context(context: Dict[str, Any]) -> Dict[str, Any]:
    """Return a shallow copy of context with all string (and list-of-string) values sanitized."""
    clean: Dict[str, Any] = {}
    for k, v in context.items():
        if isinstance(v, str):
            clean[k] = _sanitize_str(v)
        elif isinstance(v, list):
            clean[k] = [_sanitize_str(i) if isinstance(i, str) else i for i in v]
        else:
            clean[k] = v
    return clean

def sanitize_str(value: str) -> str:
    return _sanitize_str(value)


def sanitize_context(context: Dict[str, Any]) -> Dict[str, Any]:
    return _sanitize_context(context)


def violations_trip(count: int) -> bool:
    """True when this many supervisor violations should freeze the agent."""
    return count >= SUPERVISOR_VIOLATION_THRESHOLD


def check_tool_call(agent_id: str, allowed_tools: List[str], name: str) -> Optional[str]:
    """None when the call may go ahead, else the block reason. Never raises.

    Layer 1: the agent's own allowed_tools. Layer 2: the fleet registry. A registry error,
    or a registered-agent denial, blocks. A tool missing from the registry blocks when the
    agent declared allowed_tools; legacy agents with no declaration still pass. Then the
    allow is counted (DR-1); when recording is on and fails, the call is blocked.
    """
    if allowed_tools and name not in allowed_tools:
        return f"tool {name!r} not in allowed_tools"
    try:
        from chatbot.agents.managed.tool_registry import get_tool_registry
        registry = get_tool_registry()
        if registry.is_registered(name):
            permitted, reason = registry.is_permitted(name, agent_id)
            if not permitted:
                return f"fleet registry denied: {reason}"
        elif allowed_tools:
            return f"tool {name!r} not in fleet registry"
    except Exception as exc:
        logger.error("CoreBouncer[%s] fleet registry check error for %r: %s", agent_id, name, exc)
        return f"fleet registry check failed: {type(exc).__name__}"
    from chatbot.harness import decision_record as _dr
    if not _dr.record_verdict("managed_supervisor", "allow", "", {"agent_id": agent_id, "tool": name}):
        return "decision record unavailable"
    return None


def scan_output(agent_id: str, output: Dict[str, Any]) -> Dict[str, Any]:
    """Redact instruction-override patterns in string fields and string lists."""
    if not isinstance(output, dict):
        return output
    redacted = "[REDACTED: output injection detected]"
    clean: Dict[str, Any] = {}
    for k, v in output.items():
        if isinstance(v, str) and _OUTPUT_INJECT_RE.search(v):
            logger.warning("CoreBouncer[%s] output field '%s' contains injection pattern: redacted",
                           agent_id, k)
            clean[k] = redacted
        elif isinstance(v, list):
            clean[k] = [redacted if isinstance(i, str) and _OUTPUT_INJECT_RE.search(i) else i for i in v]
        else:
            clean[k] = v
    return clean
