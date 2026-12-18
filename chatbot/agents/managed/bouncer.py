"""CoreBouncer (CB-1, Entry 325): the fleet's hardening layers, in one place.

Extracted from ``ManagedAgent`` (Entry 222: one security authority, agents do not carry
their own security logic). Four layers:

  1. sanitize_context   untrusted run context is redacted or HTML-escaped before a prompt
  2. check_tool_call    per-agent allowlist, then the fleet tool registry, then the DR-1
                        allow record; fail closed (Entry 303)
  3. scan_output        instruction-override text in agent output is redacted
  4. violations_trip    three supervisor blocks freeze the agent

Cross-fleet (CB-2, CB-3, Entry 326): a handoff between fleets is data, not prose.
  check_handoff        report layer only, and no constraint dropped on the way
  needs_approval       low confidence or no prior pattern goes to a human queue
  ApprovalQueue        pending / approved / rejected; a reviewer error fails closed to a human

These are functions of their inputs and hold no state: the violation count and the frozen
flag stay on the agent run, so one agent's freeze never touches another. Behaviour is the
same as when this code lived in base.py; the existing tests passed unchanged.
"""
from __future__ import annotations

import json
import html
import logging
import math
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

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


def check_tool_call(agent_id: str, allowed_tools: List[str], name: str,
                    constraints: Tuple["Constraint", ...] = ()) -> Optional[str]:
    """None when the call may go ahead, else the block reason. Never raises.

    Layer 1: the agent's own allowed_tools. Layer 2: the fleet registry. A registry error,
    or a registered-agent denial, blocks. A tool missing from the registry blocks when the
    agent declared allowed_tools; legacy agents with no declaration still pass. Then the
    allow is counted (DR-1); when recording is on and fails, the call is blocked.
    """
    if allowed_tools and name not in allowed_tools:
        return f"tool {name!r} not in allowed_tools"
    for c in constraints:                      # a handed-over restriction (CB-2)
        if name in c.forbid_tools:
            return f"constraint {c.id} forbids tool {name!r}"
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


# ── CB-2: cross-fleet handoff ─────────────────────────────────────────────────

@dataclass(frozen=True)
class Constraint:
    """A restriction that travels with a handoff as checked data (Entry 309 req 1).

    A rule that exists only as prompt text does not count: the supervisor checks
    ``forbid_tools`` at every tool call of the receiving agent.
    """
    id: str
    forbid_tools: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class Handoff:
    """One fleet's signal to another. Fleets never call each other (Entry 221 constraint 1):
    the signal is a file in the sender's own report namespace, and the coordinator reads it."""
    from_agent: str
    to_agent: str
    signal_path: str                       # must be under report/<from_agent>/
    constraints: Tuple[Constraint, ...] = ()
    confidence: Any = None                 # number in [0,1] or "low"/"medium"/"high"
    prior_patterns: Optional[int] = None   # None = unknown, treated like zero


def check_handoff(h: Handoff, sender_active: Tuple[Constraint, ...], report_root: Path) -> Optional[str]:
    """None when the handoff may proceed to the approval step, else the block reason.

    1. The signal must be an existing file inside report/<from_agent>/ (report layer only).
    2. Every constraint active on the sender must be present on the handoff: a dropped
       restriction blocks (Entry 309 'rules that do not travel').
    """
    try:
        base = (Path(report_root) / h.from_agent).resolve()
        sig = Path(h.signal_path).resolve()
        if base not in sig.parents or not sig.is_file():
            return "signal not in the sender's report namespace"
    except Exception as exc:
        return f"signal path unreadable: {type(exc).__name__}"
    carried = {c.id: c for c in h.constraints}
    for c in sender_active:
        got = carried.get(c.id)
        if got is None or not set(c.forbid_tools) <= set(got.forbid_tools):
            return f"constraint {c.id} dropped or weakened in handoff"
    return None


# ── CB-3: human-in-the-loop threshold ─────────────────────────────────────────

CONFIDENCE_THRESHOLD = 0.7
# Words an agent may report instead of a number. The numbers are a guess, chosen so that
# only "high" passes the threshold; an unknown word is below it.
_CONF_WORDS = {"low": 0.3, "medium": 0.6, "high": 0.9}


def _confidence_value(c: Any) -> float:
    """A confidence in [0,1], or 0.0 for anything that is not clearly one (fail closed)."""
    if isinstance(c, bool):
        return 0.0
    if isinstance(c, str):
        return _CONF_WORDS.get(c.strip().lower(), 0.0)
    if isinstance(c, (int, float)) and math.isfinite(c) and 0.0 <= c <= 1.0:
        return float(c)
    return 0.0


def needs_approval(h: Handoff) -> Tuple[bool, str]:
    """(True, reason) when a human must approve. Never raises: any error asks a human."""
    try:
        if _confidence_value(h.confidence) < CONFIDENCE_THRESHOLD:
            return True, "confidence below threshold"
        if not isinstance(h.prior_patterns, int) or isinstance(h.prior_patterns, bool) or h.prior_patterns <= 0:
            return True, "no prior pattern"
        return False, ""
    except Exception as exc:
        return True, f"reviewer error: {type(exc).__name__}"


class ApprovalQueue:
    """Pending handoffs for a human. One jsonl file, append-only; the latest line per id wins.

    Only a person approves: ``approve`` is a method no agent tool exposes. A missing or
    unwritable queue means the handoff is not released.
    """

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()

    def _append(self, rec: Dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._path.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")

    def _latest(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        if self._path.exists():
            for line in self._path.read_text().splitlines():
                try:
                    r = json.loads(line)
                    out[r["id"]] = r
                except Exception:
                    continue
        return out

    def enqueue(self, h: Handoff, reason: str) -> str:
        qid = uuid.uuid4().hex[:12]
        self._append({"id": qid, "status": "pending", "reason": reason, "from": h.from_agent,
                      "to": h.to_agent, "signal_path": h.signal_path,
                      "constraints": [c.id for c in h.constraints],
                      "ts": datetime.now(timezone.utc).isoformat()})
        return qid

    def pending(self) -> List[Dict[str, Any]]:
        return [r for r in self._latest().values() if r.get("status") == "pending"]

    def status(self, qid: str) -> str:
        return self._latest().get(qid, {}).get("status", "unknown")

    def resolve(self, qid: str, approve: bool, by: str) -> bool:
        cur = self._latest().get(qid)
        if not cur or cur.get("status") != "pending" or not by:
            return False
        self._append({**cur, "status": "approved" if approve else "rejected", "by": by,
                      "ts": datetime.now(timezone.utc).isoformat()})
        return True


def release_handoff(h: Handoff, sender_active: Tuple[Constraint, ...], report_root: Path,
                    queue: ApprovalQueue) -> Tuple[str, str]:
    """('release'|'queued'|'block', detail). Recorded as a fleet_handoff verdict (DR-1).

    A block is final. A queue entry is released only when a human approves it (the caller
    checks ``queue.status(detail) == 'approved'``). Any error here queues or blocks; it
    never releases.
    """
    from chatbot.harness import decision_record as _dr
    inputs = {"from": h.from_agent, "to": h.to_agent, "constraints": [c.id for c in h.constraints]}
    try:
        why = check_handoff(h, sender_active, report_root)
        if why:
            _dr.record_verdict("fleet_handoff", "block", why, inputs)
            return "block", why
        ask, reason = needs_approval(h)
        if ask:
            qid = queue.enqueue(h, reason)
            _dr.record_verdict("fleet_handoff", "block", f"pending_approval:{reason}", inputs)
            return "queued", qid
        if not _dr.record_verdict("fleet_handoff", "allow", "", inputs):
            return "block", "decision record unavailable"
        return "release", ""
    except Exception as exc:
        _dr.record_verdict("fleet_handoff", "block", f"reviewer error: {type(exc).__name__}", inputs)
        return "block", f"reviewer error: {type(exc).__name__}"
