"""Decision record (Entry 304, DR-1): one append-only jsonl line per gate verdict.

TA is the system of record; the model never writes here (Principle 5). The gates
still decide and return a verdict (Principle 7); this module only records it.

Rules:
- A record failure can never turn block/kill/throttle into allow. Non-allow
  verdicts are recorded best effort and stay in force either way.
- ``allow`` is counted per gate. Full allow records are off until
  ``decision_record.record_allow: true`` in agent_governance.yaml.
- When ``record_allow`` is on and an allow cannot be recorded (primary file and
  spill file both fail), the gate fails closed, unless breakglass is active.
- Breakglass is operator-owned (policy file only; no request or model can set it),
  needs a reason and an expiry no more than ``BREAKGLASS_MAX_HOURS`` ahead, and
  only waives the record requirement. It never waives block, kill or throttle.
  Every use is logged at ERROR and written to the spill file when possible.
- No model content and no diagram content. Caller is as asserted (a label).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import atexit
import json
import logging
import tempfile
import threading
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parents[2]
RECORD_PATH = _ROOT / "logs" / "decisions.jsonl"
SPILL_PATH = Path(tempfile.gettempdir()) / "ta_decisions_spill.jsonl"
BREAKGLASS_MAX_HOURS = 24
COUNT_FLUSH_EVERY = 100

_lock = threading.Lock()
_counts: dict[str, int] = {}
_flushed: dict[str, int] = {}  # count already written to the record, per gate


def counts() -> dict[str, int]:
    """Allow verdicts seen per gate since process start."""
    with _lock:
        return dict(_counts)


def flush_counts(path: Optional[Path] = None, policy_path: Any = None) -> int:
    """Write an ``allow_count`` line for every gate whose count moved since the last write.

    Without this, up to ``COUNT_FLUSH_EVERY - 1`` allows per gate vanish at process exit.
    Returns the number of lines written. Never raises.
    """
    try:
        _, sha = _policy(policy_path)
        with _lock:
            todo = {g: n for g, n in _counts.items() if n != _flushed.get(g, 0)}
        written = 0
        for gate, n in todo.items():
            if _write(_line(gate, "allow_count", "final", {"count": n}, sha), path):
                with _lock:
                    _flushed[gate] = n
                written += 1
        return written
    except Exception:
        return 0


atexit.register(flush_counts)


class TotalsTap:
    """Wraps a ledger and remembers what ``totals()`` returned, so the record can store it.

    The spend gate's throttle and allow verdicts depend on the ledger. Without these
    numbers a verdict cannot be re-derived (the Entry 304 replay finding).
    """

    def __init__(self, ledger: Any) -> None:
        self._ledger = ledger
        self.last: Optional[dict] = None

    def totals(self, caller_id: str, window_s: float) -> dict:
        t = self._ledger.totals(caller_id, window_s)
        self.last = {"requests": int(t.get("requests", 0)), "tokens": int(t.get("tokens", 0)),
                     "window_s": float(window_s)}
        return t


class _StoredLedger:
    def __init__(self, totals: dict) -> None:
        self._t = totals

    def totals(self, caller_id: str, window_s: float) -> dict:
        return {"requests": self._t.get("requests", 0), "tokens": self._t.get("tokens", 0)}


def _policy(policy_path: Any) -> tuple[dict, str]:
    """(decision_record section, policy sha256). Unreadable policy gives defaults."""
    try:
        import yaml

        from chatbot.harness import spend_gate as _sg

        path = Path(policy_path if policy_path is not None else _sg.POLICY_PATH)
        raw = path.read_bytes()
        data = yaml.safe_load(raw) or {}
        sec = data.get("decision_record") if isinstance(data, dict) else None
        return (sec if isinstance(sec, dict) else {}), hashlib.sha256(raw).hexdigest()
    except Exception:
        return {}, ""


def breakglass_active(section: dict, now: Optional[_dt.datetime] = None) -> tuple[bool, str]:
    """(active, reason). Anything malformed, expired or too long is inactive."""
    bg = section.get("breakglass")
    if not isinstance(bg, dict) or bg.get("enabled") is not True:
        return False, ""
    reason = bg.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return False, ""
    try:
        exp = bg.get("expires")
        if isinstance(exp, str):
            exp = _dt.datetime.fromisoformat(exp.replace("Z", "+00:00"))
        if not isinstance(exp, _dt.datetime):
            return False, ""
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=_dt.timezone.utc)
        now = now or _dt.datetime.now(_dt.timezone.utc)
        if exp <= now or exp - now > _dt.timedelta(hours=BREAKGLASS_MAX_HOURS):
            return False, ""
        return True, reason.strip()
    except Exception:
        return False, ""


def _append(path: Path, line: dict) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
        return True
    except Exception:
        return False


def _write(line: dict, path: Optional[Path]) -> str:
    """Primary file, then spill file. Returns 'primary', 'spill' or ''."""
    with _lock:
        if _append(Path(path) if path else RECORD_PATH, line):
            return "primary"
        if _append(SPILL_PATH, line):
            logger.error("decision_record: primary write failed, wrote to spill %s", SPILL_PATH)
            return "spill"
    return ""


def _line(gate: str, action: str, reason: str, inputs: dict, sha: str, **extra: Any) -> dict:
    return {
        "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "gate": gate,
        "action": action,
        "reason": reason,
        "policy_sha256": sha,
        "inputs": inputs,
        "caller": "asserted",
        **extra,
    }


def record_verdict(
    gate: str,
    action: str,
    reason: str = "",
    inputs: Optional[dict] = None,
    *,
    policy_path: Any = None,
    path: Optional[Path] = None,
) -> bool:
    """Record one verdict and say whether the caller may proceed on an allow.

    Returns True when the caller may proceed with an allow. For a non-allow
    action the return value is meaningless: the verdict stands. Never raises.
    """
    try:
        section, sha = _policy(policy_path)
        inputs = dict(inputs or {})
        if action != "allow":
            if not _write(_line(gate, action, reason, inputs, sha), path):
                logger.error("decision_record: could not record %s verdict for %s", action, gate)
            return False
        with _lock:
            n = _counts[gate] = _counts.get(gate, 0) + 1
        if section.get("record_allow") is not True:
            if n % COUNT_FLUSH_EVERY == 0:
                if _write(_line(gate, "allow_count", "", {"count": n}, sha), path):
                    with _lock:
                        _flushed[gate] = n
            return True
        if _write(_line(gate, action, reason, inputs, sha), path):
            return True
        active, why = breakglass_active(section)
        if active:
            logger.error("decision_record BREAKGLASS: allow for %s proceeds unrecorded (%s)", gate, why)
            _append(SPILL_PATH, _line(gate, "breakglass_allow", why, inputs, sha))
            return True
        logger.error("decision_record: cannot record allow for %s, failing closed", gate)
        return False
    except Exception as exc:  # fail closed on an allow, never relax a block
        logger.error("decision_record: unexpected %s", type(exc).__name__)
        return False


def replay(rec: dict, policy_path: Any) -> tuple[bool, str]:
    """Re-run the spend gate on a stored record's inputs. (same_action, detail).

    Only replayable when the policy file is byte-identical (hash match) and the
    ledger totals the gate read are stored on the record (``inputs.ledger_totals``).
    Older records without them are reported not replayable when they are throttles.
    """
    from chatbot.harness import spend_gate as _sg

    i = rec.get("inputs", {})
    stored = i.get("ledger_totals")
    if rec.get("action") == "throttle" and not isinstance(stored, dict):
        return False, "not replayable: no ledger totals stored on this record (written before DR-1 step 2)"
    _, sha = _policy(policy_path)
    if sha != rec.get("policy_sha256"):
        return False, "policy changed since the record was written"
    v = _sg.check(
        i.get("entry_point", ""),
        architecture=i.get("architecture", ""),
        caller_id=i.get("caller_id", ""),
        policy_path=policy_path,
        ledger=_StoredLedger(stored) if isinstance(stored, dict) else None,
        enforce_limits=isinstance(stored, dict),
    )
    return v.action == rec.get("action"), f"replayed {v.action}, recorded {rec.get('action')}"
