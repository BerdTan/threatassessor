"""TAchannel in-face (CH-1, Entry 315): stamp every artefact with an envelope at the door.

A stamp, not an orchestrator: it records who/what/where and checks the channel allowlist.
It does not route, prioritise (CH-3) or grade origin (CH-2). Until CH-2 every artefact is
grade 4 (self-asserted); a hash computed on receipt proves integrity from here on, not origin.
Failure mode copies DR-1: primary file, then spill file; in enforce mode a stamp that cannot
be recorded is refused unless an operator breakglass is active.
"""
from __future__ import annotations

import hashlib
import json
import logging
import tempfile
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = _ROOT / "policies" / "channels.yaml"
RECORD_PATH = _ROOT / "logs" / "channel_envelopes.jsonl"
SPILL_PATH = Path(tempfile.gettempdir()) / "ta_channel_spill.jsonl"
_lock = threading.Lock()
_cache: dict = {}

GRADE_SELF_ASSERTED = 4  # the floor: nothing but the caller's word
# CH-2: grades describe what we can show, never "verified origin". Grade 1 (signed or attested)
# is not built: no signed source exists to check yet. Say "grade N" in any claim.
GRADE_NAMES = {
    2: "fetched by TA over https from an allowlisted host; hash of what we got recorded",
    3: "caller supplied a sha256 separately and it matched what we received (integrity, not origin)",
    4: "self-asserted: arrived with nothing to check",
}


class ChannelRefused(Exception):
    """Raised in enforce mode only."""


@dataclass
class Envelope:
    id: str
    sha256: str
    format: str
    channel: str
    authorised_by: str
    received_at: str
    provenance_grade: int = GRADE_SELF_ASSERTED
    priority: str = "normal"  # CH-3 owns this
    lineage_id: str = ""
    size: int = 0
    direction: str = "in"  # "out" for TAchannel:out (CH-4)
    verdict: str = "allow"  # allow | would_refuse (observe) | breakglass_allow
    reason: str = ""
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return asdict(self)


def _policy(path: Optional[Path] = None) -> tuple[dict, bool]:
    """(policy, readable). An unreadable policy is not silently treated as permissive."""
    try:
        import yaml

        pth = Path(path or POLICY_PATH)
        key = (str(pth), pth.stat().st_mtime_ns)  # re-read only when the file changes
        if key not in _cache:
            _cache.clear()
            _cache[key] = yaml.safe_load(pth.read_bytes()) or {}
        data = _cache[key]
        return (data if isinstance(data, dict) else {}), isinstance(data, dict)
    except Exception:
        return {}, False


def _append(path: Path, line: dict) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
        return True
    except Exception:
        return False


def _record(line: dict, path: Optional[Path]) -> str:
    with _lock:
        if _append(Path(path) if path else RECORD_PATH, line):
            return "primary"
        if _append(SPILL_PATH, line):
            logger.error("channel: primary write failed, wrote to spill %s", SPILL_PATH)
            return "spill"
    return ""


PRIORITIES = ("critical", "high", "normal", "low")


def priority_for(env: "Envelope", pol: dict) -> tuple[str, str]:
    """(priority, why) from the policy rule table. Malformed rules are skipped, never fatal."""
    table = pol.get("priority") if isinstance(pol.get("priority"), dict) else {}
    default = table.get("default") if table.get("default") in PRIORITIES else "normal"
    for rule in table.get("rules") or []:
        try:
            w, pr = rule["when"], rule["priority"]
            if pr not in PRIORITIES:
                continue
            fmts = w.get("format")
            fmts = [fmts] if isinstance(fmts, str) else fmts
            ok = (("channel" not in w or w["channel"] == env.channel)
                  and (fmts is None or env.format in fmts)
                  and ("grade_at_least" not in w or env.provenance_grade <= int(w["grade_at_least"]))
                  and ("size_over" not in w or env.size > int(w["size_over"])))
            if ok:
                return pr, str(rule.get("why", ""))
        except Exception:
            continue
    return default, ""


def grade_for(content_sha: str, spec: dict, source_url: str, fetched_by_ta: bool,
              expected_sha256: str) -> tuple[int, str]:
    """(grade, problem). A hash mismatch is a problem, not a lower grade."""
    from urllib.parse import urlparse

    if expected_sha256 and expected_sha256.lower() != content_sha:
        return GRADE_SELF_ASSERTED, "supplied sha256 does not match the received artefact"
    if fetched_by_ta and source_url:
        u = urlparse(source_url)
        hosts = (spec or {}).get("fetch_hosts") or []
        if u.scheme == "https" and u.hostname and u.hostname.lower() in [h.lower() for h in hosts]:
            return 2, ""
    if expected_sha256:
        return 3, ""
    return GRADE_SELF_ASSERTED, ""


def stamp(
    content: bytes,
    *,
    channel: str,
    fmt: str = "unknown",
    lineage_id: str = "",
    authorised_by: str = "",
    source_url: str = "",
    destination: str = "",
    fetched_by_ta: bool = False,
    expected_sha256: str = "",
    policy_path: Optional[Path] = None,
    record_path: Optional[Path] = None,
    now: Optional[datetime] = None,
    **extra: Any,
) -> Envelope:
    pol, readable = _policy(policy_path)
    enforce = pol.get("mode") == "enforce" or not readable  # unreadable policy fails closed
    spec = (pol.get("channels") or {}).get(channel) if readable else None
    env = Envelope(
        id=uuid.uuid4().hex,
        sha256=hashlib.sha256(content).hexdigest(),
        format=fmt,
        channel=channel,
        authorised_by=authorised_by or (spec or {}).get("authorised_by", ""),
        received_at=(now or datetime.now(timezone.utc)).isoformat(),
        lineage_id=lineage_id,
        size=len(content),
        extra=dict(extra),
    )
    grade_problem = ""
    if readable:
        env.provenance_grade, grade_problem = grade_for(env.sha256, spec or {}, source_url, fetched_by_ta, expected_sha256)
        if source_url:
            env.extra["source_url"] = source_url
    if readable:
        env.priority, why = priority_for(env, pol)
        if why:
            env.extra["priority_why"] = why
    problem = grade_problem
    if readable and isinstance(spec, dict) and spec.get("direction") == "out":
        env.direction = "out"
        env.extra["destination"] = destination
        hosts = spec.get("allowed_hosts")
        if hosts is not None:  # None = local sink, no network host to check
            from urllib.parse import urlparse
            host = (urlparse(destination).hostname or "").lower()
            if host not in [str(h).lower() for h in hosts]:
                problem = f"destination host {host or destination!r} is not allowlisted for {channel!r}"
    if not readable:
        problem = "channel policy unreadable"
    elif problem:
        pass
    elif not isinstance(spec, dict) or spec.get("enabled") is not True:
        problem = f"channel {channel!r} is not allowlisted"
    elif len(content) > int(spec.get("max_bytes", 0) or 0):
        problem = f"{len(content)} bytes exceeds the channel limit"
    if problem:
        env.reason = problem
        env.verdict = "would_refuse"
    written = _record(env.as_dict(), record_path)
    if not written:
        env.reason = (env.reason + "; " if env.reason else "") + "stamp could not be recorded"
        env.verdict = "would_refuse"
        problem = problem or env.reason
    if problem and enforce:
        from chatbot.harness.decision_record import breakglass_active

        active, why = breakglass_active(pol)
        if not active:
            raise ChannelRefused(env.reason)
        env.verdict, env.reason = "breakglass_allow", f"breakglass: {why}"
        logger.error("channel: breakglass allow (%s)", why)
        _append(SPILL_PATH, env.as_dict())
    return env


def gate_post(url: str, payload: bytes, channel: str) -> bool:
    """CH-4: call before any outbound POST. False = do not send (enforce mode refused it).
    Observe mode records and returns True; a stamping fault never blocks in observe mode."""
    try:
        stamp(payload, channel=channel, destination=url, fmt="json")
        return True
    except ChannelRefused as exc:
        logger.warning("TAchannel:out refused %s: %s", channel, exc)
        return False
    except Exception:
        return True
