"""
JevClient — shared System 1 client for all Jev integration points.

Features:
- JEV_ENABLED env var: must be "1"/"true"/"on"/"yes" to enable (opt-in, Entry 283); anything else → disabled
  Per-use switches and thresholds: JEV_USES below (Entry 373).
- Session-level circuit breaker: 3 consecutive API failures → _circuit_open=True
  Logged once; all subsequent calls return {} instantly.
- ask(state, questions) → dict of answers, or {} on any error / disabled
- is_enabled() → bool
- No LLM, no generation. Falls back silently — callers never raise.
"""
import logging
import os
import threading
from typing import Optional

logger = logging.getLogger(__name__)

JEV_API_URL = os.environ.get("JEV_API_URL", "https://api.typesafe.ai/v1/systemone")
JEV_MODEL = os.environ.get("JEV_MODEL", "jev-latest")

# Every use of Jev: (on by default, default threshold). JEV_ENABLED is the master switch;
# JEV_<USE> and JEV_<USE>_THRESHOLD override one use from .env (Entry 373).
JEV_USES = {
    "GOVERNANCE_SCAN":    (True,  0.85),  # at or above: flag injection, raise severity
    "MCP_GATE":           (True,  0.10),  # below: deny a high-risk tool call
    "CRITIC_SCREEN":      (True,  0.15),  # below: skip that critic
    "ROUTING":            (True,  0.85),  # confidence needed to pick the run mode
    "ADAPTER_CHOICE":     (True,  0.80),  # confidence needed to pick an input reader
    "INVESTIGATION_GATE": (True,  0.30),  # below: do not launch an investigation
    "EXPORT_POSTURE":     (True,  0.50),  # at or above: posture is consistent
    "TECHNIQUE_FILTER":   (False, 0.25),  # below: drop the technique; results then vary
    "LABELLER":           (True,  None),  # TATB labels for the Brain
}


def jev_threshold(use: str) -> float:
    """Threshold for one use: JEV_<USE>_THRESHOLD if it is a number from 0 to 1, else the default."""
    default = JEV_USES[use][1]
    raw = os.environ.get(f"JEV_{use}_THRESHOLD", "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if 0.0 <= value <= 1.0:
        return value
    logger.warning("JEV_%s_THRESHOLD is not a number from 0 to 1; using %s", use, default)
    return default
_FAILURE_THRESHOLD = 3


class JevClient:
    """Thread-safe Jev API client with circuit breaker and global enable/disable."""

    _lock = threading.Lock()
    _consecutive_failures = 0
    _circuit_open = False

    def __init__(self, api_key: Optional[str] = None, timeout: int = 10):
        self.api_key = api_key or os.environ.get("JEV_API_KEY", "")
        self.timeout = timeout

    @classmethod
    def is_enabled(cls, use: str | None = None) -> bool:
        """Return True only when Jev is explicitly opted in, a key is set and the circuit is closed.

        Opt-in (Entry 283): a key alone no longer enables it. Jev sends diagram text to a
        third party and can raise governance severity, so results are not deterministic
        or offline unless JEV_ENABLED is deliberately set to 1/true/on/yes.
        """
        env = os.environ.get("JEV_ENABLED", "").strip().lower()
        if env not in ("1", "true", "on", "yes"):
            return False
        if use and not cls.switched_on(use):
            return False
        if cls._circuit_open:
            return False
        return bool(os.environ.get("JEV_API_KEY", ""))

    @staticmethod
    def switched_on(use: str) -> bool:
        """The switch for one use, whatever the master switch says; unreadable keeps the default."""
        choice = os.environ.get(f"JEV_{use}", "").strip().lower()
        if choice in ("1", "true", "on", "yes"):
            return True
        if choice in ("0", "false", "off", "no"):
            return False
        return JEV_USES[use][0]

    def ask(self, state: dict, questions: dict) -> dict:
        """
        POST to Jev /v1/systemone. Returns answers dict on success, {} on any failure.
        Never raises. Updates circuit breaker on failure.
        """
        if not self.is_enabled():
            return {}
        import requests
        try:
            from agentic.redact import redact_obj   # LG-4: diagram text goes to a third party; fail closed (caught below)
            state, _ = redact_obj(state)
            resp = requests.post(
                JEV_API_URL,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json={"model": JEV_MODEL, "state": state, "questions": questions},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            with self.__class__._lock:
                self.__class__._consecutive_failures = 0
            return resp.json().get("answers", {})
        except Exception as exc:
            with self.__class__._lock:
                self.__class__._consecutive_failures += 1
                if self.__class__._consecutive_failures >= _FAILURE_THRESHOLD:
                    if not self.__class__._circuit_open:
                        self.__class__._circuit_open = True
                        logger.error(
                            "JevClient: circuit breaker OPEN after %d failures — "
                            "Jev disabled for this session. Last error: %s",
                            _FAILURE_THRESHOLD, exc,
                        )
                    return {}
            logger.warning("JevClient: API error (failure %d/%d): %s",
                           self.__class__._consecutive_failures, _FAILURE_THRESHOLD, exc)
            return {}

    @classmethod
    def reset_circuit(cls) -> None:
        """Reset circuit breaker. For tests only."""
        with cls._lock:
            cls._consecutive_failures = 0
            cls._circuit_open = False


_DEFAULT_CLIENT: Optional[JevClient] = None


def get_jev_client() -> JevClient:
    """Return the session-singleton JevClient."""
    global _DEFAULT_CLIENT
    if _DEFAULT_CLIENT is None:
        _DEFAULT_CLIENT = JevClient()
    return _DEFAULT_CLIENT
