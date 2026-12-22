"""ManagedAgentHarness (Entry 221, H9-H13): four stages and the pipeline that runs them.

    AgentPrepStage    sanitise, should_run, isolation check, credentials, spend gate (H9)
    AgentExecuteStage the model-and-tools loop (H10)
    AgentAuditStage   verdict, output scan, credential expiry (H11)
    AgentSynthStage   write the agent report, signal the EventBroker (H12)
    ManagedAgentHarness runs them in order, raises BlockedAgentError from a stage that
                      stops the run, and keeps a per-agent circuit breaker (H13)

AgentExecuteStage is the loop that used to live inside ``ManagedAgent.run()``. It is moved,
not changed: same checks in the same order, same supervisor relay
(``agent._execute_tool``), same results. ``ManagedAgent.run()`` now calls the harness and
returns the same ``ManagedAgentResult`` as before.

Block rule (Entry 302 item 2): a halt is a per-boundary result. A stage never retries and
never replays a tool that already ran; it reports what ran and stops.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

# outcome.status values
FINAL = "final"                  # model gave a final answer
FROZEN = "frozen"                # supervisor circuit breaker opened
LLM_ERROR = "llm_error"          # model call failed
MAX_ITERATIONS = "max_iterations"  # loop ended without a final answer (also covers token budget)
UNEXPECTED_STOP = "unexpected_stop"


@dataclass
class ExecuteOutcome:
    status: str
    content: str = ""          # raw final model text when status == FINAL
    tool_calls_made: int = 0
    tokens_used: int = 0
    stop_detail: str = ""      # why the loop stopped, for logs and tests


class AgentExecuteStage:
    """Run the tool loop for one agent run. Use one instance per run.

    ``tokens_so_far`` is kept current so the caller can still charge the ledger when the
    loop raises (a model call or tool that throws must not make spend vanish).
    """

    def __init__(self) -> None:
        self.tokens_so_far = 0

    def run(self, agent: Any, client: Any, messages: List[Dict[str, Any]],
            tools_schema: List[Dict[str, Any]]) -> ExecuteOutcome:
        total_tokens = 0
        tool_calls_made = 0
        detail = "max_iterations"

        for iteration in range(agent.max_iterations):
            # Circuit breaker: freeze if supervisor violation threshold reached.
            if agent._frozen:
                logger.error(
                    "ManagedAgent[%s] FROZEN after %d supervisor violations — halting run",
                    agent.agent_id, agent._supervisor_violations,
                )
                return ExecuteOutcome(FROZEN, tool_calls_made=tool_calls_made,
                                      tokens_used=total_tokens, stop_detail="supervisor_violations")

            if total_tokens >= agent.max_total_tokens:
                logger.warning(
                    "ManagedAgent[%s] token budget exhausted (%d >= %d) at iteration %d",
                    agent.agent_id, total_tokens, agent.max_total_tokens, iteration,
                )
                detail = "token_budget"
                break
            resp = client.chat(messages=messages, tools=tools_schema)
            total_tokens += resp.tokens_used
            self.tokens_so_far = total_tokens

            if resp.stop_reason == "error":
                logger.error("ManagedAgent[%s] LLM error at iteration %d", agent.agent_id, iteration)
                return ExecuteOutcome(LLM_ERROR, tool_calls_made=tool_calls_made,
                                      tokens_used=total_tokens, stop_detail="llm_error")

            if resp.stop_reason == "end_turn":
                return ExecuteOutcome(FINAL, content=resp.content or "",
                                      tool_calls_made=tool_calls_made, tokens_used=total_tokens)

            if resp.stop_reason == "tool_use" and resp.tool_calls:
                messages.append({
                    "role": "assistant",
                    "content": resp.content or "",
                    "tool_calls": [
                        {
                            "id": tc["id"],
                            "type": "function",
                            "function": {"name": tc["name"], "arguments": json.dumps(tc["input"])},
                        }
                        for tc in resp.tool_calls
                    ],
                })
                # Every tool goes through the supervisor relay; the stage never calls a handler.
                for tc in resp.tool_calls:
                    tool_calls_made += 1
                    result_str = agent._execute_tool(tc["name"], tc["input"])
                    messages.append({"role": "tool", "tool_call_id": tc["id"], "content": result_str})
                continue

            logger.warning("ManagedAgent[%s] unexpected stop_reason=%s", agent.agent_id, resp.stop_reason)
            return ExecuteOutcome(UNEXPECTED_STOP, tool_calls_made=tool_calls_made,
                                  tokens_used=total_tokens, stop_detail=str(resp.stop_reason))

        return ExecuteOutcome(MAX_ITERATIONS, tool_calls_made=tool_calls_made,
                              tokens_used=total_tokens, stop_detail=detail)


@dataclass
class AuditResult:
    success: bool
    output: Dict[str, Any]
    frozen: bool = False


class AgentAuditStage:
    """Turn an ``ExecuteOutcome`` into the run's verdict and close the run (H11).

    Dependencies are passed in, not imported (Entry 312): ``parse`` turns the final text
    into a dict, ``scan`` redacts injection in it, ``expire`` ends the run credentials.
    Expiry happens on every outcome and is safe to call twice. A stage failure never
    leaves credentials live.
    """

    def __init__(self, parse, scan, expire, max_iterations: int, max_total_tokens: int) -> None:
        self._parse, self._scan, self._expire = parse, scan, expire
        self._max_iterations, self._max_tokens = max_iterations, max_total_tokens

    def run(self, outcome: ExecuteOutcome) -> AuditResult:
        try:
            if outcome.status == FINAL:
                return AuditResult(True, self._scan(self._parse(outcome.content)))
            if outcome.status == FROZEN:
                return AuditResult(False, {"error": "agent frozen: supervisor violation threshold exceeded"},
                                   frozen=True)
            if outcome.status == LLM_ERROR:
                return AuditResult(False, {"error": "LLM call failed"})
            if outcome.stop_detail == "token_budget":
                return AuditResult(False, {"error": f"token budget ({self._max_tokens}) reached"})
            if outcome.status == UNEXPECTED_STOP:
                return AuditResult(False, {"error": f"unexpected stop ({outcome.stop_detail})"})
            return AuditResult(False, {"error": f"max_iterations ({self._max_iterations}) reached"})
        finally:
            self._expire()


# ── H9: prep ──────────────────────────────────────────────────────────────────

class BlockedAgentError(Exception):
    """A stage stopped the run before the model loop started (mirrors BlockedPipelineError).

    ``kind`` is "skip" when the agent chose not to run (should_run said no: normal, not an
    alarm) and "block" when a control stopped it (isolation, credentials, spend gate,
    circuit breaker). The harness turns either into the same skipped result the old
    ``run()`` returned; only a block is signalled to the EventBroker.
    """

    def __init__(self, skip_reason: str, *, kind: str = "block",
                 output: Optional[Dict[str, Any]] = None,
                 jev_gate_passed: Optional[bool] = None) -> None:
        super().__init__(skip_reason)
        self.skip_reason = skip_reason
        self.kind = kind
        self.output = output or {}
        self.jev_gate_passed = jev_gate_passed


@dataclass
class PrepOutcome:
    context: Dict[str, Any]
    run_id: str
    caller_id: str
    jev_gate_passed: Optional[bool]


class AgentPrepStage:
    """Everything that must hold before the first model call. Raises BlockedAgentError.

    Order is the order the old ``run()`` used: sanitise, should_run, isolation check,
    credentials, spend gate. The checks themselves stay on the agent (subclasses override
    them); this stage only sequences them and turns a failure into one error type.
    """

    def run(self, agent: Any, context: Dict[str, Any]) -> PrepOutcome:
        from chatbot.agents.managed.base import RunCredentials, _sanitize_context

        agent._supervisor_violations = 0
        agent._frozen = False
        context = _sanitize_context(context)

        ok, reason = agent.should_run(context)
        if not ok:
            logger.info("ManagedAgent[%s] skipped: %s", agent.agent_id, reason)
            raise BlockedAgentError(reason, kind="skip",
                                    jev_gate_passed=(False if "jev" in reason else None))
        jev_passed = True if "jev_gate" not in reason else None

        iso_ok, iso_reason = agent.confirm_isolation()
        if not iso_ok:
            logger.error("ManagedAgent[%s] confirm_isolation failed: %s", agent.agent_id, iso_reason)
            raise BlockedAgentError(f"confirm_isolation:{iso_reason}",
                                    output={"error": f"isolation check failed: {iso_reason}"},
                                    jev_gate_passed=jev_passed)

        run_id = str(uuid.uuid4())
        agent._run_credentials = RunCredentials(run_id=run_id)
        try:
            agent.provision_credentials(agent._run_credentials, context)
        except Exception as exc:
            logger.error("ManagedAgent[%s] credential provisioning failed: %s",
                         agent.agent_id, type(exc).__name__)
            agent._expire_credentials()
            raise BlockedAgentError(f"credential_provisioning_failed:{type(exc).__name__}",
                                    jev_gate_passed=jev_passed)
        logger.debug("ManagedAgent[%s] run_id=%s credentials provisioned", agent.agent_id, run_id)

        caller_id = str(context.get("caller_id") or f"agent:{agent.agent_id}")
        action, why = agent._spend_gate(caller_id)
        if action != "allow":
            logger.error("ManagedAgent[%s] spend gate %s: %s", agent.agent_id, action, why)
            agent._expire_credentials()
            raise BlockedAgentError(f"spend_gate:{action}:{why}", jev_gate_passed=jev_passed)
        return PrepOutcome(context, run_id, caller_id, jev_passed)


# ── H12: synth ────────────────────────────────────────────────────────────────

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def _safe_name(value: Any, default: str = "unknown") -> str:
    """A file name taken from run context: no separators, no leading dot, bounded."""
    s = _SAFE_NAME.sub("_", str(value or "")).lstrip(".")[:80]
    return s or default


class AgentSynthStage:
    """Write the agent's report and signal the EventBroker (H12).

    Both are best effort: a run that already finished must not turn into a failure
    because a disk or a sink is down. The report goes to ``report/<agent_id>/<arch>.json``
    (the agent's own namespace, Entry 221 constraint 3). The event carries counts and
    names, never the agent's output text.
    """

    def __init__(self, report_dir: Callable[[], Path], emit: Callable[[Any], None],
                 clock: Callable[[], str] = lambda: datetime.now(timezone.utc).isoformat()) -> None:
        self._report_dir, self._emit, self._clock = report_dir, emit, clock

    def run(self, agent_id: str, context: Dict[str, Any], run_id: str, outcome: ExecuteOutcome,
            audit: AuditResult) -> Optional[Path]:
        ts = self._clock()
        path: Optional[Path] = None
        try:
            d = Path(self._report_dir()) / _safe_name(agent_id)
            d.mkdir(parents=True, exist_ok=True)
            path = d / f"{_safe_name(context.get('arch_name'))}.json"
            existing: Dict[str, Any] = {}
            if path.exists():
                try:
                    loaded = json.loads(path.read_text())
                    existing = loaded if isinstance(loaded, dict) else {}
                except Exception:
                    existing = {}
            existing.update({
                "agent_id": agent_id, "arch_name": str(context.get("arch_name", "")),
                "run_id": run_id, "generated_at": ts, "success": audit.success,
                "status": outcome.status, "frozen": audit.frozen,
                "tool_calls_made": outcome.tool_calls_made, "tokens_used": outcome.tokens_used,
                "output": audit.output,
            })
            path.write_text(json.dumps(existing, indent=2, default=str))
        except Exception as exc:
            logger.warning("ManagedAgent[%s] report write failed (non-fatal): %s", agent_id, exc)
            path = None
        self._signal("agent_complete", agent_id, run_id, ts, {
            "success": audit.success, "status": outcome.status, "frozen": audit.frozen,
            "tool_calls_made": outcome.tool_calls_made, "tokens_used": outcome.tokens_used,
            "report": str(path) if path else "",
        })
        return path

    def _signal(self, event_type: str, agent_id: str, run_id: str, ts: str, payload: Dict[str, Any]) -> None:
        try:
            from chatbot.harness.event_broker import HarnessEvent
            self._emit(HarnessEvent(event_type, agent_id, run_id, ts, payload))
        except Exception as exc:
            logger.warning("ManagedAgent[%s] event signal failed (non-fatal): %s", agent_id, exc)


# ── H13: circuit breaker and pipeline ─────────────────────────────────────────

class AgentCircuitBreaker:
    """Opens after N consecutive failed runs of one agent; half-opens after a cooldown.

    A run that never reached the model (skip or block) is not a failure; a run that ended
    without a final answer is. State is per process, per agent id. The clock is injected.
    """

    def __init__(self, threshold: int = 3, cooldown_s: float = 300.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.threshold, self.cooldown_s, self._clock = threshold, cooldown_s, clock
        self._fails: Dict[str, int] = {}
        self._opened: Dict[str, float] = {}
        self._lock = threading.Lock()

    def is_open(self, agent_id: str) -> bool:
        with self._lock:
            t = self._opened.get(agent_id)
            if t is None:
                return False
            if self._clock() - t >= self.cooldown_s:
                del self._opened[agent_id]       # half-open: one more run is allowed
                self._fails[agent_id] = self.threshold - 1
                return False
            return True

    def record(self, agent_id: str, success: bool) -> None:
        with self._lock:
            if success:
                self._fails.pop(agent_id, None)
                self._opened.pop(agent_id, None)
                return
            n = self._fails.get(agent_id, 0) + 1
            self._fails[agent_id] = n
            if n >= self.threshold:
                self._opened[agent_id] = self._clock()

    def reset(self) -> None:
        with self._lock:
            self._fails.clear()
            self._opened.clear()


BREAKER = AgentCircuitBreaker()


def _default_report_dir() -> Path:
    from chatbot.config import get_settings
    return Path(get_settings().system.report_dir)


def _default_emit(event: Any) -> None:
    from chatbot.harness.event_broker import EventBrokerCritic
    broker = EventBrokerCritic()
    broker.emit(event)
    broker.flush()


class ManagedAgentHarness:
    """Prep -> Execute -> Audit -> Synth for one agent run (H13).

    ``run(agent, context)`` returns a ManagedAgentResult and never raises for a stage
    stop: BlockedAgentError is caught here and becomes a skipped result. Dependencies
    (report dir, emit, breaker) are arguments so a profile or a test can swap them.
    """

    def __init__(self, report_dir: Optional[Callable[[], Path]] = None,
                 emit: Optional[Callable[[Any], None]] = None,
                 breaker: Optional[AgentCircuitBreaker] = None) -> None:
        # Resolved at call time, so a test or profile can replace the module defaults.
        report_dir = report_dir or (lambda: _default_report_dir())
        emit = emit or (lambda ev: _default_emit(ev))
        self._synth = AgentSynthStage(report_dir, emit)
        self._breaker = breaker if breaker is not None else BREAKER

    def run(self, agent: Any, context: Dict[str, Any]) -> Any:
        from chatbot.agents.managed.base import ManagedAgentResult

        try:
            if self._breaker.is_open(agent.agent_id):
                raise BlockedAgentError("circuit_open:consecutive_failures")
            prep = AgentPrepStage().run(agent, context)
        except BlockedAgentError as blocked:
            if blocked.kind == "block":
                self._synth._signal("agent_blocked", agent.agent_id, "", self._synth._clock(),
                                    {"reason": blocked.skip_reason})
            return ManagedAgentResult(
                agent_id=agent.agent_id, success=False, output=blocked.output,
                skip_reason=blocked.skip_reason, jev_gate_passed=blocked.jev_gate_passed)

        execute = AgentExecuteStage()
        try:
            from agentic.llm_client import LLMClient
            client = LLMClient()
            tools_schema = [t.to_openai_schema() for t in agent.tools]
            messages: List[Dict[str, Any]] = [
                {"role": "system", "content": agent.system_prompt},
                {"role": "user", "content": agent.build_task(prep.context)},
            ]
            outcome = execute.run(agent, client, messages, tools_schema)
        except Exception as exc:
            # A crash (provider 500, tool error, bad task) is the failure the breaker exists to count; before this it
            # skipped the breaker and the event (code review 2026-12-20, FL-R1). Count it, say so, then re-raise.
            self._breaker.record(agent.agent_id, False)
            self._synth._signal("agent_failed", agent.agent_id, prep.run_id, self._synth._clock(),
                                {"error": type(exc).__name__})
            raise
        finally:
            # Charge what the loop spent, whatever the outcome, even when it raised
            # (Entry 311); credentials always end with the run.
            agent._charge_ledger(prep.caller_id, execute.tokens_so_far)
            agent._expire_credentials()

        audit = AgentAuditStage(
            parse=agent._parse_output, scan=agent._scan_output, expire=agent._expire_credentials,
            max_iterations=agent.max_iterations, max_total_tokens=agent.max_total_tokens,
        ).run(outcome)
        if outcome.stop_detail == "token_budget" or outcome.status == MAX_ITERATIONS:
            logger.warning("ManagedAgent[%s] run ended without an answer (%s)",
                           agent.agent_id, outcome.stop_detail)
        self._breaker.record(agent.agent_id, audit.success)
        self._synth.run(agent.agent_id, prep.context, prep.run_id, outcome, audit)
        return ManagedAgentResult(
            agent_id=agent.agent_id, success=audit.success, output=audit.output,
            frozen=audit.frozen, tool_calls_made=outcome.tool_calls_made,
            tokens_used=outcome.tokens_used, jev_gate_passed=prep.jev_gate_passed,
            supervisor_violations=agent._supervisor_violations,
        )
