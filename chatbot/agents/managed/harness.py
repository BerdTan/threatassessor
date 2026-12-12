"""ManagedAgentHarness stages (Entry 221, H9-H13). This file holds AgentExecuteStage (H10)
and AgentAuditStage (H11).

AgentExecuteStage is the model-and-tools loop that used to live inside
``ManagedAgent.run()``. It is moved, not changed: same checks in the same order, same
supervisor relay (``agent._execute_tool``), same results. The stage returns an
``ExecuteOutcome``; ``run()`` turns that into a ``ManagedAgentResult``.

Block rule (Entry 302 item 2): a halt is a per-boundary result. The stage never retries
and never replays a tool that already ran; it reports what ran and stops.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, List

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
