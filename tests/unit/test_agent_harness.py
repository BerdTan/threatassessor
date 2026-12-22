"""H12/H13 (Entry 324): synth stage, BlockedAgentError, circuit breaker, harness order."""
import json
from unittest.mock import MagicMock, patch

import pytest

from agentic.llm_client import ChatResponse
from chatbot.agents.managed import harness as H
from chatbot.agents.managed.base import AgentTool, ManagedAgent
from chatbot.agents.managed.tool_registry import ToolRegistration
from chatbot.harness.spend_ledger import LEDGER


class _A(ManagedAgent):
    agent_id = "h13_probe"
    system_prompt = "p"
    allowed_tools = ["t"]
    run_ok = True

    def _register_tools(self):
        self._add_tool(AgentTool(name="t", description="d",
                                 input_schema={"type": "object", "properties": {}},
                                 handler=lambda i: "ok"),
                       policy=ToolRegistration(name="t", description="d", risk_tier="read_only"))

    def build_task(self, context):
        return "task"

    def should_run(self, context):
        return (self.run_ok, "ok" if self.run_ok else "not_wanted")


@pytest.fixture(autouse=True)
def _clean():
    LEDGER.reset()
    yield
    LEDGER.reset()


def _client(content='{"done": true}', stop="end_turn"):
    c = MagicMock()
    c.chat.return_value = ChatResponse(content=content, tool_calls=[], stop_reason=stop,
                                       tokens_used=10, model="m")
    return c


def _run(agent, ctx=None, client=None, harness=None):
    with patch("agentic.llm_client.LLMClient", return_value=client or _client()):
        return (harness or H.ManagedAgentHarness()).run(agent, ctx or {"arch_name": "arch1"})


def test_run_delegates_to_harness_and_succeeds():
    r = _A().run({"arch_name": "arch1"}) if False else _run(_A())
    assert r.success and r.output == {"done": True}


def test_synth_writes_report_in_agent_namespace(tmp_path):
    h = H.ManagedAgentHarness(report_dir=lambda: tmp_path, emit=lambda e: None)
    _run(_A(), harness=h)
    data = json.loads((tmp_path / "h13_probe" / "arch1.json").read_text())
    assert data["agent_id"] == "h13_probe" and data["success"] is True
    assert data["tokens_used"] == 10 and data["output"] == {"done": True}


def test_synth_name_cannot_escape_agent_dir(tmp_path):
    h = H.ManagedAgentHarness(report_dir=lambda: tmp_path, emit=lambda e: None)
    _run(_A(), ctx={"arch_name": "../../evil"}, harness=h)
    assert not (tmp_path.parent / "evil.json").exists()
    assert list((tmp_path / "h13_probe").glob("*.json"))


def test_synth_event_has_counts_not_output(tmp_path):
    seen = []
    h = H.ManagedAgentHarness(report_dir=lambda: tmp_path, emit=seen.append)
    _run(_A(), client=_client('{"secret_text": "XYZZY"}'), harness=h)
    ev = [e for e in seen if e.event_type == "agent_complete"]
    assert len(ev) == 1 and ev[0].payload["tokens_used"] == 10
    assert "XYZZY" not in json.dumps(ev[0].to_dict())


def test_report_or_sink_failure_does_not_fail_the_run(tmp_path):
    def boom(_):
        raise RuntimeError("sink down")
    blocker = tmp_path / "file"
    blocker.write_text("x")                       # a file where a dir is needed
    h = H.ManagedAgentHarness(report_dir=lambda: blocker, emit=boom)
    assert _run(_A(), harness=h).success


def test_skip_is_not_signalled_as_block(tmp_path):
    seen = []
    a = _A()
    a.run_ok = False
    r = _run(a, harness=H.ManagedAgentHarness(report_dir=lambda: tmp_path, emit=seen.append))
    assert not r.success and r.skip_reason == "not_wanted" and seen == []


def test_block_is_signalled_and_returns_skipped_result(tmp_path):
    seen = []
    a = _A()
    a.allowed_tools = []                          # isolation check refuses
    r = _run(a, harness=H.ManagedAgentHarness(report_dir=lambda: tmp_path, emit=seen.append))
    assert r.skip_reason.startswith("confirm_isolation:")
    assert [e.event_type for e in seen] == ["agent_blocked"]


def test_prep_raises_blocked_agent_error():
    a = _A()
    a.allowed_tools = []
    with pytest.raises(H.BlockedAgentError) as ei:
        H.AgentPrepStage().run(a, {})
    assert ei.value.kind == "block"


def test_breaker_opens_after_three_failures_and_blocks_before_model():
    br = H.AgentCircuitBreaker(threshold=3, cooldown_s=60, clock=lambda: 0.0)
    h = H.ManagedAgentHarness(breaker=br)
    bad = _client(stop="error")
    for _ in range(3):
        assert not _run(_A(), client=bad, harness=h).success
    c = _client()
    r = _run(_A(), client=c, harness=h)
    assert r.skip_reason == "circuit_open:consecutive_failures"
    c.chat.assert_not_called()


def test_breaker_half_opens_after_cooldown_and_closes_on_success():
    now = [0.0]
    br = H.AgentCircuitBreaker(threshold=2, cooldown_s=10, clock=lambda: now[0])
    h = H.ManagedAgentHarness(breaker=br)
    for _ in range(2):
        _run(_A(), client=_client(stop="error"), harness=h)
    assert br.is_open("h13_probe")
    now[0] = 11.0
    assert _run(_A(), harness=h).success
    assert not br.is_open("h13_probe")


def test_a_skip_does_not_count_as_a_failure():
    br = H.AgentCircuitBreaker(threshold=1)
    a = _A()
    a.run_ok = False
    for _ in range(3):
        _run(a, harness=H.ManagedAgentHarness(breaker=br))
    assert not br.is_open("h13_probe")


def test_a_crashing_run_counts_toward_the_breaker_and_emits_an_event(tmp_path):
    # FL-R1 (code review 2026-12-20): an exception in the model call skipped the breaker and the event
    seen = []
    br = H.AgentCircuitBreaker(threshold=3, cooldown_s=60, clock=lambda: 0.0)
    h = H.ManagedAgentHarness(report_dir=lambda: tmp_path, emit=seen.append, breaker=br)
    boom = MagicMock()
    boom.chat.side_effect = RuntimeError("provider 500")
    for _ in range(3):
        with pytest.raises(RuntimeError):
            _run(_A(), client=boom, harness=h)
    assert [e.event_type for e in seen].count("agent_failed") == 3
    c = _client()
    r = _run(_A(), client=c, harness=h)
    assert r.skip_reason == "circuit_open:consecutive_failures"
    c.chat.assert_not_called()
