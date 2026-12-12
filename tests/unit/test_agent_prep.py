"""H9 / Entry 311: the managed-agent run asks the spend gate, charges its tokens, and
never lets a raw credential reach a model message, a tool argument or the context."""
import json
from unittest.mock import MagicMock, patch

import pytest

from agentic.llm_client import ChatResponse
from chatbot.agents.managed.base import AgentTool, ManagedAgent
from chatbot.agents.managed.tool_registry import ToolRegistration
from chatbot.harness import spend_gate as sg
from chatbot.harness.spend_ledger import LEDGER

SECRET = "sk-RAW-SECRET-VALUE-123"


class _Agent(ManagedAgent):
    agent_id = "h9_probe"
    system_prompt = "probe"
    allowed_tools = ["seen"]
    seen_args: list = []

    def _register_tools(self):
        def handler(inp):
            self.seen_args.append(json.dumps(inp))
            return "ok"
        self._add_tool(AgentTool(name="seen", description="d",
                                 input_schema={"type": "object", "properties": {}},
                                 handler=handler),
                       policy=ToolRegistration(name="seen", description="d", risk_tier="read_only"))

    def provision_credentials(self, creds, context):
        creds.provision("handle:api", SECRET)

    def build_task(self, context):
        return f"task for {context.get('arch_name', '')}"


@pytest.fixture(autouse=True)
def _clean():
    LEDGER.reset()
    _Agent.seen_args = []
    yield
    LEDGER.reset()


def _client(tokens=40, tool_first=False):
    calls = {"n": 0}
    sent = []

    def chat(**kw):
        sent.append(json.dumps(kw.get("messages", []), default=str))
        calls["n"] += 1
        if tool_first and calls["n"] == 1:
            return ChatResponse(content="", tool_calls=[{"id": "t1", "name": "seen", "input": {"x": "handle:api"}}],
                                stop_reason="tool_use", tokens_used=tokens, model="m")
        return ChatResponse(content='{"done": true}', tool_calls=[], stop_reason="end_turn",
                            tokens_used=tokens, model="m")

    m = MagicMock()
    m.chat.side_effect = chat
    m.sent = sent
    m.calls = calls
    return m


class TestAgentSpendGate:
    def test_kill_switch_stops_run_before_any_model_call(self, tmp_path, monkeypatch):
        pol = tmp_path / "p.yaml"
        pol.write_text("bouncer:\n  kill_switch: true\n")
        monkeypatch.setattr(sg, "POLICY_PATH", pol)
        client = _client()
        with patch("agentic.llm_client.LLMClient", return_value=client):
            r = _Agent().run({"arch_name": "a"})
        assert not r.success and r.skip_reason.startswith("spend_gate:kill")
        assert client.calls["n"] == 0

    def test_over_limit_caller_is_throttled(self, tmp_path, monkeypatch):
        pol = tmp_path / "p.yaml"
        pol.write_text("bouncer:\n  kill_switch: false\n  caller_limits:\n    window_s: 60\n    max_tokens: 100\n")
        monkeypatch.setattr(sg, "POLICY_PATH", pol)
        LEDGER.record("caller-x", tokens=100)
        client = _client()
        with patch("agentic.llm_client.LLMClient", return_value=client):
            r = _Agent().run({"arch_name": "a", "caller_id": "caller-x"})
        assert r.skip_reason.startswith("spend_gate:throttle")
        assert client.calls["n"] == 0

    def test_run_charges_its_tokens_to_the_caller(self):
        client = _client(tokens=40)
        with patch("agentic.llm_client.LLMClient", return_value=client):
            r = _Agent().run({"arch_name": "a", "caller_id": "caller-y"})
        assert r.success
        assert LEDGER.totals("caller-y", 60)["tokens"] == 40

    def test_unreadable_policy_blocks_the_run(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sg, "POLICY_PATH", tmp_path / "missing.yaml")
        client = _client()
        with patch("agentic.llm_client.LLMClient", return_value=client):
            r = _Agent().run({"arch_name": "a"})
        assert r.skip_reason.startswith("spend_gate:block")
        assert client.calls["n"] == 0


class TestNoRawSecret:
    def test_secret_never_reaches_model_messages_or_tool_args(self):
        client = _client(tool_first=True)
        with patch("agentic.llm_client.LLMClient", return_value=client):
            r = _Agent().run({"arch_name": "a"})
        assert r.success and r.tool_calls_made == 1
        assert all(SECRET not in m for m in client.sent)
        assert all(SECRET not in a for a in _Agent.seen_args)
        assert SECRET not in json.dumps(r.output, default=str)
        assert SECRET not in repr(r)

    def test_credentials_expire_and_are_dropped_at_run_end(self):
        agent = _Agent()
        client = _client()
        with patch("agentic.llm_client.LLMClient", return_value=client):
            agent.run({"arch_name": "a"})
        assert agent._run_credentials is None  # expired and dropped at run end

    def test_provisioning_failure_stops_the_run(self):
        class Bad(_Agent):
            def provision_credentials(self, creds, context):
                raise RuntimeError("boom")
        client = _client()
        with patch("agentic.llm_client.LLMClient", return_value=client):
            r = Bad().run({"arch_name": "a"})
        assert r.skip_reason.startswith("credential_provisioning_failed")
        assert client.calls["n"] == 0


class TestExecuteStage:
    """H10: the loop lives in AgentExecuteStage; behaviour is unchanged."""

    def test_stage_statuses(self):
        from chatbot.agents.managed import harness as h
        a = _Agent()
        with patch("agentic.llm_client.LLMClient", return_value=_client()):
            r = a.run({"arch_name": "a"})
        assert r.success

        def err(**kw):
            return ChatResponse(content="", tool_calls=[], stop_reason="error", tokens_used=5, model="m")
        c = MagicMock(); c.chat.side_effect = err
        out = h.AgentExecuteStage().run(_Agent(), c, [], [])
        assert out.status == h.LLM_ERROR and out.tokens_used == 5

    def test_tokens_charged_when_the_loop_raises(self):
        c = MagicMock()
        c.chat.side_effect = [
            ChatResponse(content="", tool_calls=[{"id": "t", "name": "seen", "input": {}}],
                         stop_reason="tool_use", tokens_used=30, model="m"),
            RuntimeError("model down"),
        ]
        with patch("agentic.llm_client.LLMClient", return_value=c):
            with pytest.raises(RuntimeError):
                _Agent().run({"arch_name": "a", "caller_id": "caller-z"})
        assert LEDGER.totals("caller-z", 60)["tokens"] == 30

    def test_frozen_agent_halts_and_never_replays_a_ran_tool(self):
        a = _Agent()
        calls = {"n": 0}

        def chat(**kw):
            calls["n"] += 1
            # first call: one allowed tool and two disallowed ones -> circuit breaker opens
            return ChatResponse(content="", tool_calls=[
                {"id": "1", "name": "seen", "input": {}},
                {"id": "2", "name": "nope", "input": {}},
                {"id": "3", "name": "nope", "input": {}},
                {"id": "4", "name": "nope", "input": {}},
            ], stop_reason="tool_use", tokens_used=10, model="m")
        c = MagicMock(); c.chat.side_effect = chat
        with patch("agentic.llm_client.LLMClient", return_value=c):
            r = a.run({"arch_name": "a"})
        assert r.frozen and calls["n"] == 1          # no second model call after the freeze
        assert len(_Agent.seen_args) == 1             # the tool that ran, ran once and was not replayed


class TestAuditStage:
    def _stage(self, expired, **kw):
        from chatbot.agents.managed import harness as h
        return h.AgentAuditStage(parse=lambda c: {"text": c}, scan=lambda o: o,
                                 expire=lambda: expired.append(1),
                                 max_iterations=kw.get("it", 5), max_total_tokens=kw.get("tok", 100))

    def test_each_status_and_credentials_always_expire(self):
        from chatbot.agents.managed import harness as h
        for out, ok, frozen in [
            (h.ExecuteOutcome(h.FINAL, content="hi"), True, False),
            (h.ExecuteOutcome(h.FROZEN), False, True),
            (h.ExecuteOutcome(h.LLM_ERROR), False, False),
            (h.ExecuteOutcome(h.MAX_ITERATIONS, stop_detail="max_iterations"), False, False),
            (h.ExecuteOutcome(h.UNEXPECTED_STOP, stop_detail="weird"), False, False),
        ]:
            expired = []
            r = self._stage(expired).run(out)
            assert (r.success, r.frozen) == (ok, frozen)
            assert expired == [1]

    def test_token_budget_has_its_own_message(self):
        from chatbot.agents.managed import harness as h
        r = self._stage([]).run(h.ExecuteOutcome(h.MAX_ITERATIONS, stop_detail="token_budget"))
        assert "token budget (100)" in r.output["error"]

    def test_credentials_expire_even_if_scan_raises(self):
        from chatbot.agents.managed import harness as h
        expired = []
        st = h.AgentAuditStage(parse=lambda c: {}, scan=lambda o: 1 / 0,
                               expire=lambda: expired.append(1), max_iterations=1, max_total_tokens=1)
        try:
            st.run(h.ExecuteOutcome(h.FINAL, content="x"))
        except ZeroDivisionError:
            pass
        assert expired == [1]
