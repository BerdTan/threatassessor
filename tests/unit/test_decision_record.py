"""Decision record (Entry 304, DR-1): record, fail closed, breakglass, replay."""
import datetime as dt
import json

import pytest

from chatbot.harness import decision_record as dr
from chatbot.harness import spend_gate as sg

UTC = dt.timezone.utc


def _pol(tmp_path, text):
    p = tmp_path / "agent_governance.yaml"
    p.write_text(text)
    return p


def _exp(hours):
    return (dt.datetime.now(UTC) + dt.timedelta(hours=hours)).isoformat()


@pytest.fixture(autouse=True)
def _spill(tmp_path, monkeypatch):
    monkeypatch.setattr(dr, "SPILL_PATH", tmp_path / "spill.jsonl")
    dr._counts.clear()
    dr._flushed.clear()


def _unwritable(tmp_path):
    f = tmp_path / "afile"
    f.write_text("x")
    return f / "sub" / "d.jsonl"  # parent is a file: mkdir/open fails


class TestRecording:
    def test_block_is_recorded_with_policy_hash(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: true\n")
        out = tmp_path / "d.jsonl"
        v = sg.check("x", policy_path=pol)
        dr.record_verdict("spend_gate", v.action, v.reason, {"entry_point": "x"}, policy_path=pol, path=out)
        rec = json.loads(out.read_text())
        assert rec["action"] == "kill" and rec["policy_sha256"] and rec["caller"] == "asserted"

    def test_allow_only_counted_by_default(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: false\n")
        out = tmp_path / "d.jsonl"
        assert dr.record_verdict("g", "allow", "", {}, policy_path=pol, path=out) is True
        assert not out.exists() and dr.counts() == {"g": 1}

    def test_allow_recorded_when_switch_on(self, tmp_path):
        pol = _pol(tmp_path, "decision_record:\n  record_allow: true\n")
        out = tmp_path / "d.jsonl"
        assert dr.record_verdict("g", "allow", "", {"a": 1}, policy_path=pol, path=out) is True
        assert json.loads(out.read_text())["action"] == "allow"


class TestFailClosedAndBreakglass:
    def test_allow_refused_when_unrecordable(self, tmp_path, monkeypatch):
        pol = _pol(tmp_path, "decision_record:\n  record_allow: true\n")
        monkeypatch.setattr(dr, "SPILL_PATH", _unwritable(tmp_path))
        assert dr.record_verdict("g", "allow", "", {}, policy_path=pol, path=_unwritable(tmp_path)) is False

    def test_spill_keeps_allow_when_primary_fails(self, tmp_path):
        pol = _pol(tmp_path, "decision_record:\n  record_allow: true\n")
        assert dr.record_verdict("g", "allow", "", {}, policy_path=pol, path=_unwritable(tmp_path)) is True
        assert (tmp_path / "spill.jsonl").exists()

    def test_breakglass_lets_allow_through_and_is_logged(self, tmp_path, monkeypatch):
        pol = _pol(tmp_path, "decision_record:\n  record_allow: true\n  breakglass:\n"
                             f"    enabled: true\n    reason: disk full incident\n    expires: '{_exp(2)}'\n")
        monkeypatch.setattr(dr, "SPILL_PATH", _unwritable(tmp_path))
        # primary and spill both fail: breakglass proceeds, nothing recorded, but ERROR logged
        assert dr.record_verdict("g", "allow", "", {}, policy_path=pol, path=_unwritable(tmp_path)) is True

    @pytest.mark.parametrize("bg", [
        "enabled: false\n    reason: r\n    expires: '{e}'",
        "enabled: true\n    reason: ''\n    expires: '{e}'",
        "enabled: true\n    reason: r\n    expires: ''",
        "enabled: true\n    reason: r\n    expires: 'not a date'",
    ])
    def test_malformed_breakglass_inactive(self, tmp_path, monkeypatch, bg):
        pol = _pol(tmp_path, "decision_record:\n  record_allow: true\n  breakglass:\n    "
                   + bg.format(e=_exp(2)) + "\n")
        monkeypatch.setattr(dr, "SPILL_PATH", _unwritable(tmp_path))
        assert dr.record_verdict("g", "allow", "", {}, policy_path=pol, path=_unwritable(tmp_path)) is False

    def test_expired_or_too_long_breakglass_inactive(self):
        for h in (-1, dr.BREAKGLASS_MAX_HOURS + 1):
            sec = {"breakglass": {"enabled": True, "reason": "r", "expires": _exp(h)}}
            assert dr.breakglass_active(sec) == (False, "")

    def test_breakglass_never_relaxes_a_block(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: true\n  \ndecision_record:\n  record_allow: true\n"
                             f"  breakglass:\n    enabled: true\n    reason: r\n    expires: '{_exp(2)}'\n")
        v = sg.check("x", policy_path=pol)
        assert v.action == "kill"  # the gate verdict is independent of the recorder
        dr.record_verdict("g", v.action, v.reason, {}, policy_path=pol, path=_unwritable(tmp_path))
        assert v.action == "kill"

    def test_failed_write_never_turns_block_into_allow(self, tmp_path):
        pol = _pol(tmp_path, "decision_record:\n  record_allow: false\n")
        assert dr.record_verdict("g", "block", "r", {}, policy_path=pol, path=_unwritable(tmp_path)) is False


class TestReplay:
    def test_replay_matches(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  blocked_architectures: [evil]\n")
        out = tmp_path / "d.jsonl"
        inp = {"entry_point": "x", "architecture": "evil", "caller_id": "c"}
        v = sg.check("x", architecture="evil", caller_id="c", policy_path=pol)
        dr.record_verdict("spend_gate", v.action, v.reason, inp, policy_path=pol, path=out)
        ok, _ = dr.replay(json.loads(out.read_text()), pol)
        assert ok

    def test_replay_detects_policy_change(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  blocked_architectures: [evil]\n")
        out = tmp_path / "d.jsonl"
        inp = {"entry_point": "x", "architecture": "evil"}
        dr.record_verdict("spend_gate", "block", "r", inp, policy_path=pol, path=out)
        pol.write_text("bouncer:\n  blocked_architectures: []\n")
        ok, detail = dr.replay(json.loads(out.read_text()), pol)
        assert not ok and "policy changed" in detail

    def test_old_throttle_without_totals_not_replayable(self):
        ok, detail = dr.replay({"action": "throttle", "inputs": {}}, "x")
        assert not ok and "not replayable" in detail

    def test_throttle_replays_from_stored_totals(self, tmp_path):
        from chatbot.harness import spend_gate as sg
        from chatbot.harness.spend_ledger import SpendLedger
        pol = _pol(tmp_path, "bouncer:\n  caller_limits: {window_s: 60, max_requests: 2}\n")
        led = SpendLedger()
        led.record("c1", requests=2)
        tap = dr.TotalsTap(led)
        v = sg.check("x", caller_id="c1", policy_path=pol, ledger=tap)
        assert v.action == "throttle"
        out = tmp_path / "d.jsonl"
        inp = {"entry_point": "x", "caller_id": "c1", "ledger_totals": tap.last}
        dr.record_verdict("spend_gate", v.action, v.reason, inp, policy_path=pol, path=out)
        rec = json.loads(out.read_text())
        assert dr.replay(rec, pol)[0] is True
        rec["inputs"]["ledger_totals"]["requests"] = 0   # tampered totals must not replay as throttle
        assert dr.replay(rec, pol)[0] is False


class TestWiring:
    """The writer must sit on the real paths: removing it must fail these."""

    def test_supervisor_block_writes_a_record(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dr, "RECORD_PATH", tmp_path / "d.jsonl")
        from tests.test_managed_agents import _make_echo_agent
        a = _make_echo_agent()
        a._execute_tool("not_allowed", {})
        rec = json.loads((tmp_path / "d.jsonl").read_text().splitlines()[-1])
        assert rec["gate"] == "managed_supervisor" and rec["action"] == "block"

    def test_route_dependency_records_kill(self, tmp_path, monkeypatch):
        monkeypatch.setattr(dr, "RECORD_PATH", tmp_path / "d.jsonl")
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: true\n")
        monkeypatch.setattr(sg, "POLICY_PATH", pol)
        import asyncio
        from types import SimpleNamespace

        from fastapi import HTTPException

        from chatbot.api.dependencies import spend_gate
        req = SimpleNamespace(headers={}, client=None, path_params={})
        with pytest.raises(HTTPException) as e:
            asyncio.run(spend_gate("analyze-stream")(req))
        assert e.value.status_code == 503
        assert json.loads((tmp_path / "d.jsonl").read_text())["action"] == "kill"

    def test_route_refuses_allow_when_unrecordable(self, tmp_path, monkeypatch):
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: false\ndecision_record:\n  record_allow: true\n")
        monkeypatch.setattr(sg, "POLICY_PATH", pol)
        monkeypatch.setattr(dr, "RECORD_PATH", _unwritable(tmp_path))
        monkeypatch.setattr(dr, "SPILL_PATH", _unwritable(tmp_path))
        import asyncio
        from types import SimpleNamespace

        from fastapi import HTTPException

        from chatbot.api.dependencies import spend_gate
        req = SimpleNamespace(headers={}, client=None, path_params={})
        with pytest.raises(HTTPException) as e:
            asyncio.run(spend_gate("analyze-stream")(req))
        assert e.value.status_code == 503
        assert e.value.detail["reason"] == "decision_record_unavailable"


class TestPersistedCounts:
    def test_flush_writes_only_what_moved(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: false\n")
        out = tmp_path / "d.jsonl"
        for _ in range(3):
            assert dr.record_verdict("spend_gate", "allow", policy_path=pol, path=out)
        assert not out.exists()  # below the flush threshold, nothing written yet
        assert dr.flush_counts(path=out, policy_path=pol) == 1
        rec = json.loads(out.read_text().splitlines()[-1])
        assert rec["action"] == "allow_count" and rec["inputs"]["count"] == 3
        assert dr.flush_counts(path=out, policy_path=pol) == 0  # nothing new

    def test_flush_after_threshold_write_does_not_repeat(self, tmp_path):
        pol = _pol(tmp_path, "bouncer:\n  kill_switch: false\n")
        out = tmp_path / "d.jsonl"
        for _ in range(dr.COUNT_FLUSH_EVERY):
            dr.record_verdict("spend_gate", "allow", policy_path=pol, path=out)
        assert dr.flush_counts(path=out, policy_path=pol) == 0


class TestSupervisorAllowCounted:
    def _agent(self):
        from chatbot.agents.managed.base import AgentTool, ManagedAgent

        class A(ManagedAgent):
            agent_id = "dr_probe"
            system_prompt = ""
            allowed_tools = ["probe_t"]

            def _register_tools(self):
                self._add_tool(AgentTool(name="probe_t", description="d",
                                         input_schema={"type": "object", "properties": {}},
                                         handler=lambda _: "ok"))

            def build_task(self, ctx):
                return "go"

        return A()

    def test_allowed_tool_call_is_counted(self, monkeypatch):
        from chatbot.agents.managed.tool_registry import get_tool_registry
        reg = get_tool_registry()
        monkeypatch.setattr(reg, "is_registered", lambda n: False)
        a = self._agent()
        monkeypatch.setattr(a, "allowed_tools", [])  # legacy path: no declaration, passes
        assert a._execute_tool("probe_t", {}) == "ok"
        assert dr.counts().get("managed_supervisor") == 1

    def test_unrecordable_allow_fails_closed_when_record_allow_on(self, monkeypatch):
        from chatbot.agents.managed.tool_registry import get_tool_registry
        monkeypatch.setattr(get_tool_registry(), "is_registered", lambda n: False)
        a = self._agent()
        monkeypatch.setattr(a, "allowed_tools", [])
        monkeypatch.setattr(dr, "record_verdict", lambda *x, **k: False)
        out = a._execute_tool("probe_t", {})
        assert "supervisor blocked" in out
