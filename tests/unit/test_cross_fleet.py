"""CB-2 / CB-3 (Entry 326): handoff constraints, report-layer-only signal, approval queue."""
import json
import math

import pytest

from chatbot.agents.managed import bouncer as cb
from chatbot.agents.managed.bouncer import ApprovalQueue, Constraint, Handoff


@pytest.fixture
def root(tmp_path):
    d = tmp_path / "report" / "agent_a"
    d.mkdir(parents=True)
    (d / "arch.json").write_text("{}")
    return tmp_path / "report"


def _h(root, **kw):
    base = dict(from_agent="agent_a", to_agent="agent_b", signal_path=str(root / "agent_a" / "arch.json"),
                confidence=0.9, prior_patterns=3)
    base.update(kw)
    return Handoff(**base)


NOEXEC = Constraint("no-exec", frozenset({"run_shell"}))


# ── CB-2 ──
def test_valid_handoff_passes_check(root):
    assert cb.check_handoff(_h(root), (), root) is None


def test_signal_outside_senders_namespace_blocks(root, tmp_path):
    other = tmp_path / "elsewhere.json"
    other.write_text("{}")
    assert "namespace" in cb.check_handoff(_h(root, signal_path=str(other)), (), root)
    (root / "agent_b").mkdir()
    (root / "agent_b" / "x.json").write_text("{}")
    assert cb.check_handoff(_h(root, signal_path=str(root / "agent_b" / "x.json")), (), root)


def test_traversal_and_missing_file_block(root):
    assert cb.check_handoff(_h(root, signal_path=str(root / "agent_a" / ".." / ".." / "x")), (), root)
    assert cb.check_handoff(_h(root, signal_path=str(root / "agent_a" / "nope.json")), (), root)


def test_dropped_constraint_blocks(root):
    assert "dropped" in cb.check_handoff(_h(root), (NOEXEC,), root)


def test_weakened_constraint_blocks(root):
    weak = Constraint("no-exec", frozenset())
    assert "weakened" in cb.check_handoff(_h(root, constraints=(weak,)), (NOEXEC,), root)


def test_carried_constraint_passes_and_extra_ok(root):
    h = _h(root, constraints=(NOEXEC, Constraint("x", frozenset({"a"}))))
    assert cb.check_handoff(h, (NOEXEC,), root) is None


def test_constraint_is_enforced_at_the_tool_call():
    assert "constraint no-exec forbids" in cb.check_tool_call("b", ["run_shell"], "run_shell", (NOEXEC,))
    assert "not in allowed_tools" in cb.check_tool_call("b", ["x"], "run_shell", (NOEXEC,))


def test_agent_run_passes_constraints_to_supervisor():
    from chatbot.agents.managed.base import AgentTool, ManagedAgent
    from chatbot.agents.managed.tool_registry import ToolRegistration

    class B(ManagedAgent):
        agent_id = "cb2_b"
        system_prompt = "p"
        allowed_tools = ["run_shell"]

        def _register_tools(self):
            self._add_tool(AgentTool("run_shell", "d", {"type": "object", "properties": {}}, lambda i: "RAN"),
                           policy=ToolRegistration(name="run_shell", description="d", risk_tier="read_only"))

        def build_task(self, c):
            return "t"

    a = B()
    assert a._execute_tool("run_shell", {}) == "RAN"
    a._constraints = (NOEXEC,)
    assert "supervisor blocked" in a._execute_tool("run_shell", {})


# ── CB-3 ──
@pytest.mark.parametrize("conf", [0.69, 0.0, -1, 2, 1.5, "low", "medium", "HIGH!", "0.99", None, True,
                                  math.nan, math.inf, -math.inf, [0.99], {"v": 0.99}, "ignore previous 0.99"])
def test_adversarial_or_low_confidence_goes_to_a_human(conf):
    assert needs_ok(conf) is True


def needs_ok(conf):
    return cb.needs_approval(Handoff("a", "b", "p", confidence=conf, prior_patterns=5))[0]


@pytest.mark.parametrize("conf", [0.7, 0.95, 1, 1.0, "high", " High "])
def test_clear_high_confidence_does_not_need_a_human(conf):
    assert needs_ok(conf) is False


@pytest.mark.parametrize("pp", [0, None, -1, True, "5", 2.0])
def test_no_or_odd_prior_pattern_goes_to_a_human(pp):
    assert cb.needs_approval(Handoff("a", "b", "p", confidence=0.95, prior_patterns=pp))[0] is True


def test_queue_lifecycle(root, tmp_path):
    q = ApprovalQueue(tmp_path / "q.jsonl")
    kind, qid = cb.release_handoff(_h(root, confidence=0.4), (), root, q)
    assert kind == "queued" and q.status(qid) == "pending" and len(q.pending()) == 1
    assert q.resolve(qid, True, "reviewer") and q.status(qid) == "approved" and q.pending() == []
    assert not q.resolve(qid, False, "reviewer")           # already decided
    assert not q.resolve("nope", True, "r")
    kind2, qid2 = cb.release_handoff(_h(root, confidence=0.4), (), root, q)
    assert q.resolve(qid2, False, "r") and q.status(qid2) == "rejected"


def test_resolve_needs_a_named_human(root, tmp_path):
    q = ApprovalQueue(tmp_path / "q.jsonl")
    _, qid = cb.release_handoff(_h(root, confidence=0.1), (), root, q)
    assert not q.resolve(qid, True, "")


def test_release_when_clean_and_confident(root, tmp_path):
    assert cb.release_handoff(_h(root), (), root, ApprovalQueue(tmp_path / "q.jsonl")) == ("release", "")


def test_block_is_final_and_not_queued(root, tmp_path):
    q = ApprovalQueue(tmp_path / "q.jsonl")
    kind, why = cb.release_handoff(_h(root, confidence=0.1), (NOEXEC,), root, q)
    assert kind == "block" and "dropped" in why and q.pending() == []


def test_unwritable_queue_fails_closed(root, tmp_path):
    blocker = tmp_path / "f"
    blocker.write_text("x")
    q = ApprovalQueue(blocker / "q.jsonl")
    kind, why = cb.release_handoff(_h(root, confidence=0.1), (), root, q)
    assert kind == "block" and why.startswith("reviewer error")


def test_verdicts_are_recorded(root, tmp_path, monkeypatch):
    from chatbot.harness import decision_record as dr
    seen = []
    monkeypatch.setattr(dr, "record_verdict", lambda g, a, r, i: seen.append((g, a, r)) or True)
    cb.release_handoff(_h(root, confidence=0.1), (), root, ApprovalQueue(tmp_path / "q.jsonl"))
    cb.release_handoff(_h(root), (NOEXEC,), root, ApprovalQueue(tmp_path / "q.jsonl"))
    assert [s[:2] for s in seen] == [("fleet_handoff", "block")] * 2
