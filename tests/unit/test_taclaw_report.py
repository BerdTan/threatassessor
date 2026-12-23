"""A later run's report must not keep the earlier run's block reason (CR-6)."""
from chatbot.api.routes.taclaw import _merge_agent_report


def test_passing_run_drops_the_earlier_block_reason_and_investigation():
    prev = {"gate": "BLOCK", "bouncer_reason": "old", "investigation": {"x": 1}, "agent_facts": "kept"}
    out = _merge_agent_report(prev, {"gate": "PASS"})
    assert out == {"gate": "PASS", "agent_facts": "kept"}


def test_blocked_run_keeps_its_own_reason():
    out = _merge_agent_report({"bouncer_reason": "old"}, {"gate": "BLOCK", "bouncer_reason": "new"})
    assert out == {"gate": "BLOCK", "bouncer_reason": "new"}


def test_unreadable_previous_report_is_replaced():
    assert _merge_agent_report(["not", "a", "dict"], {"gate": "PASS"}) == {"gate": "PASS"}
