"""A later run's report must not keep the earlier run's block reason or results (CR-6)."""
import json

from chatbot.api.routes.taclaw import _merge_agent_report, _supersede_incident

START, BEFORE, AFTER = "2026-12-23T10:00:00", "2026-12-23T09:00:00", "2026-12-23T10:05:00"


def test_passing_run_drops_the_earlier_block_reason_and_investigation():
    prev = {"gate": "BLOCK", "bouncer_reason": "old", "investigation": {"x": 1}, "agent_facts": "kept"}
    out = _merge_agent_report(prev, {"gate": "PASS"}, START)
    assert out == {"gate": "PASS", "agent_facts": "kept"}


def test_blocked_run_keeps_its_own_reason():
    out = _merge_agent_report({"bouncer_reason": "old"}, {"gate": "BLOCK", "bouncer_reason": "new"}, START)
    assert out == {"gate": "BLOCK", "bouncer_reason": "new"}


def test_skipped_investigator_does_not_inherit_the_earlier_run_results():
    prev = {"generated_at": BEFORE, "run_id": "r1", "success": True, "status": "done", "output": {"a": 1}}
    out = _merge_agent_report(prev, {"gate": "BLOCK", "generated_at": AFTER}, START)
    assert out == {"gate": "BLOCK", "generated_at": AFTER}


def test_results_written_during_this_job_are_kept():
    prev = {"generated_at": AFTER, "run_id": "r2", "output": {"a": 1}}
    assert _merge_agent_report(prev, {"gate": "BLOCK"}, START)["output"] == {"a": 1}


def test_unreadable_previous_report_is_replaced():
    assert _merge_agent_report(["not", "a", "dict"], {"gate": "PASS"}, START) == {"gate": "PASS"}


def test_earlier_incident_report_is_marked_superseded(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"gate": "BLOCK"}))
    _supersede_incident(p, "j2", "PASS", AFTER)
    assert json.loads(p.read_text())["superseded_by"] == {"job_id": "j2", "gate": "PASS", "generated_at": AFTER}
    _supersede_incident(tmp_path / "none.json", "j2", "PASS", AFTER)
    assert not (tmp_path / "none.json").exists()
