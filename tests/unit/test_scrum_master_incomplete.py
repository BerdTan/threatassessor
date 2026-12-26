"""The ScrumMaster note names a critic that gave no answer (MQ-3)."""

from types import SimpleNamespace

from chatbot.modules.agents.critics.scrum_master_critic import ScrumMasterCritic


def _note(missing, initial=95.0):
    sm = ScrumMasterCritic.__new__(ScrumMasterCritic)
    sm._not_assessed = missing
    return sm._build_synthesis_note(initial, initial, 0, False, [], [])


def test_a_missing_critic_is_named_and_the_number_is_the_engines():
    note = _note(["tester"])
    assert note.startswith("Incomplete review: no answer from tester")
    assert "Engine confidence 95.0%" in note


def test_a_complete_review_says_nothing_about_gaps():
    note = _note([])
    assert note.startswith("Confidence 95.0%") and "Incomplete" not in note


def test_run_records_which_critics_failed(monkeypatch):
    sm = ScrumMasterCritic.__new__(ScrumMasterCritic)
    monkeypatch.setattr(sm, "_analyse_impediments", lambda result: [])
    monkeypatch.setattr(sm, "_build_action_plan", lambda *a, **k: [])
    monkeypatch.setattr(sm, "_extract_blindspots", lambda result: [])
    result = SimpleNamespace(
        architecture_name="a", final_confidence=95.0,
        architect_result=SimpleNamespace(validation_status="PASS"),
        tester_result=SimpleNamespace(validation_status="ERROR"),
    )
    assert "no answer from tester" in sm.run(result, ".", {}).synthesis_note
