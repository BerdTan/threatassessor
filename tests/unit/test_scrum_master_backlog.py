"""A redesign plan shows the highest-severity items first and keeps the rest as backlog."""
from types import SimpleNamespace

from chatbot.modules.agents.critics.scrum_master_critic import PLAN_TOP, ImpedimentItem, ScrumMasterCritic


def _impediment(n, severity):
    item = ImpedimentItem.__new__(ImpedimentItem)
    item.proposed_resolution, item.severity, item.description = f"fix {n}", severity, f"gap {n}"
    return item


def test_redesign_plan_is_five_by_severity_and_keeps_the_rest(monkeypatch):
    sm = ScrumMasterCritic()
    monkeypatch.setattr(sm, "_build_redesign_recommendations",
                        lambda *a: [{"action": "redraw", "priority": "high", "tier": "structural"}])
    impediments = [_impediment(n, "low") for n in range(4)] + [_impediment(n, "critical") for n in range(4, 8)]
    truth = {"expected_attack_paths": [{"id": "AP-1", "criticality_tier": "CRITICAL", "path": ["a", "b"]}]}
    plan = sm._build_action_plan(SimpleNamespace(), impediments, redesign_signal=True, ground_truth=truth)

    assert len(plan) == 10
    front = [p for p in plan if not p["backlog"]]
    assert len(front) == PLAN_TOP and front == plan[:PLAN_TOP]
    assert {p["priority"] for p in front} == {"critical"}
    assert all(p.get("tier") for p in plan)   # an item with no tier is missing from the dashboard


def test_findings_without_a_description_read_as_sentences():
    moe = SimpleNamespace(
        contradictions=[{"topic": "MFA coverage", "root_cause_explanation": "Different lists were read."}],
        blackhat_result=SimpleNamespace(gaps=[], recommendations=[
            {"priority": "critical", "path_id": "AP-2", "recommendation": "Require FIDO2 on logins."}]),
    )
    texts = [i.description for i in ScrumMasterCritic()._analyse_impediments(moe)]
    assert texts == ["Critics disagree on MFA coverage: Different lists were read.", "Require FIDO2 on logins."]


def test_capitalised_severity_counts():
    moe = SimpleNamespace(blackhat_result=SimpleNamespace(
        gaps=[{"severity": "HIGH", "description": "pivot"}], recommendations=[]))
    sm = ScrumMasterCritic()
    found = sm._analyse_impediments(moe)
    assert [i.severity for i in found] == ["high"]
    assert ImpedimentItem("blindspot", [], "x", "CRITICAL", [], False).severity == "critical"


def test_redesign_follows_the_defensibility_score():
    sm = ScrumMasterCritic()
    assert sm._needs_redesign({"expected_defensibility": 16})
    assert not sm._needs_redesign({"expected_defensibility": 40})
    assert not sm._needs_redesign({"expected_defensibility": 80})
    assert not sm._needs_redesign({})
    assert "not judged" in sm._build_synthesis_note(50, 50, 0, False, [], [])


def test_redesign_note_says_why():
    sm = ScrumMasterCritic()
    sm._needs_redesign({"expected_defensibility": 16})
    assert "defensibility 16/100 is below 40" in sm._build_synthesis_note(95, 95, 0, True, [], [])


def test_no_authentication_means_redesign_and_a_first_action(monkeypatch):
    sm = ScrumMasterCritic()
    truth = {"expected_defensibility": 80, "authentication_present": False}
    assert sm._needs_redesign(truth)
    assert "shows no authentication" in sm._build_synthesis_note(95, 95, 0, True, [], [])
    monkeypatch.setattr(sm, "_build_redesign_recommendations", lambda *a: [])
    plan = sm._build_action_plan(SimpleNamespace(), [], redesign_signal=True, ground_truth=truth)
    assert plan[0]["priority"] == "critical" and "authentication" in plan[0]["action"]
    assert not sm._needs_redesign({"expected_defensibility": 80, "authentication_present": True})
    sm._needs_redesign({"expected_defensibility": 80})
    assert "Authentication was not judged" in sm._build_synthesis_note(95, 95, 0, False, [], [])
