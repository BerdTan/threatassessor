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
