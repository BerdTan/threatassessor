"""Which nodes count as a way in (Entry 365)."""
from chatbot.modules.ground_truth_generator import find_entry_points


def _entries(labels, links):
    nodes = {k: {"label": v} for k, v in labels.items()}
    return find_entry_points(nodes, [{"source": a, "target": b} for a, b in links])


def test_agent_driven_by_a_model_that_nothing_feeds_is_a_way_in():
    assert _entries({"a": "Autonomous Agent LLM-driven", "t": "Tool Router"}, [("a", "t")]) == ["a"]


def test_model_that_nothing_feeds_is_still_not_a_way_in():
    assert _entries({"m": "LLM Planner", "t": "Tool Router"}, [("m", "t")]) == []


def test_logging_agent_is_still_not_a_way_in():
    assert _entries({"a": "LLM Log Agent", "t": "Collector"}, [("a", "t")]) == []


def test_agent_behind_another_component_is_not_a_way_in():
    assert "a" not in _entries({"u": "User", "a": "LLM Agent"}, [("u", "a")])
