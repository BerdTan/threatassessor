"""The answer-key check (Entry 362): a must-have threat with no attack path is doubtful."""
from pathlib import Path

import pytest

from chatbot.modules import report_integrity as ri

ROOT = Path(__file__).resolve().parents[2]
KEY = """# key
```mermaid
flowchart TB
    Internet --> ALB
    ALB --> App
    App --> DB
    VPN --> ALB
```
## Threats I expect

| # | Entry point | Target | What goes wrong | Must have or nice to have |
|---|---|---|---|---|
| 1 | Internet | App, DB | taken over | Must have |
| 2 | VPN | ALB | stolen login | Nice to have |
"""


@pytest.fixture
def keyed(tmp_path, monkeypatch):
    (tmp_path / "shop.md").write_text(KEY, encoding="utf-8")
    monkeypatch.setattr(ri, "ANSWER_KEYS", tmp_path)


def report(*paths, extra_node=None, name="upload"):
    nodes = ["Internet", "ALB", "App", "DB", "VPN"] + ([extra_node] if extra_node else [])
    edges = [("Internet", "ALB"), ("ALB", "App"), ("App", "DB"), ("VPN", "ALB")]
    return {"architecture": name,
            "expected_attack_paths": [{"id": f"AP-{i}", "path": p, "techniques": []}
                                      for i, p in enumerate(paths, 1)],
            "metadata": {"parsed_nodes": {n: {"label": n} for n in nodes},
                         "parsed_edges": [{"source": a, "target": b} for a, b in edges]}}


def key_reasons(result):
    return [r for r in result["doubtful"] if "answer key" in r]


def test_a_missed_must_have_is_doubtful(keyed):
    result = ri.check(report(["Internet", "ALB"]))
    assert result["verdict"] == "doubtful"
    assert key_reasons(result) == [
        "1 of 1 must-have threats in the answer key are not fully covered: "
        "no attack path from Internet to App, Internet to DB"]


def test_every_named_target_must_be_reached(keyed):
    assert key_reasons(ri.check(report(["Internet", "ALB", "App"])))[0].endswith("from Internet to DB")


def test_covered_rows_and_a_missed_nice_to_have_are_not_flagged(keyed):
    result = ri.check(report(["Internet", "ALB", "App", "DB"]))
    assert not key_reasons(result)
    assert result["facts"]["answer_key_must_haves_missed"] == 0
    assert "threats the answer key does not list" in result["not_checked"]


def test_the_entry_point_must_come_before_the_target(keyed):
    assert key_reasons(ri.check(report(["App", "ALB", "Internet"])))


def test_another_diagram_is_not_judged_by_the_key(keyed):
    result = ri.check(report(["Internet", "ALB"], extra_node="Cache"))
    assert not key_reasons(result)
    assert "whether threats are missing (no answer key for this diagram)" in result["not_checked"]


def test_a_key_of_the_same_name_that_no_longer_fits_is_said(keyed):
    result = ri.check(report(["Internet", "ALB"], extra_node="Cache", name="shop.mmd"))
    assert not key_reasons(result)
    assert any("different reading of the diagram" in n for n in result["not_checked"])


def test_parallel_components_each_get_a_path():
    from chatbot.modules.ground_truth_generator import cover_every_link
    adjacency = {"Internet": ["ALB"], "ALB": ["App1", "App2", "Log"], "App1": ["DB"], "App2": ["DB"]}
    kept = [{"path": ["Internet", "ALB", "App1", "DB"]}]
    added = cover_every_link(kept, adjacency, ["Internet"], ["DB"])
    # Log leads to no target, so no path is invented through it.
    assert [p["path"] for p in added] == [["Internet", "ALB", "App2", "DB"]]


def route_reasons(result):
    return [r for r in result["doubtful"] if "on no attack path" in r]


def test_a_route_no_path_uses_is_doubtful_without_a_key():
    result = ri.check(report(["Internet", "ALB"], extra_node="Cache"))
    assert route_reasons(result) == [
        "3 link(s) on routes to a target are on no attack path: ALB to App, App to DB, VPN to ALB"]
    assert result["verdict"] == "doubtful"


def test_paths_that_use_every_route_are_not_flagged():
    full = report(["Internet", "ALB", "App", "DB"], ["VPN", "ALB", "App", "DB"])
    assert not route_reasons(ri.check(full))


@pytest.mark.parametrize("name", sorted(p.stem for p in (ROOT / "tests/data/architectures").glob("*.mmd")))
def test_the_engine_leaves_no_route_unused(name):
    from chatbot.modules.ground_truth_generator import generate_ground_truth
    gt = generate_ground_truth(str(ROOT / "tests/data/architectures" / f"{name}.mmd"))
    assert ri.check(gt)["facts"].get("route_links_on_no_path", 0) == 0


def test_every_key_names_components_of_its_own_diagram():
    keys = ri.answer_keys(str(ri.ANSWER_KEYS))
    assert len(keys) == len(list(ri.ANSWER_KEYS.glob("[0-9]*.md"))) >= 4
    for name, ((nodes, _), rows) in keys.items():
        named = {n for r in rows for n in r["entry"] + r["target"]}
        assert named <= nodes, f"{name}: {named - nodes} not in its diagram"


@pytest.mark.parametrize("name", sorted(p.stem for p in (ROOT / "docs/judge/answer_key").glob("[0-9]*.md")))
def test_the_engine_reaches_every_must_have(name):
    from chatbot.modules.ground_truth_generator import generate_ground_truth
    gt = generate_ground_truth(str(ROOT / "tests/data/architectures" / f"{name}.mmd"))
    result = ri.check(gt)
    assert result["facts"]["answer_key_must_haves_missed"] == 0, result["doubtful"]
