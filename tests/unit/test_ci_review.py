"""The CI review says PASS only when the diagram was really reviewed."""

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ta_pr_review", REPO / "scripts/ci/ta_pr_review.py")
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)

GOOD_ANALYSIS = {
    "architecture_name": "shop",
    "data": {"analysis": {"expected_risk_score": 36,
                          "expected_attack_paths": [{"entry": "Web", "target": "DB", "techniques": ["T1190"]}]}},
}
GOOD_EXPORT = {"architecture": {"node_count": 6}, "gate": {"result": "PASS"}}


def _review(monkeypatch, tmp_path, screen=None, analysis=GOOD_ANALYSIS, export=GOOD_EXPORT):
    def _screen(*_):
        if isinstance(screen, Exception):
            raise screen
        return screen or {"blocked": False}

    monkeypatch.setattr(ci, "governance_check", _screen)
    monkeypatch.setattr(ci, "run_analysis", lambda *_: analysis)
    monkeypatch.setattr(ci, "fetch_export", lambda *_: export)
    mmd = tmp_path / "shop.mmd"
    mmd.write_text("flowchart TD\n Web --> DB\n")
    return ci.review_one(mmd)


def test_reviewed_diagram_passes_with_its_score(monkeypatch, tmp_path):
    r = _review(monkeypatch, tmp_path)
    assert (r["gate_result"], r["risk_score"]) == ("PASS", 36)
    assert "36/100" in ci.build_comment([r])


@pytest.mark.parametrize("broken", [
    {"screen": RuntimeError("401")},
    {"analysis": None},
    {"analysis": {"error": {"detail": "server answered 401"}}},
    {"export": None},
    {"export": {"architecture": {"node_count": 0}, "gate": {"result": "PASS"}}},
    {"analysis": {"data": {"analysis": {"expected_attack_paths": []}}}},
    {"export": {"architecture": {"node_count": 6}, "gate": {}}},
])
def test_anything_missing_is_not_a_pass(monkeypatch, tmp_path, broken):
    r = _review(monkeypatch, tmp_path, **broken)
    assert r["gate_result"] == ci.NOT_ASSESSED
    comment = ci.build_comment([r])
    assert "NOT ASSESSED" in comment and "✅" not in comment


def test_pipeline_block_is_a_block(monkeypatch, tmp_path):
    r = _review(monkeypatch, tmp_path,
                analysis={"error": {"message": "Analysis blocked", "detail": "exploitation.blocked=True"}})
    assert r["gate_result"] == "BLOCK"


def test_export_is_asked_for_the_name_the_server_used(monkeypatch, tmp_path):
    asked = []
    _review(monkeypatch, tmp_path)  # installs the other fakes
    monkeypatch.setattr(ci, "run_analysis", lambda *_: {**GOOD_ANALYSIS, "architecture_name": "shop_1"})
    monkeypatch.setattr(ci, "fetch_export", lambda name: asked.append(name) or GOOD_EXPORT)
    ci.review_one(tmp_path / "shop.mmd")
    assert asked == ["shop_1"]


def test_family_graph_is_skipped_not_passed():
    assert not ci.is_architecture(REPO / "docs/FAMILY.mmd")
    assert not ci.is_architecture(REPO / ".claude/graphs/master.mmd")
    assert ci.is_architecture(REPO / ci.CANARY)
    assert (REPO / ci.CANARY).exists()


def test_run_fails_when_nothing_was_assessed(monkeypatch, tmp_path):
    monkeypatch.setattr(ci, "get_changed_mmds", lambda *_: [tmp_path / "a.mmd"])
    (tmp_path / "a.mmd").write_text("x")
    monkeypatch.setattr(ci, "review_one", lambda p: {"file": "a.mmd", "gate_result": ci.NOT_ASSESSED})
    monkeypatch.setattr(ci, "post_github_review", lambda *_: None)
    assert ci.main() == 1


def test_pasted_name_ending_in_d_is_kept():
    text = (REPO / "chatbot/api/routes/streaming.py").read_text()
    assert 'removesuffix(".mmd")' in text and 'rstrip(".mmd")' not in text
