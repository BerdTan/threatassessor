"""CI-3: the export gate answers PASS only when something was reviewed."""
import pytest

from chatbot.modules.ta_exporter import _build_gate, build_export
from scripts.ci import ta_pr_review as ci

GT = {"metadata": {"node_count": 6}, "expected_attack_paths": [{"id": "AP-1"}]}
GOV = {"exploitation": {}}


def test_reviewed_diagram_passes():
    assert _build_gate(GT, GOV, [])["result"] == "PASS"


@pytest.mark.parametrize("gt,gov", [
    ({}, GOV),
    ({"metadata": {"node_count": 0}, "expected_attack_paths": []}, GOV),
    ({"metadata": {"node_count": 6}, "expected_attack_paths": []}, GOV),
    (GT, {}),
])
def test_nothing_reviewed_is_not_a_pass(gt, gov):
    gate = _build_gate(gt, gov, [])
    assert gate["result"] == "NOT ASSESSED" and gate["not_assessed"]


def test_block_wins_over_not_assessed():
    assert _build_gate({}, {"exploitation": {"blocked": True}}, [])["result"] == "BLOCK"


def test_empty_report_dir_exports_not_assessed(tmp_path):
    assert build_export("empty", tmp_path)["gate"]["result"] == "NOT ASSESSED"


def test_review_waits_out_the_rate_limit(monkeypatch):
    class Resp:
        def __init__(self, code):
            self.status_code, self.ok, self.text = code, code == 200, ""

        def iter_lines(self, decode_unicode=True):
            return iter(["event: complete", 'data: {"done": 1}'])

    answers = [Resp(429), Resp(200)]
    waits = []
    monkeypatch.setattr(ci.requests, "post", lambda *a, **k: answers.pop(0))
    monkeypatch.setattr(ci.time, "sleep", waits.append)
    assert ci.run_analysis("graph TD", "a") == {"done": 1}
    assert waits == [ci.RATE_WAIT]
