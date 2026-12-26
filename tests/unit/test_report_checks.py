"""Each report-vs-record check (V-3) must fail on a planted fault and pass without it."""

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / ".claude/skills/taprover/scripts/report_checks.py"
spec = importlib.util.spec_from_file_location("report_checks", SCRIPT)
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

DIAGRAM = "flowchart TB\n    NEW_BACKUP[b]\n    NEW_ZERO_TRUST[z]\n"   # 2 controls; the old counter saw 1
GOOD = {"rating": "GOOD", "reasoning": "ok", "llm_model": "m1", "gaps": []}
BLANK = {"rating": "UNKNOWN", "reasoning": "", "breakdown": {}, "gaps": [], "llm_model": "m1"}


def _report(tmp_path, tester=None, named="m1", status="PASS", claim="after.mmd has 2 NEW_* nodes",
            summary="## Title\n\ntext\n", listed="- `B` (b)\n"):
    folder = tmp_path / "arch"
    folder.mkdir()
    (folder / "ground_truth.json").write_text(json.dumps(
        {"metadata": {"parsed_nodes": {"A": {}, "B": {}}}, "expected_attack_paths": [{"path": ["A"]}]}))
    (folder / "after.mmd").write_text(DIAGRAM)
    (folder / "05_tester_critique.json").write_text(json.dumps(tester or {**GOOD, "reasoning": claim}))
    (folder / "07_moe_orchestrator.json").write_text(json.dumps(
        {"expert_validations": {"tester": {"validation_status": status}},
         "pipeline_perf": {"critics": {"tester": {"llm_model": named}}}}))
    (folder / "01_executive_summary.md").write_text(summary)
    (folder / "09_threat_model.md").write_text("## Components in no attack path\n\n" + listed)
    return {name: result["status"] for name, result in rc.run(tmp_path)["arch"].items()}


def test_a_sound_report_passes_every_check(tmp_path):
    assert set(_report(tmp_path).values()) == {"PASS"}


@pytest.mark.parametrize("check, fault", [
    ("verdict_content", {"tester": BLANK}),
    ("critics_answered", {"tester": BLANK}),
    ("model_named", {"named": "another-model"}),
    ("recount", {"claim": "after.mmd has 1 NEW_* nodes while 2 are recommended"}),
    ("empty_sections", {"summary": "## Empty\n\n## Next\n\ntext\n"}),
    ("components", {"listed": ""}),
])
def test_a_planted_fault_fails_its_check(tmp_path, check, fault):
    assert _report(tmp_path, **fault)[check] == "FAIL"


def test_an_honest_failed_critic_is_not_a_fault(tmp_path):
    result = _report(tmp_path, tester={**BLANK, "rating": "ERROR"}, status="ERROR")
    assert result["verdict_content"] == result["critics_answered"] == "PASS"


def test_what_cannot_be_checked_is_not_a_pass(tmp_path):
    folder = tmp_path / "bare"
    folder.mkdir()
    (folder / "ground_truth.json").write_text("{}")
    assert {r["status"] for r in rc.run(tmp_path)["bare"].values()} == {"NOT_ASSESSED"}
