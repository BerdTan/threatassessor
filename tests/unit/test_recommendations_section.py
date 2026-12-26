"""The architecture recommendations heading of an AI system must have something under it (found by V-3)."""

import importlib.util
from pathlib import Path

from chatbot.modules.ground_truth_generator import generate_ground_truth
from chatbot.modules.threat_report import generate_technical_report

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("report_checks", ROOT / ".claude/skills/taprover/scripts/report_checks.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)


def test_no_empty_section_in_an_ai_technical_report(tmp_path):
    mmd = ROOT / "tests/data/architectures/21_agentic_ai_system.mmd"
    truth = generate_ground_truth(str(mmd), use_llm=False, enable_ssp=False, architecture_name="21_agentic_ai_system")
    truth["arc_control_gaps"] = {"overall_coverage": 1.1, "deployed_arc_controls": 1, "total_arc_controls": 91}
    report = generate_technical_report(truth)
    assert "ARC Framework Control Benchmark" in report, "control: this diagram must reach the section under test"
    (tmp_path / "02_technical_report.md").write_text(report)
    assert rc.check_empty_sections(tmp_path) == {"status": "PASS", "detail": []}
