"""The expert review summary reads the saved result's real shape."""
import importlib.util
from pathlib import Path

from chatbot.api.routes.streaming import _gap_text

_SCRIPT = Path(__file__).resolve().parents[2] / ".claude/skills/run-er/scripts/run-er.py"


def _load():
    spec = importlib.util.spec_from_file_location("run_er", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_counts_come_from_the_consensus_block(capsys):
    _load().render_complete({
        "confidence": {"base": 95.0, "final": 79.6},
        "consensus_recommendations": {"critical": [{}] * 4, "high": [{}] * 2, "review": [{}] * 11},
    })
    out = capsys.readouterr().out
    for label, count in (("Critical items:", "4"), ("High-priority:", "2"), ("To review:", "11")):
        line = next(x for x in out.splitlines() if label in x)
        assert line.replace("\x1b[0m", "").rstrip().endswith(count)


def test_a_red_team_gap_is_not_blank():
    gap = {"severity": "HIGH", "control": "WAF", "bypass_technique": "encoded payload", "recommendation": "tune"}
    assert _gap_text(gap) == "WAF: encoded payload"
    assert _gap_text({"description": "no MFA"}) == "no MFA"
    assert _gap_text({}) == ""
