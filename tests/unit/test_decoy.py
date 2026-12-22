import subprocess
import sys
from pathlib import Path

import scripts.leakguard.decoy as d


def _proj(tmp_path):
    p = tmp_path / "proj"
    (p / "docs").mkdir(parents=True)
    (p / ".env").write_text("OTHER_API_KEY=notthedecoy0000000000\n")
    subprocess.run(["git", "init", "-q"], cwd=p)
    return p


def test_ensure_creates_once_and_keeps_other_lines(tmp_path):
    p = _proj(tmp_path)
    assert d.ensure(p / ".env") is True
    assert d.ensure(p / ".env") is False
    t = (p / ".env").read_text()
    assert "OTHER_API_KEY=notthedecoy0000000000" in t
    assert len(d.read_decoy(p / ".env")) >= 16


def test_check_is_clean_then_alerts_without_printing_the_value(tmp_path):
    p = _proj(tmp_path)
    d.ensure(p / ".env")
    code, out = d.check(p, p / ".env")
    assert code == 0
    v = d.read_decoy(p / ".env")
    (p / "docs" / "note.md").write_text(f"pasted: {v}\n")
    code, out = d.check(p, p / ".env")
    assert code == 1
    assert "note.md" in out
    assert v not in out


def test_check_without_decoy_says_so(tmp_path):
    p = _proj(tmp_path)
    code, out = d.check(p, p / ".env")
    assert code == 2 and "--ensure" in out
