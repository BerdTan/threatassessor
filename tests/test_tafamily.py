"""TAfamily (FM-1): the repo must have no orphan skill, ADR, roadmap item or managed module."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".claude/skills/tafamily/scripts/tafamily.py"


def test_family_has_no_orphans():
    r = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
