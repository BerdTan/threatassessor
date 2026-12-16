"""TAfamily (FM-1): the repo must have no orphan skill, ADR, roadmap item or managed module."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".claude/skills/tafamily/scripts/tafamily.py"


def test_family_has_no_orphans():
    r = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr


def test_code_map_has_not_drifted():
    r = subprocess.run([sys.executable, str(SCRIPT), "--drift"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr


def test_soft_need_keeps_dependant_running():
    r = subprocess.run([sys.executable, str(SCRIPT), "--isolate", "TAengine"], capture_output=True, text=True, cwd=ROOT)
    stops = [l for l in r.stdout.splitlines() if "stops with it" in l][0]
    assert "TAdetect" not in stops and "TAmoe" in stops


def _recall():
    import importlib.util
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("recall_t", root / ".claude/skills/recall/scripts/recall.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, root


def test_roadmap_has_no_unknown_why_tag():
    """Entry 319: a `why:` tag is cap/adopt/innov/blog or a real roadmap id."""
    recall, root = _recall()
    items = recall.parse_roadmap(recall.read_file(root / "docs/ROADMAP.md"))
    ids = {i["id"] for i in items}
    bad = [(i["id"], t) for i in items for t in i["why"] if t not in recall.WHY_WORDS and t not in ids]
    assert not bad, bad
    assert any(i["why"] for i in items)


def test_unblocks_counts_transitive_dependants():
    recall, _ = _recall()
    items = [{"id": "A", "needs": []}, {"id": "B", "needs": ["A"]}, {"id": "C", "needs": ["B"]}]
    assert recall.unblocks(items) == {"A": 2, "B": 1, "C": 0}
