import subprocess
from pathlib import Path

import scripts.regime.check as ck


def _repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path)
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/DECISIONS.md").write_text("mentions explained.py\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_a.py").write_text("import explained\n")
    (tmp_path / "explained.py").write_text("x = 1\n")
    (tmp_path / "loose.py").write_text("y = 2\n")
    return tmp_path


def test_report_flags_unexplained_and_untested_files(tmp_path):
    r = ck.report(_repo(tmp_path))
    by = {x["file"]: x for x in r["files"]}
    assert by["explained.py"]["explained"] and by["explained.py"]["tested"]
    assert not by["loose.py"]["explained"] and by["loose.py"]["tested"] is False
    assert r["reviewed"] is False


def test_record_matches_only_the_same_content(tmp_path):
    root = _repo(tmp_path)
    assert ck.main(["--root", str(root), "--record", "manual", "looked"]) == 0
    assert ck.report(root)["reviewed"] is True
    assert ck.main(["--root", str(root), "--strict"]) == 0
    (root / "loose.py").write_text("y = 3\n")
    assert ck.report(root)["reviewed"] is False
    assert ck.main(["--root", str(root), "--strict"]) == 1


def test_a_common_word_in_a_test_does_not_count_as_tested(tmp_path):
    root = _repo(tmp_path)
    (root / "base.py").write_text("z = 1\n")
    (root / "tests/test_b.py").write_text("# the base case of the app\n")
    by = {x["file"]: x for x in ck.report(root)["files"]}
    assert by["base.py"]["tested"] is False


def test_deleting_a_file_changes_the_scope_hash(tmp_path):
    root = _repo(tmp_path)
    subprocess.run(["git", "add", "-A"], cwd=root)
    subprocess.run(["git", "-c", "user.email=a@b.c", "-c", "user.name=n", "commit", "-qm", "x"], cwd=root)
    before = ck.report(root)["hash"]
    (root / "loose.py").unlink()
    assert ck.report(root)["hash"] != before
