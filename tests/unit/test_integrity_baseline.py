"""TP-2(c): integrity compares with committed HEAD, not the index; planted files are flagged."""
import subprocess
from pathlib import Path

import pytest

from chatbot.harness.governance import _git_integrity


def _git(root, *a):
    subprocess.run(["git", *a], cwd=root, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@t", "PATH": __import__("os").environ["PATH"], "HOME": str(root)})


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "critics").mkdir()
    (tmp_path / "critics" / "a.py").write_text("x = 1\n")
    (tmp_path / "critics" / "b.py").write_text("y = 1\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_clean_tree(repo):
    assert _git_integrity(["critics"], root=repo) == {"modified": [], "untracked": []}


def test_unstaged_edit_flagged(repo):
    (repo / "critics" / "a.py").write_text("x = 2\n")
    assert _git_integrity(["critics"], root=repo)["modified"] == ["critics/a.py"]


def test_staged_edit_still_flagged(repo):
    """The old index-based check passed this: git add made the index match the tampered file."""
    (repo / "critics" / "a.py").write_text("x = 2\n")
    _git(repo, "add", "critics/a.py")
    assert _git_integrity(["critics"], root=repo)["modified"] == ["critics/a.py"]


def test_deleted_and_planted_files(repo):
    (repo / "critics" / "b.py").unlink()
    (repo / "critics" / "evil.py").write_text("import os\n")
    r = _git_integrity(["critics"], root=repo)
    assert r["modified"] == ["critics/b.py (deleted)"] and r["untracked"] == ["critics/evil.py"]


def test_committed_change_becomes_new_baseline(repo):
    (repo / "critics" / "a.py").write_text("x = 2\n")
    _git(repo, "commit", "-qam", "legit change")
    assert _git_integrity(["critics"], root=repo)["modified"] == []


def test_no_git_returns_none(tmp_path):
    assert _git_integrity(["x"], root=tmp_path) is None
