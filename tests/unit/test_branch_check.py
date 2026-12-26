"""Finished, dangling and live branches are told apart; nothing is deleted."""
import importlib.util
import os
import subprocess
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "branch_check", Path(__file__).resolve().parents[2] / ".claude/skills/repo-organise/scripts/branch_check.py")
bc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bc)


def _git(repo, *args, date=None):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def _commit(repo, name, date=None):
    (repo / name).write_text(name)
    _git(repo, "add", name)
    _git(repo, "commit", "-m", name, date=date)


def test_merged_squashed_stale_and_active(tmp_path):
    _git(tmp_path, "init", "-b", "master")
    _commit(tmp_path, "base")
    for branch, date in (("merged", None), ("squashed", None), ("old", "2020-01-01T00:00:00"), ("new", None)):
        _git(tmp_path, "checkout", "-b", branch, "master")
        _commit(tmp_path, branch + ".txt", date)
    _git(tmp_path, "checkout", "master")
    _git(tmp_path, "merge", "--no-ff", "merged", "-m", "merge")
    _git(tmp_path, "cherry-pick", "squashed")          # same change, different commit
    states = {name: state for state, name, _, _ in bc.classify(str(tmp_path), "master", 14)}
    assert states == {"merged": "MERGED", "squashed": "MERGED", "old": "STALE", "new": "ACTIVE"}
