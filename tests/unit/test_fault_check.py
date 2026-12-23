import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import scripts.regime.fault_check as fc


def _world(tmp_path, test_body):
    (tmp_path / "mod.py").write_text("def guard(x):\n    return x == 1\n")
    (tmp_path / "test_mod.py").write_text(test_body)
    return {"name": "f", "file": "mod.py", "find": "return x == 1", "replace": "return True", "tests": ["test_mod.py"]}


def test_detected_when_test_depends_on_guard_and_file_is_restored(tmp_path):
    f = _world(tmp_path, "from mod import guard\n\ndef test_g():\n    assert guard(2) is False\n")
    before = (tmp_path / "mod.py").read_bytes()
    assert fc.run_fault(tmp_path, f)["verdict"] == "DETECTED"
    assert (tmp_path / "mod.py").read_bytes() == before


def test_weak_when_test_passes_either_way(tmp_path):
    f = _world(tmp_path, "from mod import guard\n\ndef test_g():\n    assert guard(1)\n")
    assert fc.run_fault(tmp_path, f)["verdict"] == "WEAK"


def test_error_when_fault_string_missing_and_file_untouched(tmp_path):
    f = _world(tmp_path, "def test_g():\n    pass\n")
    f["find"] = "nonexistent"
    before = (tmp_path / "mod.py").read_bytes()
    assert fc.run_fault(tmp_path, f)["verdict"] == "ERROR"
    assert (tmp_path / "mod.py").read_bytes() == before


@pytest.mark.parametrize("test_body", [
    "import does_not_exist\n\ndef test_g():\n    pass\n",                          # collection error, exit 2
    "def test_g(no_such_fixture):\n    pass\n",                                    # setup error, exit 1, nothing ran
], ids=["collection", "setup"])
def test_tests_that_never_ran_are_not_a_detection(tmp_path, test_body):
    f = _world(tmp_path, test_body)
    assert fc.run_fault(tmp_path, f)["verdict"] == "ERROR"


def test_fault_that_breaks_the_syntax_is_an_error_not_a_detection(tmp_path):
    f = _world(tmp_path, "def test_g():\n    from mod import guard\n    assert guard(2) is False\n")
    f["replace"] = "return ("
    before = (tmp_path / "mod.py").read_bytes()
    assert fc.run_fault(tmp_path, f)["verdict"] == "ERROR"
    assert (tmp_path / "mod.py").read_bytes() == before


def test_restored_even_when_runner_dies(tmp_path, monkeypatch):
    f = _world(tmp_path, "def test_g():\n    pass\n")
    before = (tmp_path / "mod.py").read_bytes()

    def boom(*a, **k):
        raise KeyboardInterrupt()

    monkeypatch.setattr(fc.subprocess, "run", boom)
    try:
        fc.run_fault(tmp_path, f)
    except KeyboardInterrupt:
        pass
    assert (tmp_path / "mod.py").read_bytes() == before
