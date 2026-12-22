"""Second detector (LG-9, Entry 332): tests use a stub scanner and fake secrets only."""
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location("second_detector", Path(__file__).resolve().parents[2] / "scripts/leakguard/second_detector.py")
sd = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(sd)

# In CI (LEAKGUARD_REQUIRE_SECOND=1) a missing namespace must fail, not skip: a skipped guard test looks like a pass.
pytestmark = pytest.mark.skipif(not sd.netns_ok() and not os.environ.get("LEAKGUARD_REQUIRE_SECOND"), reason="no empty network namespace here")

REAL = "real-AbCdEf0123456789ZyXwVu987654"

STUB = """#!%s
import json, os, re, sys, hashlib
args = sys.argv[1:]
open(os.environ["STUB_LOG"], "a").write(json.dumps(args) + "\\n")
out = args[args.index("-o") + 1]
fps = [x for x in os.environ.get("STUB_FPS", "").split(",") if x]
target = args[1] if len(args) > 1 else ""
ctl = os.path.join(target, "control.txt")
if os.path.exists(ctl) and not os.environ.get("STUB_NO_CONTROL"):
    tok = re.search(r"ghp_[A-Za-z0-9]{36}", open(ctl).read()).group(0)
    fps.append(hashlib.sha256(tok.encode()).hexdigest())
with open(out, "w") as f:
    for fp in fps:
        f.write(json.dumps({"finding": {"rule_id": "stub", "match": {"fingerprint": fp}, "location": {"path": "x"}}}) + "\\n")
    if not os.environ.get("STUB_INCOMPLETE") or "control.txt" in os.listdir(target if os.path.isdir(target) else "."):
        f.write(json.dumps({"scan": {"state": "complete"}}) + "\\n")
if os.environ.get("STUB_EXIT") and "control.txt" not in (os.listdir(target) if os.path.isdir(target) else []):
    sys.exit(int(os.environ["STUB_EXIT"]))
""" % sys.executable


@pytest.fixture
def world(tmp_path, monkeypatch):
    stub = tmp_path / "betterleaks"
    stub.write_text(STUB)
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    env = tmp_path / ".env"
    env.write_text("REAL_API_KEY=%s\n" % REAL)
    log = tmp_path / "log"
    monkeypatch.setenv("STUB_LOG", str(log))
    monkeypatch.delenv("STUB_FPS", raising=False)
    monkeypatch.delenv("STUB_NO_CONTROL", raising=False)
    monkeypatch.delenv("STUB_INCOMPLETE", raising=False)
    monkeypatch.delenv("STUB_EXIT", raising=False)
    return stub, env, log


def run(world, capsys):
    stub, env, _ = world
    rc = sd.main(["--bin", str(stub), "--env", str(env)])
    return rc, capsys.readouterr().out


def test_a_finding_equal_to_a_registered_value_fails_and_names_it_without_the_value(world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_FPS", hashlib.sha256(REAL.encode()).hexdigest())
    rc, out = run(world, capsys)
    assert rc == 1 and "REAL_API_KEY" in out and REAL not in out


def test_other_findings_do_not_fail(world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_FPS", "0" * 64)
    rc, out = run(world, capsys)
    assert rc == 0 and "PASS" in out


def test_dead_control_fails_instead_of_passing_quietly(world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_NO_CONTROL", "1")
    rc, out = run(world, capsys)
    assert rc == 1 and "CONTROL DEAD" in out


def test_scanner_is_run_in_scan_mode_with_markers_off_and_redaction_on(world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_FPS", "0" * 64)
    run(world, capsys)
    calls = [json.loads(x) for x in world[2].read_text().splitlines()]
    assert calls
    for c in calls:
        assert "--no-allow-signatures" in c and "--redact" in c
        assert not any(x in ("-v", "--validate", "-a", "--analyze", "revoke", "validate", "analyze") for x in c)


def test_missing_binary_is_not_run_not_pass(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BETTERLEAKS_HOME", str(tmp_path / "none"))
    monkeypatch.delenv("BETTERLEAKS_BIN", raising=False)
    assert sd.main([]) == 4
    assert "NOT RUN" in capsys.readouterr().out


def test_a_name_defined_twice_registers_both_values(tmp_path):
    env = tmp_path / ".env"
    env.write_text("DUP_API_KEY=dup-first-AbCdEf0123456789ZyXw\nDUP_API_KEY=dup-second-ZyXwVu9876543210AbCd\n")
    h = sd.registered_hashes([env], sd.ROOT / "policies/secret_scrub.yaml")
    assert hashlib.sha256(b"dup-first-AbCdEf0123456789ZyXw").hexdigest() in h
    assert hashlib.sha256(b"dup-second-ZyXwVu9876543210AbCd").hexdigest() in h


def test_an_unfinished_scan_is_a_failure_not_zero_findings(world, capsys, monkeypatch):
    """Review finding (Entry 332): a scan that did not complete printed PASS with 0 findings."""
    monkeypatch.setenv("STUB_INCOMPLETE", "1")
    rc, out = run(world, capsys)
    assert rc == 1 and "SCAN INCOMPLETE" in out and "PASS" not in out


def test_a_scanner_crash_is_a_failure(world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_EXIT", "137")
    rc, out = run(world, capsys)
    assert rc == 1 and "SCAN INCOMPLETE" in out


def test_no_registered_values_is_not_reported_as_a_pass(tmp_path, world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_FPS", "0" * 64)
    stub, _, _ = world
    rc = sd.main(["--bin", str(stub), "--env", str(tmp_path / "missing.env")])
    out = capsys.readouterr().out
    assert rc == 0 and "NO VALUES COMPARED" in out and "second detector: PASS" not in out


def test_git_history_control_is_run_too(world, capsys, monkeypatch):
    monkeypatch.setenv("STUB_FPS", "0" * 64)
    run(world, capsys)
    calls = [json.loads(x) for x in world[2].read_text().splitlines()]
    assert any(c[0] == "git" for c in calls[:3])
