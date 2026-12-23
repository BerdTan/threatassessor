#!/usr/bin/env python3
"""TA regime fault check (CR-2, Entry 330): a guard test must FAIL when the guard is broken.

For each fault in policies/regime_faults.yaml the script replaces one exact string in one source file (the planted
fault), runs the named tests, and restores the file byte for byte, always (try/finally). Verdict per fault:
  DETECTED  the tests failed with the fault in: the tests really depend on the guard
  WEAK      the tests still passed with the guard broken: the test proves nothing about that guard
  ERROR     nothing was proved: the fault string was not found exactly once (the source moved; the policy is stale),
            the fault does not compile, or pytest ended without a failed test (collection or setup error)
Exit 1 on any WEAK or ERROR. No model, no network. Only files named in the policy are touched.

  fault_check.py                 run every fault
  fault_check.py --only NAME     run one
  fault_check.py --out FILE      write the table as JSON
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "policies/regime_faults.yaml"


def run_fault(root: Path, fault: dict, python: str = sys.executable, timeout: int = 600) -> dict:
    target = root / fault["file"]
    original = target.read_bytes()
    text = original.decode()
    n = text.count(fault["find"])
    res = {"name": fault["name"], "file": fault["file"], "tests": fault["tests"]}
    if n != 1:
        res.update(verdict="ERROR", note=f"fault string found {n} times, expected 1")
        return res
    broken = text.replace(fault["find"], fault["replace"], 1)
    if target.suffix == ".py":
        try:
            compile(broken, str(target), "exec")
        except SyntaxError as e:
            res.update(verdict="ERROR", note=f"fault does not compile: {e.msg} (line {e.lineno})")
            return res
    try:
        target.write_bytes(broken.encode())
        r = subprocess.run([python, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *fault["tests"]], cwd=root,
                           capture_output=True, text=True, timeout=timeout, env={**__import__("os").environ, "PYTHONPATH": str(root)})
        tail = (r.stdout.strip().splitlines() or [""])[-1][:160]
    finally:
        target.write_bytes(original)
    if r.returncode == 0:
        res.update(verdict="WEAK", note="tests passed with the guard broken: " + tail)
    elif r.returncode == 1 and re.search(r"\b\d+ failed\b", tail):
        res.update(verdict="DETECTED", note=tail)
    else:
        res.update(verdict="ERROR", note=f"no failed test (pytest exit {r.returncode}): {tail}")
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--policy", default=str(POLICY))
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--only")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    faults = yaml.safe_load(Path(a.policy).read_text())["faults"]
    if a.only:
        faults = [f for f in faults if f["name"] == a.only]
    rows = [run_fault(Path(a.root), f) for f in faults]
    w = max(len(r["name"]) for r in rows) if rows else 10
    for r in rows:
        print(f"{r['name'].ljust(w)}  {r['verdict']:9} {r['note']}")
    counts = {k: sum(1 for r in rows if r["verdict"] == k) for k in ("DETECTED", "WEAK", "ERROR")}
    print("summary:", counts)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"summary": counts, "rows": rows}, indent=2))
    return 1 if counts["WEAK"] or counts["ERROR"] else 0


if __name__ == "__main__":
    sys.exit(main())
