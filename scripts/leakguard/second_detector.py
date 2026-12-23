#!/usr/bin/env python3
"""Second detector (LG-9, Entry 332): Betterleaks, an independent engine, run over the audit path.

Why a second engine: mine knows the real values in .env but not shapes in context or encoded copies; Betterleaks is the
other way round. The 2026-12-21 bake-off found a bug in mine (a name defined twice in .env) only because the two differ.

Rules of use (each one is a measured reason, see Entry 332):
  - runs inside an empty network namespace (unshare -rn): a scanner must not be able to send a finding anywhere;
  - scan mode only: never validate, analyze or revoke (those send a found key to its provider);
  - --redact so no value is printed; --no-allow-signatures because a scan skips a line that carries an allow marker;
  - a positive control first: a planted fake token must be found, or the check says so and fails.
It then compares the sha256 of every registered real value (from .env) with the fingerprint of each finding. A match means
a real key sits in a place it should not: exit 1, names only. Other findings are reported by count and rule.

Exit: 0 pass, 1 a real value found or control dead, 4 not run (no binary or no network namespace).
"""
import argparse
import collections
import hashlib
import importlib.util
import json
import os
import random
import string
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRUB = ROOT / ".claude/skills/secret-scrub/scripts/secret_scrub.py"
TREE_DIRS = ["docs", "scripts", "tests", "policies", "taclaw", "agentic", "chatbot", "mcp_server", ".claude", ".github", "report", "logs"]
SCAN_TIMEOUT = 900  # seconds; a hung scan is a failure, not a pass
SAFE_FLAGS = ["--redact", "--no-banner", "-s", "--no-allow-signatures"]


def _scrub():
    spec = importlib.util.spec_from_file_location("secret_scrub", SCRUB)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _fp(f):
    return (f.get("match") or {}).get("fingerprint") or ""


def find_binary():
    env = os.environ.get("BETTERLEAKS_BIN")
    if env and Path(env).exists():
        return env
    base = Path(os.environ.get("BETTERLEAKS_HOME", Path.home() / ".cache/ta/betterleaks"))
    def ver(p):
        try:
            return tuple(int(x) for x in p.parent.name.split("."))
        except ValueError:
            return (0,)
    cands = sorted(base.glob("*/betterleaks"), key=ver)
    return str(cands[-1]) if cands else None


def netns_ok():
    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode == 0
    except OSError:
        return False


class ScanError(RuntimeError):
    """A scan that did not finish. Zero findings from an unfinished scan is not a clean result (Entry 332 review)."""


def run_scan(binary, args):
    """Run one scan inside an empty network namespace; return the list of findings (dicts). Raises ScanError unless it completed."""
    out = Path(tempfile.mkdtemp()) / "o.jsonl"
    cmd = ["unshare", "-rn", binary] + args + SAFE_FLAGS + ["-o", str(out)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise ScanError("timed out after %ds" % SCAN_TIMEOUT) from exc
    if p.returncode not in (0, 1):
        raise ScanError("exit code %d" % p.returncode)
    found, state = [], None
    if out.exists():
        for ln in out.read_text().splitlines():
            try:
                j = json.loads(ln)
            except ValueError:
                continue
            if j.get("finding"):
                found.append(j["finding"])
            elif j.get("scan"):
                state = j["scan"].get("state")
    if state != "complete":
        raise ScanError("scan state %r, not complete" % state)
    return found


def registered_hashes(env_files, policy):
    """{sha256 hex: variable name} for every registered real value (a name defined twice gives both)."""
    ss = _scrub()
    pol = ss.load_policy(Path(policy)) if hasattr(ss, "load_policy") else None
    out = {}
    for name, val in ss.collect_secrets(pol, [str(e) for e in env_files], []):
        out[hashlib.sha256(val).hexdigest()] = name
    return out


def control(binary):
    """A planted fake token must come back, or the check is dead (a quiet scanner is not a clean one)."""
    rng = random.Random()
    tok = "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
    d = Path(tempfile.mkdtemp())
    (d / "control.txt").write_text("GITHUB_TOKEN=%s\n" % tok)
    want = hashlib.sha256(tok.encode()).hexdigest()
    if want not in {_fp(f) for f in run_scan(binary, ["fs", str(d)])}:
        return False
    # the git subcommand is a different code path: plant the token in a commit and find it there too
    g = Path(tempfile.mkdtemp())
    (g / "control.txt").write_text("GITHUB_TOKEN=%s\n" % tok)
    quiet = ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "user.email=c@c", "-c", "user.name=c"]
    for cmd in (["init", "-q"], ["add", "control.txt"], quiet + ["commit", "-qm", "control"]):
        if subprocess.run(["git", "-C", str(g)] + cmd, capture_output=True).returncode != 0:
            raise ScanError("could not build the control repo (git %s failed)" % cmd[-1 if cmd[0] != "-c" else -2])
    return want in {_fp(f) for f in run_scan(binary, ["git", str(g)])}


def targets(policy_path):
    ss = _scrub()
    pol = ss.load_policy(Path(policy_path)) if hasattr(ss, "load_policy") else {}
    home = str(Path.home())
    agent = []
    for loc in (pol or {}).get("locations", []):
        p = loc.replace("{project}", str(ROOT)).replace("{home}", home)
        if "*" in p or "{" in p:
            continue
        if Path(p).exists() and not p.startswith(str(ROOT)):
            agent.append(p)
    tree = [str(ROOT / d) for d in TREE_DIRS if (ROOT / d).exists()]
    tree += [str(p) for p in sorted(ROOT.glob("*")) if p.is_file() and not p.name.startswith(".env")]  # root files, never the real .env
    return {"agent folder": ["fs"] + agent, "working tree": ["fs"] + tree, "git history": ["git", str(ROOT)]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin"); ap.add_argument("--env", action="append"); ap.add_argument("--policy", default=str(ROOT / "policies/secret_scrub.yaml"))
    ap.add_argument("--out", help="write counts (no values) to this json file")
    a = ap.parse_args(argv)
    binary = a.bin or find_binary()
    if not binary:
        print("second detector: NOT RUN (no betterleaks binary; run scripts/leakguard/install_betterleaks.sh)")
        return 4
    if not netns_ok():
        print("second detector: NOT RUN (no empty network namespace here; refusing to run a scanner with network)")
        return 4
    try:
        alive = control(binary)
    except ScanError as exc:
        print("second detector: CONTROL DEAD (%s)" % exc)
        return 1
    if not alive:
        print("second detector: CONTROL DEAD (a planted fake token was not found; the result would mean nothing)")
        return 1
    envs = a.env or [str(ROOT / ".env")]
    hashes = registered_hashes([e for e in envs if Path(e).exists()], a.policy)
    rc, report = 0, {}
    for scope, args in targets(a.policy).items():
        if len(args) == 1:
            continue
        try:
            found = run_scan(binary, args)
        except ScanError as exc:
            print("%-14s SCAN INCOMPLETE: %s" % (scope, exc))
            report[scope] = {"incomplete": str(exc)}
            rc = 1
            continue
        real = sorted({hashes[_fp(f)] for f in found if _fp(f) in hashes})
        rules = collections.Counter(f["rule_id"] for f in found)
        report[scope] = {"findings": len(found), "real_values_found": real, "by_rule": dict(rules)}
        print("%-14s findings %-4d real registered values found: %s" % (scope, len(found), ", ".join(real) if real else "none"))
        if real:
            rc = 1
    if a.out:
        Path(a.out).write_text(json.dumps({"engine": "betterleaks", "registered_values": len(set(hashes.values())), "forms_compared": len(hashes), "scopes": report}, indent=1))
    verdict = "FAIL (a real value found, or a scan did not finish)" if rc else ("PASS" if hashes else "NO VALUES COMPARED (no .env here: only the control and the counts ran)")
    print("second detector: %s (%d registered variables, %d plain and encoded forms, compared by sha256; other findings need review, not all are secrets)" % (verdict, len(set(hashes.values())), len(hashes)))
    return rc


if __name__ == "__main__":
    sys.exit(main())
