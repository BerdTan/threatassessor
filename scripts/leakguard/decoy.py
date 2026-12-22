#!/usr/bin/env python3
"""TA leak guard decoy (Entry 330): a secret that is worth nothing, so any appearance of it is an alert.

The decoy is a random value stored in .env under a name the redactor and the scrub already treat as a secret
(TA_DECOY_API_KEY). Nothing in TA reads it, so it has no reason to appear anywhere. If it turns up in a report, a log,
a blog draft, a transcript or a tracked file, something copied the whole of .env (or a diagram, prompt or export that
held it) to a place it should not be. That is a channel nobody listed.

  decoy.py --ensure   create the decoy in .env if missing (never prints the value)
  decoy.py            look for the decoy in every place the scrub watches, in the tracked files and in the docs,
                      scripts, tests and policies folders; exit 1 and list the files when it is found
Values are never printed.
"""
import argparse
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRUB = ROOT / ".claude/skills/secret-scrub/scripts/secret_scrub.py"
NAME = "TA_DECOY_API_KEY"
EXTRA_PATHS = ["docs", "scripts", "tests", "policies", "taclaw", "agentic", "chatbot/modules", "chatbot/api", "chatbot/harness"]


def read_decoy(env: Path):
    if not env.exists():
        return None
    for line in env.read_text().splitlines():
        if line.startswith(NAME + "="):
            v = line.split("=", 1)[1].strip().strip('"').strip("'")
            return v or None
    return None


def ensure(env: Path) -> bool:
    """Create the decoy when missing. True when it was created."""
    if read_decoy(env):
        return False
    text = env.read_text() if env.exists() else ""
    sep = "" if (not text or text.endswith("\n")) else "\n"
    with env.open("a") as f:
        f.write(f"{sep}# decoy: worth nothing; if this value appears anywhere, a leak channel exists (scripts/leakguard/decoy.py)\n{NAME}=tadc{secrets.token_hex(24)}\n")
    return True


def check(project: Path, env: Path):
    """(exit code, scrub output). The scrub is pointed at a temp env file holding only the decoy."""
    v = read_decoy(env)
    if not v:
        return 2, "no decoy in .env: run with --ensure"
    with tempfile.TemporaryDirectory(prefix="decoy-") as t:
        only = Path(t) / "decoy.env"
        only.write_text(f"{NAME}={v}\n")
        cmd = [sys.executable, str(SCRUB), "--env", str(only), "--also-tracked", "--project", str(project)]
        for p in EXTRA_PATHS:
            if (project / p).exists():
                cmd += ["--path", str(project / p)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.returncode, (r.stdout + r.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--ensure", action="store_true")
    ap.add_argument("--project", default=str(ROOT))
    a = ap.parse_args(argv)
    project = Path(a.project)
    env = project / ".env"
    if a.ensure:
        print("decoy created in .env" if ensure(env) else "decoy already present")
        return 0
    code, out = check(project, env)
    if code == 0:
        print("decoy: not found anywhere watched (no unlisted channel seen)")
        return 0
    if code == 2:
        print(out)
        return 2
    print("DECOY FOUND: something copied a secret to a place that should not hold one. Files below; the value is not printed.")
    print(out)
    return 1


if __name__ == "__main__":
    sys.exit(main())
