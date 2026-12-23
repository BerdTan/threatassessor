#!/usr/bin/env python3
"""secret-scrub: find and remove traces of live secrets from places they must not stay (Entry 329).

Reads secret VALUES at run time from the env files in policies/secret_scrub.yaml, then looks for them in the
configured locations (agent transcripts, prompt history, file-history snapshots, project logs, scratch dirs).
Default is a dry run. --apply overwrites each occurrence in place with same-length filler: the file keeps its size
and inode, and only the matched bytes are written, so a file another process is appending to is not rewritten.
Values are never printed. Env files are read, never patched. Tracked files are only reported (--also-tracked).

Exit codes: 0 clean (or applied and verified), 1 traces found in a dry run, 2 usage or config error, 3 verification failed.
"""
from __future__ import annotations

import argparse
import fnmatch
import glob
import json
import mmap
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[4]
POLICY_PATH = ROOT / "policies" / "secret_scrub.yaml"
FILLER = "REDACTED_"


def load_policy(path: Path = POLICY_PATH) -> dict:
    with open(path) as f:
        return yaml.safe_load(f) or {}


def expand(p: str, project: Path, home: Path) -> str:
    return p.replace("{project}", str(project)).replace("{home}", str(home))


def parse_env(path: Path) -> dict:
    """name -> value; a name defined twice keeps the last value (what a shell does). Use parse_env_all to see every value."""
    return dict(parse_env_all(path))


def parse_env_all(path: Path) -> list:
    """[(name, value)] for every assignment, so a name defined twice yields both values (the shadowed one is still a secret)."""
    out: list = []
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:]
        name, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        out.append((name.strip(), value))
    return out


def _redact_rules():
    """agentic/redact.py, loaded by path so that the agentic package (and what it imports) is not pulled into a git hook."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("ta_redact_rules", Path(__file__).resolve().parents[4] / "agentic" / "redact.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def collect_secrets(policy: dict, env_files: list, extra_names: list) -> list:
    """Return [(label, value_bytes)]. Label is the variable NAME, never the value."""
    globs = list(policy.get("secret_name_globs", []))
    rules = _redact_rules()                # one definition of "long enough" and of the encoded forms, shared with redaction
    placeholders = [re.compile(p, re.I) for p in policy.get("placeholder_regexes", [])]
    found: dict = {}
    for ef in env_files:
        for name, value in parse_env_all(Path(ef)):
            if not (any(fnmatch.fnmatch(name, g) for g in globs) or name in extra_names):
                continue
            if not rules.registrable(name, value, policy) or any(p.search(value) for p in placeholders):
                continue
            found.setdefault(value, name)
    secrets = []
    for value, name in found.items():
        for v in rules.variants(value):
            secrets.append((name, v.encode()))
    return secrets


def iter_files(roots: list, policy: dict, skip_real: set):
    ex_dirs = set(policy.get("exclude_dir_names", []))
    ex_files = policy.get("exclude_file_globs", [])
    max_bytes = int(policy.get("max_file_bytes", 2 ** 31))

    def ok(p: str) -> bool:
        if os.path.islink(p) or not os.path.isfile(p):
            return False
        base = os.path.basename(p)
        if any(fnmatch.fnmatch(base, g) for g in ex_files):
            return False
        if os.path.realpath(p) in skip_real:
            return False
        try:
            return 0 < os.path.getsize(p) <= max_bytes
        except OSError:
            return False

    for pattern in roots:
        for hit in glob.glob(pattern):
            if os.path.islink(hit):
                continue
            if os.path.isfile(hit):
                if ok(hit):
                    yield hit
                continue
            for dirpath, dirnames, filenames in os.walk(hit, followlinks=False):
                dirnames[:] = [d for d in dirnames if d not in ex_dirs]
                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    if ok(p):
                        yield p


def find_offsets(path: str, needles: list, patterns: list) -> list:
    """Return [(offset, length, label)] for every occurrence. Never returns the matched text."""
    hits = []
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for label, needle in needles:
                i = mm.find(needle)
                while i != -1:
                    hits.append((i, len(needle), label))
                    i = mm.find(needle, i + len(needle))
            for label, rx in patterns:
                for m in rx.finditer(mm):
                    hits.append((m.start(), m.end() - m.start(), label))
    except (OSError, ValueError):
        return []
    hits.sort(key=lambda h: (h[0], -h[1]))
    out, end = [], -1
    for h in hits:
        if h[0] >= end:
            out.append(h)
            end = h[0] + h[1]
    return out


def filler(n: int) -> bytes:
    return (FILLER * (n // len(FILLER) + 1))[:n].encode()


def patch(path: str, offsets: list) -> None:
    with open(path, "r+b") as f:
        for off, ln, _ in offsets:
            f.seek(off)
            f.write(filler(ln))


def jsonl_valid(path: str) -> bool:
    if not path.endswith(".jsonl"):
        return True
    try:
        with open(path, "rb") as f:
            for line in f:
                if line.strip():
                    json.loads(line)
    except (ValueError, OSError):
        return False
    return True


def tracked_hits(needles: list, root=None, patterns: list = ()) -> list:
    root = Path(root) if root else ROOT
    try:
        files = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout.split(b"\0")
    except (OSError, subprocess.CalledProcessError):
        return []
    out = []
    for fb in files:
        if not fb:
            continue
        p = str(root / fb.decode(errors="replace"))
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            h = find_offsets(p, needles, list(patterns))
            if h:
                out.append((p, sorted({x[2] for x in h}), len(h)))
    return out


def staged_hits(needles: list, patterns: list, project: Path):
    """Lines the staged diff ADDS that hold a secret: [(file, line_no, labels)]. None if git fails. Never returns text."""
    try:
        diff = subprocess.run(["git", "diff", "--cached", "-U0", "--no-color", "--diff-filter=ACMR"],
                              cwd=project, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    out, cur, lineno, in_hunk = [], "?", 0, False
    for raw in diff.split(b"\n"):
        if raw.startswith(b"diff --git"):
            in_hunk = False
        elif not in_hunk and raw.startswith(b"+++ b/"):
            cur = raw[6:].decode(errors="replace")
        elif raw.startswith(b"@@"):
            in_hunk = True
            m = re.search(rb"\+(\d+)", raw)
            lineno = int(m.group(1)) - 1 if m else 0
        elif in_hunk and raw.startswith(b"+"):
            lineno += 1
            line = raw[1:]
            labels = {lb for lb, n in needles if n in line} | {lb for lb, rx in patterns if rx.search(line)}
            if labels:
                out.append((cur, lineno, sorted(labels)))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Find and remove live-secret traces (dry run unless --apply).")
    ap.add_argument("--apply", action="store_true", help="overwrite occurrences in place with same-length filler")
    ap.add_argument("--env", action="append", default=[], help="env file holding live secrets (default: from policy)")
    ap.add_argument("--path", action="append", default=[], help="extra file or directory to scan")
    ap.add_argument("--no-default-locations", action="store_true", help="scan only --path entries")
    ap.add_argument("--patterns", action="store_true", help="also match known key shapes (policy patterns)")
    ap.add_argument("--also-tracked", action="store_true", help="report (never patch) git-tracked files holding a secret")
    ap.add_argument("--name", action="append", default=[], help="extra env variable NAME to treat as secret")
    ap.add_argument("--list-sources", action="store_true", help="print secret variable names and lengths, no values")
    ap.add_argument("--staged", action="store_true", help="check only what the staged diff adds (pre-commit mode)")
    ap.add_argument("--policy", default=str(POLICY_PATH))
    ap.add_argument("--project", default=str(ROOT))
    ap.add_argument("--home", default=str(Path.home()))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    try:
        policy = load_policy(Path(a.policy))
    except (OSError, yaml.YAMLError) as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    project, home = Path(a.project), Path(a.home)
    env_files = [expand(p, project, home) for p in (a.env or policy.get("env_files", []))]
    secrets = collect_secrets(policy, env_files, a.name)
    if a.list_sources:
        seen = {}
        for name, v in secrets:
            seen[name] = max(seen.get(name, 0), len(v))
        for name, n in sorted(seen.items()):
            print(f"{name}  length~{n}")
        print(f"{len(seen)} secret variable(s) from {len(env_files)} env file(s)")
        return 0
    patterns = []
    if a.patterns:
        patterns = [(n, re.compile(rx.encode())) for n, rx in (policy.get("patterns") or {}).items()]
    if not secrets and not patterns:
        print("no secrets to look for (env file empty or every value short or placeholder)", file=sys.stderr)
        return 2

    if a.staged:
        hits = staged_hits(secrets, patterns, project)
        if hits is None:
            print("not a git repository, or git failed", file=sys.stderr)
            return 2
        for f, ln, names in hits:
            print(f"STAGED  {f}:{ln}  {','.join(names)}")
        print(f"staged diff: {len(hits)} added line(s) hold a secret")
        if hits:
            print("Commit blocked: read the value from the environment instead of writing it, and rotate the key if it was ever pushed.")
        return 1 if hits else 0

    roots = [] if a.no_default_locations else [expand(p, project, home) for p in policy.get("locations", [])]
    roots += a.path
    skip_real = {os.path.realpath(p) for p in env_files}
    report, total = [], 0
    for path in iter_files(roots, policy, skip_real):
        offs = find_offsets(path, secrets, patterns)
        if offs:
            total += len(offs)
            report.append({"file": path, "hits": len(offs), "names": sorted({o[2] for o in offs}), "_offs": offs})

    patched_ok = True
    if a.apply:
        for r in report:
            patch(r["file"], r["_offs"])
        for r in report:
            if find_offsets(r["file"], secrets, patterns) or not jsonl_valid(r["file"]):
                patched_ok = False
                r["verify"] = "FAILED"
    tracked = tracked_hits(secrets, a.project, patterns) if a.also_tracked else []

    if a.json:
        print(json.dumps({"applied": a.apply, "files": [{k: v for k, v in r.items() if k != "_offs"} for r in report],
                          "total_hits": total, "tracked": [{"file": t[0], "names": t[1], "hits": t[2]} for t in tracked],
                          "verified": patched_ok}, indent=2))
    else:
        for r in report:
            print(f"{'PATCHED' if a.apply else 'FOUND  '} {r['hits']:>3}  {','.join(r['names'])}  {r['file']}")
        for t in tracked:
            print(f"TRACKED {t[2]:>3}  {','.join(t[1])}  {t[0]}   (report only: remove by hand, then rotate the key)")
        mode = "applied" if a.apply else "dry run"
        print(f"{mode}: {total} occurrence(s) in {len(report)} file(s); {len(tracked)} tracked file(s) hold a secret")
        print("Not covered: copies off this machine, other tools' caches not in the policy, and git history. "
              "Rotating the key is the real fix; run again at the end of a session (a live transcript re-acquires text).")
    if a.apply and not patched_ok:
        return 3
    if tracked:
        return 1
    return 0 if (a.apply or total == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
