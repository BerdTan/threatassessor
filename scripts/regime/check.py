#!/usr/bin/env python3
"""TA regime check (CR-1, Entry 330): is the working tree's change set reviewed, explained and tested? Read-only.

For every changed file (git status) it reports: a decision or roadmap mention (the file path or name appears in
docs/DECISIONS.md or docs/ROADMAP.md), a test (a file in tests/ that names the module), and whether a review was
recorded for exactly this set of changes (docs/REVIEWS.jsonl, keyed by a hash of the changed files' contents).

  check.py                          print the report; exit 0
  check.py --strict                 exit 1 when the change set has no matching review record
  check.py --record KIND "note"     append a review record for the current change set (KIND: code-review, bughunt,
                                    probe, manual); the record is the only thing this script ever writes

A record is evidence that a review was run on exactly this content; it does not say the review was good.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODE_SUFFIX = {".py", ".sh", ".yaml", ".yml", ".js"}


def changed(root: Path):
    out = subprocess.run(["git", "status", "--porcelain", "-uall"], cwd=root, capture_output=True, text=True).stdout
    files = []
    for ln in out.splitlines():
        p = ln[3:].split(" -> ")[-1].strip().strip('"')
        if (root / p).is_file() or "D" in ln[:2]:   # a deleted file is a change too (review 2026-12-20)
            files.append(p)
    return sorted(files)


def scope_hash(root: Path, files):
    h = hashlib.sha256()
    for f in files:
        if f == "docs/REVIEWS.jsonl":
            continue
        fp = root / f
        h.update(f.encode() + b"\0" + (hashlib.sha256(fp.read_bytes()).digest() if fp.is_file() else b"deleted"))
    return h.hexdigest()[:16]


def last_record(root: Path):
    p = root / "docs/REVIEWS.jsonl"
    if not p.exists():
        return None
    lines = [l for l in p.read_text().splitlines() if l.strip()]
    return json.loads(lines[-1]) if lines else None


def report(root: Path):
    files = [f for f in changed(root) if f != "docs/REVIEWS.jsonl"]
    prose = ""
    for d in ("docs/DECISIONS.md", "docs/ROADMAP.md"):
        if (root / d).exists():
            prose += (root / d).read_text()
    tests = ""
    for t in (root / "tests").rglob("*.py") if (root / "tests").exists() else []:
        tests += t.read_text(errors="ignore") + "\n"
    rows = []
    for f in files:
        p = Path(f)
        code = p.suffix in CODE_SUFFIX and not f.startswith(("docs/", "tests/"))
        explained = f in prose or p.name in prose
        # an import of the module, not the bare word (review 2026-12-20: "base" or "app" matched almost any text)
        tested = bool(re.search(r"(?:from|import)\s+[\w.]*\b" + re.escape(p.stem) + r"\b", tests)) if code else None
        rows.append({"file": f, "explained": explained, "tested": tested})
    h = scope_hash(root, files)
    rec = last_record(root)
    return {"files": rows, "hash": h, "reviewed": bool(rec and rec.get("hash") == h), "last": rec}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--record", nargs=2, metavar=("KIND", "NOTE"))
    a = ap.parse_args(argv)
    root = Path(a.root)
    r = report(root)
    if a.record:
        line = {"date": str(date.today()), "kind": a.record[0], "note": a.record[1], "files": len(r["files"]), "hash": r["hash"]}
        with (root / "docs/REVIEWS.jsonl").open("a") as f:
            f.write(json.dumps(line) + "\n")
        print(f"recorded {a.record[0]} for {len(r['files'])} changed file(s), hash {r['hash']}")
        return 0
    unexplained = [x["file"] for x in r["files"] if not x["explained"]]
    untested = [x["file"] for x in r["files"] if x["tested"] is False]
    print(f"changed files: {len(r['files'])}   hash: {r['hash']}")
    print(f"no decision or roadmap mention: {len(unexplained)}" + ("".join("\n  " + f for f in unexplained) if unexplained else ""))
    print(f"code with no test naming it: {len(untested)}" + ("".join("\n  " + f for f in untested) if untested else ""))
    if r["reviewed"]:
        print(f"review on record for exactly this change set: {r['last']['kind']} on {r['last']['date']} ({r['last']['note']})")
    else:
        last = r["last"]
        print("NO review recorded for this change set" + (f" (last record: {last['kind']} on {last['date']}, content has changed since)" if last else " (no record at all)"))
    return 0 if (r["reviewed"] or not a.strict) else 1


if __name__ == "__main__":
    sys.exit(main())
