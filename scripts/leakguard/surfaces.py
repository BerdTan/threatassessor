#!/usr/bin/env python3
"""Output-surface registry check (CR-4, Entry 330): every place TA sends text out must be listed in policies/leak_surfaces.yaml.

Exit 1 when a surface file exists that is not listed (a new surface shipped with no entry), or when a listed file is gone,
or a status is not one of the allowed words, or an exempt entry has no reason. Warns (exit 0) on unreviewed and open ones.
"""
import argparse
import glob
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
STATUSES = {"probed", "guarded", "open", "unreviewed", "exempt"}


def check(root: Path, policy: Path):
    pol = yaml.safe_load(policy.read_text())
    found = set()
    for g in pol["discover"]:
        found |= {str(Path(p).relative_to(root)) for p in glob.glob(str(root / g))}
    found -= set(pol.get("ignore", []))
    listed = pol["surfaces"]
    errors = [f"unlisted surface: {f}" for f in sorted(found - set(listed))]
    errors += [f"listed but missing: {f}" for f in sorted(set(listed) - found) if not (root / f).exists()]
    for f, v in listed.items():
        if v.get("status") not in STATUSES:
            errors.append(f"bad status for {f}: {v.get('status')}")
        if v.get("status") == "exempt" and not v.get("note"):
            errors.append(f"exempt without a reason: {f}")
    counts = {s: sum(1 for v in listed.values() if v.get("status") == s) for s in sorted(STATUSES)}
    return errors, counts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--policy")
    a = ap.parse_args(argv)
    root = Path(a.root)
    errors, counts = check(root, Path(a.policy) if a.policy else root / "policies/leak_surfaces.yaml")
    for e in errors:
        print("ERROR", e)
    print("surfaces:", counts)
    if counts.get("unreviewed") or counts.get("open"):
        print("warning: %d unreviewed and %d open surface(s) are not proven leak-free" % (counts.get("unreviewed", 0), counts.get("open", 0)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
