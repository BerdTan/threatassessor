#!/usr/bin/env python3
"""check-ssp: is our copy of the Singapore ICT&SS control catalog current, and is it consistent?

  check_ssp.py            currency (1 page fetch) + local integrity, no writes
  check_ssp.py --diff     also scrape to a scratch dir and report what changed upstream
  check_ssp.py --apply    --diff, then install the scrape (the scraper's overwrite guard still applies)

Exit 0 = current and consistent, 1 = stale or inconsistent, 2 = scrape refused/failed.
Run with the repo venv: .venv/bin/python (needs requests + beautifulsoup4).
"""
import argparse
import json
import re
import shutil
import sys
import tempfile
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
DATA = REPO / "chatbot/data/ssp"
sys.path.insert(0, str(REPO / "scripts/ingest"))
import scrape_ssp_catalog as sc  # noqa: E402

ID = re.compile(r"\b[A-Z]{2}-\d+\b")


def load(d: Path, name: str):
    return json.loads((d / name).read_text())


def integrity(d: Path, mappings: Path = DATA) -> list:
    """Local consistency: every id the mappings or profiles cite must exist in the catalogs."""
    ids = {c["id"] for n in ("cybersecurity_catalog.json", "dss_catalog.json") for c in load(d, n)}
    problems = []
    cited = set(ID.findall((mappings / "control_name_mappings.json").read_text()))
    if cited - ids:
        problems.append(f"control_name_mappings.json cites ids not in the catalog: {sorted(cited - ids)}")
    prof = set(load(d, "ssp_profiles.json"))
    if prof - ids:
        problems.append(f"ssp_profiles.json has ids not in the catalog: {sorted(prof - ids)}")
    empty = [c["id"] for n in ("cybersecurity_catalog.json", "dss_catalog.json")
             for c in load(d, n) if not (c["statement"] and c["recommendation"])]
    if empty:
        problems.append(f"{len(empty)} controls lack statement/recommendation text, e.g. {empty[:5]}")
    return problems


def diff(old: Path, new: Path) -> None:
    for n in ("cybersecurity_catalog.json", "dss_catalog.json"):
        o = {c["id"]: c for c in load(old, n)}
        w = {c["id"]: c for c in load(new, n)}
        edited = sorted(k for k in set(o) & set(w)
                        if any(o[k][f] != w[k][f] for f in ("title", "statement", "recommendation", "risk_statement")))
        print(f"{n}: {len(o)} -> {len(w)}  added {sorted(set(w) - set(o))}  removed {sorted(set(o) - set(w))}")
        print(f"   text changed in {len(edited)}: {edited[:15]}")
    po, pw = load(old, "ssp_profiles.json"), load(new, "ssp_profiles.json")
    moved = sorted(k for k in set(po) | set(pw) if po.get(k) != pw.get(k))
    print(f"profile levels changed for {len(moved)} controls: {moved[:15]}")
    dangling = set(ID.findall((old / "control_name_mappings.json").read_text())) - \
        {c["id"] for n in ("cybersecurity_catalog.json", "dss_catalog.json") for c in load(new, n)}
    if dangling:
        print(f"!! control_name_mappings.json cites ids that no longer exist: {sorted(dangling)}"
              " -> re-point them by reading the new titles (judgement call, note it in DECISIONS)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()

    session = sc.make_session()
    site = sc.site_last_updated(session)
    meta_path = DATA / "ssp_meta.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    ours, fetched = meta.get("site_last_updated", ""), meta.get("fetched_at", "unknown")[:10]
    age = (date.today() - date.fromisoformat(fetched)).days if fetched != "unknown" else None
    stale = not site or not ours or site > ours
    print(f"site last updated: {site or 'UNKNOWN (page layout changed?)'}")
    print(f"our copy is of:    {ours or 'unknown (no ssp_meta.json date)'}  (fetched {fetched}, {age} days ago)")
    print("currency:          " + ("STALE - run with --diff" if stale else "CURRENT"))

    problems = integrity(DATA)
    for p in problems:
        print("!!", p)
    print("integrity:         " + ("PROBLEMS" if problems else "ok"))
    rc = 1 if (stale or problems) else 0

    if a.diff or a.apply:
        scratch = Path(tempfile.mkdtemp(prefix="ssp_"))
        import subprocess
        r = subprocess.run([sys.executable, str(REPO / "scripts/ingest/scrape_ssp_catalog.py"),
                            "--output-dir", str(scratch)], capture_output=True, text=True,
                           cwd=REPO, env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
        if r.returncode != 0:
            print(r.stderr[-1500:])
            print("scrape refused or failed; nothing written")
            return 2
        print()
        diff(DATA, scratch)
        for p in integrity(scratch):
            print("!! after refresh:", p)
        if a.apply:
            for n in ("cybersecurity_catalog.json", "dss_catalog.json", "ssp_profiles.json", "ssp_meta.json"):
                shutil.copy(scratch / n, DATA / n)
            print("\napplied. Now fix any '!!' mapping ids above, add a DECISIONS entry, rerun this check.")
        else:
            print(f"\nscratch copy kept at {scratch}; rerun with --apply to install")
    return rc


if __name__ == "__main__":
    sys.exit(main())
