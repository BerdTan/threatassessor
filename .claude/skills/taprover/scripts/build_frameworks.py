#!/usr/bin/env python3
"""Build the ID-only control catalogs TAprover's control_existence check reads (Entry 289/290).

  NIST CSF 2.0: the official workbook from NIST (https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all).
    Rows marked "[Withdrawn: Moved to X]" are legacy CSF 1.1 subcategories; they are kept with their successor.
  CIS Controls v8.1: Cyber-RISE/FrameworkMCP data/cis-controls-v8.1.2-text.json. Only the IDs are kept; CIS text is
    licensed non-commercial / no-derivatives, so none of it is copied here.

Usage: build_frameworks.py <csf.xlsx> <cis.json> [out_dir]   (needs openpyxl; run offline on files you downloaded)
"""
import json, re, sys
from datetime import date
from pathlib import Path

SUB = re.compile(r"^\s*((?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}):\s*(.*)$", re.S)
WITHDRAWN = re.compile(r"\[Withdrawn:\s*(.*?)\]", re.S)


def build_nist(xlsx):
    import openpyxl
    ws = openpyxl.load_workbook(xlsx, read_only=True)["CSF 2.0"]
    subs = {}
    for r in ws.iter_rows(values_only=True):
        if len(r) > 2 and isinstance(r[2], str):
            m = SUB.match(r[2])
            if m:
                w = WITHDRAWN.search(m.group(2))
                subs[m.group(1)] = {"status": "withdrawn", "note": " ".join(w.group(1).split())} if w else {"status": "current"}
    cats = {}
    for sid, v in subs.items():
        c = sid.split("-")[0]
        cats[c] = "current" if (v["status"] == "current" or cats.get(c) == "current") else "withdrawn"
    return {"source": "NIST CSF 2.0 Reference Tool workbook (csrc.nist.gov), subcategory ids and withdrawn notes only",
            "built": date.today().isoformat(), "subcategories": dict(sorted(subs.items())), "categories": dict(sorted(cats.items()))}


def build_cis(path):
    d = json.load(open(path))
    safeguards = sorted(d["safeguards"], key=lambda s: [int(x) for x in s.split(".")])
    return {"source": "CIS Controls v8.1 (safeguard ids only; text not copied: licence is non-commercial, no-derivatives)",
            "built": date.today().isoformat(), "safeguards": safeguards, "controls": sorted({s.split(".")[0] for s in safeguards}, key=int)}


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out = Path(sys.argv[3] if len(sys.argv) > 3 else "policies/frameworks")
    out.mkdir(parents=True, exist_ok=True)
    n, c = build_nist(sys.argv[1]), build_cis(sys.argv[2])
    (out / "nist_csf_2_0.json").write_text(json.dumps(n, indent=1) + "\n")
    (out / "cis_controls_v8_1.json").write_text(json.dumps(c, indent=1) + "\n")
    cur = sum(v["status"] == "current" for v in n["subcategories"].values())
    print(f"NIST: {cur} current + {len(n['subcategories']) - cur} withdrawn subcategories, {len(n['categories'])} categories; CIS: {len(c['safeguards'])} safeguards, {len(c['controls'])} controls")
