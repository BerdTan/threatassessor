#!/usr/bin/env python3
"""Build the ID-only control catalogs TAprover's control_existence check reads (Entry 289/290).

  NIST CSF 2.0: the official workbook from NIST (https://csrc.nist.gov/extensions/nudp/services/json/csf/download?olirids=all).
    Rows marked "[Withdrawn: Moved to X]" are legacy CSF 1.1 subcategories; they are kept with their successor.
  CIS Controls v8.1: Cyber-RISE/FrameworkMCP data/cis-controls-v8.1.2-text.json. Only the IDs are kept; CIS text is
    licensed non-commercial / no-derivatives, so none of it is copied here.

  CVSS v4.0: FIRST's macrovector lookup (FIRSTdotorg/cvss-v4-calculator, cvss_lookup.js, BSD-2-Clause, (c) FIRST, Red Hat and
    contributors). Parsed as data; the JavaScript is never executed.

  CSA Agentic AI Red Teaming Guide (2025-08-26, PDF you downloaded): `build_frameworks.py --csa-art <guide.pdf> [out_dir]` (needs
    PyMuPDF). Section numbers only, plus the 12 short category headings (quoted, attributed). The guide's licence forbids
    redistribution, so no other text is copied. Its 4.x / 4.x.y numbers are red-team test areas, not controls.

Usage: build_frameworks.py <csf.xlsx> <cis.json> [cvss_lookup.js] [out_dir]   (needs openpyxl; run offline on files you downloaded)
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


def build_cvss4(path):
    pairs = re.findall(r'"([0-2]{6})"\s*:\s*([0-9.]+)', open(path).read())
    lookup = {k: float(v) for k, v in pairs}
    if len(lookup) != 270:
        raise SystemExit(f"expected 270 macrovectors, found {len(lookup)}")
    return {"source": "FIRST CVSS v4.0 calculator cvss_lookup.js (github.com/FIRSTdotorg/cvss-v4-calculator)",
            "license": "BSD-2-Clause, Copyright FIRST, Red Hat, and contributors", "built": date.today().isoformat(), "lookup": lookup}


def build_csa_art(pdf):
    import fitz  # PyMuPDF
    text = "\n".join(p.get_text() for p in fitz.open(pdf))
    cats = {}
    for m in re.finditer(r"(?m)^(4\.(?:[1-9]|1[0-2]))\s+([A-Z][^\n]*?)\s*\.{4,}", text):  # table of contents: full headings
        cats.setdefault(m.group(1), m.group(2).strip())
    subs = sorted({m.group(1) for m in re.finditer(r"(?m)^(4\.\d{1,2}\.\d{1,2})\s+\S", text)},
                  key=lambda x: [int(n) for n in x.split(".")])
    if len(cats) != 12 or len(subs) != 86:
        raise SystemExit(f"expected 12 categories and 86 subsections, found {len(cats)} and {len(subs)}")
    return {"source": "Cloud Security Alliance, Agentic AI Red Teaming Guide, 2025-08-26 (section numbers only; category headings quoted with attribution)",
            "note": "4.x / 4.x.y are red-team test areas, not controls. IDs outside section 4 do not exist in the guide.",
            "built": date.today().isoformat(), "categories": dict(sorted(cats.items(), key=lambda kv: int(kv[0].split(".")[1]))), "subsections": subs}


def build_sp800_53(path):
    """NIST SP 800-53 Rev 5 from the OSCAL catalog (usnistgov/oscal-content). IDs only: AC-2 and AC-2(1) forms."""
    cat = json.loads(Path(path).read_text())["catalog"]
    cur, wd = [], {}

    def fmt(i):
        a, _, e = i.upper().partition(".")
        return f"{a}({int(e)})" if e else a

    def walk(c):
        for x in c.get("controls", []):
            cid = fmt(x["id"])
            if any(p.get("name") == "status" and p.get("value") == "withdrawn" for p in x.get("props", [])):
                wd[cid] = ", ".join(sorted({fmt(l["href"].lstrip("#").split("_")[0]) for l in x.get("links", [])
                                            if l.get("rel") in ("incorporated-into", "moved-to") and l.get("href", "").startswith("#")}))
            else:
                cur.append(cid)
            walk(x)

    for g in cat["groups"]:
        walk(g)
    if len(cur) < 900:
        raise SystemExit(f"expected about 1000 current controls, found {len(cur)}")
    md = cat["metadata"]
    return {"source": f"NIST SP 800-53 Rev {md.get('version')} OSCAL catalog (usnistgov/oscal-content, public domain); IDs only",
            "built": date.today().isoformat(), "current": sorted(cur), "withdrawn": dict(sorted(wd.items()))}


def build_ccm(path):
    """CSA CCM v4.1 controls that the CTID Mappings Explorer maps to ATT&CK (Apache 2.0). A SUBSET of CCM, not the full matrix."""
    import yaml
    d = yaml.safe_load(Path(path).read_text())
    ctl = {k: v.get("description", "") for k, v in sorted(d["data"].items())}
    if len(ctl) < 40:
        raise SystemExit(f"expected about 57 controls, found {len(ctl)}")
    return {"source": "CSA Cloud Controls Matrix v4.1, controls mapped to ATT&CK by the CTID Mappings Explorer (Apache 2.0): " + d.get("source", ""),
            "note": "SUBSET only: controls CTID mapped to ATT&CK. A CCM ID absent here may still exist in the full matrix.",
            "built": date.today().isoformat(), "controls": ctl}


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--ccm":
        out = Path(sys.argv[3] if len(sys.argv) > 3 else "policies/frameworks")
        out.mkdir(parents=True, exist_ok=True)
        c = build_ccm(sys.argv[2])
        (out / "csa_ccm_v4_1.json").write_text(json.dumps(c, indent=1) + "\n")
        sys.exit(print(f"CCM: {len(c['controls'])} controls (subset)") or 0)
    if len(sys.argv) >= 3 and sys.argv[1] == "--sp800-53":
        out = Path(sys.argv[3] if len(sys.argv) > 3 else "policies/frameworks")
        out.mkdir(parents=True, exist_ok=True)
        c = build_sp800_53(sys.argv[2])
        (out / "nist_sp800_53_r5.json").write_text(json.dumps(c, separators=(",", ":")) + "\n")
        sys.exit(print(f"SP 800-53: {len(c['current'])} current, {len(c['withdrawn'])} withdrawn") or 0)
    if len(sys.argv) >= 3 and sys.argv[1] == "--csa-art":
        out = Path(sys.argv[3] if len(sys.argv) > 3 else "policies/frameworks")
        out.mkdir(parents=True, exist_ok=True)
        c = build_csa_art(sys.argv[2])
        (out / "csa_art_red_teaming.json").write_text(json.dumps(c, indent=1) + "\n")
        sys.exit(print(f"CSA ART: {len(c['categories'])} categories, {len(c['subsections'])} subsections") or 0)
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    js = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3].endswith(".js") else None
    out = Path(sys.argv[-1] if len(sys.argv) > (4 if js else 3) else "policies/frameworks")
    out.mkdir(parents=True, exist_ok=True)
    n, c = build_nist(sys.argv[1]), build_cis(sys.argv[2])
    (out / "nist_csf_2_0.json").write_text(json.dumps(n, indent=1) + "\n")
    (out / "cis_controls_v8_1.json").write_text(json.dumps(c, indent=1) + "\n")
    if js:
        (out / "cvss_v4_lookup.json").write_text(json.dumps(build_cvss4(js), indent=0) + "\n")
    cur = sum(v["status"] == "current" for v in n["subcategories"].values())
    print(f"NIST: {cur} current + {len(n['subcategories']) - cur} withdrawn subcategories, {len(n['categories'])} categories; CIS: {len(c['safeguards'])} safeguards, {len(c['controls'])} controls")
