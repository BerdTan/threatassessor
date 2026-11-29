#!/usr/bin/env python3
"""TAprover advice loop (Entry 291): findings become actions, safe actions are applied through a gate, then re-proved.

  observe   prove the inputs and scan the spec examples
  diagnose  group findings into actions, each with a lever:
              data      reference corpus file the repo owns: mechanical retag is allowed (gated)
              spec      the spec text teaches the finding (so fixing data alone lets it recur)
              record    model output under docs/tmbench/results: a record of what the model said, NEVER edited
              decision  needs a human call and an ADR (stub printed, not written)
  apply     --apply is a dry run; --apply --yes writes. Only an unambiguous control successor is mechanical.
  verify    re-prove after writing and print the before/after counts

    python3 .claude/skills/taprover/scripts/advise.py                 # advice for corpus + results + spec
    python3 .claude/skills/taprover/scripts/advise.py --apply         # show what would change
    python3 .claude/skills/taprover/scripts/advise.py --apply --yes   # write, re-prove, report the delta
"""
import argparse, collections, importlib.util, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
spec = importlib.util.spec_from_file_location("taprover", HERE / "taprover.py")
tp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tp)

CORPUS = "docs/tmbench/corpus"
RESULTS = "docs/tmbench/results"
SPECS = ["docs/tmbench/threatmodel.md", ".claude/skills/threat-model/spec/threatmodel.md"]
WRITABLE = (CORPUS + "/", *SPECS)  # results are records: never writable
CONTROL_LITERAL = re.compile(r"NIST CSF(?: (?:2\.0|1\.1))? (?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{1,2}")


def lever_of(rel):
    if rel.startswith(RESULTS + "/"):
        return "record"
    return "data" if rel.startswith(CORPUS + "/") else "review"


def load():
    cat = tp.load_catalog(tp.DEFAULT_STIX)
    if Path(tp.DEFAULT_ICS).exists():
        cat.update(tp.load_ics(tp.DEFAULT_ICS))
    if (Path(tp.DEFAULT_ATLAS) / "techniques.yaml").exists():
        cat.update(tp.load_atlas(tp.DEFAULT_ATLAS))
    return cat, tp.load_mitigations(tp.DEFAULT_STIX, tp.DEFAULT_ICS) or None, tp.load_frameworks(tp.DEFAULT_FRAMEWORKS)


def observe(root=ROOT):
    """Every non-VERIFIED finding as a flat record. Spec examples are scanned too: they teach what models then cite."""
    cat, mit, fw = load()
    rows = []
    for d in (CORPUS, RESULTS):
        for p in sorted((root / d).rglob("*.json")):
            try:
                tm = json.loads(p.read_text())
                att = tp.prove(tm, cat, mitigations=mit, frameworks=fw)
            except Exception:
                continue
            rel = str(p.relative_to(root))
            for r in att["claims"]:
                if r["verdict"] != "VERIFIED" and r["reason"] != "no_claim":
                    rows.append({**r, "file": rel, "lever": lever_of(rel)})
    for sp in SPECS:
        f = root / sp
        if not f.is_file():
            continue
        for n, line in enumerate(f.read_text().splitlines(), 1):
            for lit in CONTROL_LITERAL.findall(line):
                meta = {"mitigations": [{"control_id": lit, "addresses": []}]}
                for r in tp.check_controls(meta, fw):
                    if r["verdict"] != "VERIFIED":
                        rows.append({**r, "file": sp, "line": n, "lever": "spec"})
    return rows


def _key(r):
    fx = r.get("fix") or {}
    if r["lever"] == "record":
        return (r["lever"], r["category"], r["reason"], "")  # a record is not edited: one line per kind is enough
    return (r["lever"], r["category"], r["reason"], fx.get("retag_to") or fx.get("from") or "")


def diagnose(rows):
    groups = collections.OrderedDict()
    for r in rows:
        groups.setdefault(_key(r), []).append(r)
    actions = []
    for (lever, cat, reason, tgt), rs in groups.items():
        fx = rs[0].get("fix") or {}
        a = {"lever": lever, "category": cat, "reason": reason, "count": len(rs), "verdict": rs[0]["verdict"],
             "files": sorted({r["file"] for r in rs}), "mechanical": False, "adr": False, "evidence": rs[0]["evidence"]}
        if reason in ("withdrawn_in_2_0", "withdrawn") and fx.get("unambiguous"):
            a.update(mechanical=lever in ("data", "spec"), retag=[fx["from"], fx["retag_to"]],
                     advice=f"retag {fx['from']} -> {fx['retag_to']} (CSF 2.0 successor), or pin the version as '{fx['or_pin_version']}'")
            if lever == "record":
                a["advice"] = f"record of what a model said; do not edit. Spec lever: make the examples teach {fx['retag_to']}"
        elif reason in ("withdrawn_in_2_0", "withdrawn") and lever == "data":
            pin = "NIST CSF 1.1 " + fx["from"].replace("NIST CSF ", "", 1)
            a.update(mechanical=True, retag=[fx["from"], pin],
                     advice=f"{fx['from']} split into {fx.get('candidates')}: no single successor, so pin the version -> '{pin}' (lossless, keeps the author's meaning); migrate to 2.0 when the intended successor is chosen")
        elif reason in ("withdrawn_in_2_0", "withdrawn"):
            a.update(adr=lever != "record", advice=f"{fx.get('from')} split into {fx.get('candidates')}: pick the 2.0 control that matches the intent, so the spec teaches a current ID")
        elif reason == "csa_art_category":
            a.update(advice="a CSA ART category heading is a threat area to test, not a control: cite the 4.x.y subsection the control addresses (or drop the ID and use control_name)")
        elif reason == "unknown_control" and "CSA ART" in rs[0]["evidence"]:
            a.update(advice="no such ID in the CSA Agentic AI Red Teaming Guide (only 4.1 to 4.12 and their subsections exist): pick the real subsection the control addresses, or drop the ID and use control_name")
        elif reason == "ccm_not_in_subset":
            a.update(advice="CCM ID is not in the ATT&CK-mapped subset we hold; check it against the full CSA CCM v4.1 and make sure the control name matches that control title")
        elif reason == "withdrawn_in_rev5":
            a.update(advice=f"{rs[0]['evidence']}: state the revision (Rev 4 or Rev 5) or cite the successor control")
        elif reason == "sp800_53_rev4":
            a.update(advice="Rev 4 citation: only the Rev 5 catalog is loaded, so it cannot be proved; cite Rev 5 if that is what you mean")
        elif reason == "tier_adjusted":
            a.update(advice="severity differs from the CVSS base score and the rationale does not say why: spec 1.5 requires the word 'residual' (after controls) or 'adjusted' (context). Only the author knows which; add it to severity_rationale")
        elif reason == "tier_mismatch":
            a.update(advice="severity is two or more tiers above what the vector supports: correct the vector or the rating (never fit the vector to the label)")
        elif reason == "name_mismatch":
            a.update(advice="the technique ID and name disagree: one of them is wrong; check which the author meant before changing either")
        elif reason == "wrong_tactic":
            a.update(advice="stated tactic is not one of the technique's tactics; use one of the catalog tactics for this technique")
        elif reason == "deprecated":
            a.update(advice="revoked or deprecated technique: move to its successor and re-check the tactic")
        else:
            a.update(advice=rs[0]["evidence"])
        if lever == "record":
            a["adr"] = False
            a["advice"] = "record of what a model said; never edited. Fix the spec/prompt that taught it. e.g. " + a["advice"]
        actions.append(a)
    order = {"data": 0, "spec": 1, "decision": 2, "review": 3, "record": 4}
    actions.sort(key=lambda a: (not a["mechanical"], not a["adr"], order.get(a["lever"], 9), -a["count"]))
    return actions


def render(actions, top=15):
    by = collections.Counter(("MECHANICAL" if a["mechanical"] else "ADR" if a["adr"] else "REVIEW", a["lever"]) for a in actions)
    print(f"{len(actions)} action(s): " + ", ".join(f"{n} {k}/{l}" for (k, l), n in sorted(by.items())) + f"   (showing {min(top, len(actions))})\n")
    for i, a in enumerate(actions[:top], 1):
        tag = "MECHANICAL" if a["mechanical"] else ("ADR" if a["adr"] else "REVIEW")
        print(f"A{i} [{tag:<10}] lever={a['lever']:<6} {a['category']}/{a['reason']} x{a['count']} in {len(a['files'])} file(s)\n     {a['advice']}")
    for a in (x for x in actions[:top] if x["adr"]):
        print(f"\nADR stub ({a['category']}/{a['reason']}): decide '{a['advice'][:110]}'. Alternatives to weigh: spec rule vs per-finding flag vs leave as UNVERIFIABLE.")


def apply(actions, yes):
    """Literal, minimal-diff replacement; JSON files keep their formatting. Only WRITABLE paths."""
    changes = collections.Counter()
    for a in (x for x in actions if x["mechanical"]):
        old, new = a["retag"]
        for rel in a["files"]:
            if not rel.startswith(WRITABLE):
                continue
            f = ROOT / rel
            text = f.read_text()
            pat = re.compile(re.escape(old) + r"(?![\d])") if rel in SPECS else re.compile(re.escape(f'"{old}"'))
            n = len(pat.findall(text))
            if n:
                changes[(rel, old, new)] += n
                if yes:
                    f.write_text(pat.sub(new if rel in SPECS else f'"{new}"', text))
    return changes


def counts(rows):
    return dict(collections.Counter((r["lever"], r["reason"]) for r in rows))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="plan the mechanical retags (dry run)")
    ap.add_argument("--yes", action="store_true", help="with --apply: write the changes, then re-prove")
    ap.add_argument("--out", help="write the actions as JSON")
    ap.add_argument("--top", type=int, default=15, help="actions to print (default 15; 0 = all)")
    args = ap.parse_args(argv)
    rows = observe()
    actions = diagnose(rows)
    render(actions, args.top or len(actions))
    if args.out:
        Path(args.out).write_text(json.dumps(actions, indent=2))
    if args.apply:
        ch = apply(actions, args.yes)
        print(f"\n{'WROTE' if args.yes else 'WOULD CHANGE'} {sum(ch.values())} occurrence(s) in {len({k[0] for k in ch})} file(s):")
        for (rel, old, new), n in sorted(ch.items()):
            print(f"  {rel}: {old} -> {new} x{n}")
        if args.yes:
            after = observe()
            print("\nverify (before -> after, non-VERIFIED findings):", len(rows), "->", len(after))
            b, a = counts(rows), counts(after)
            for k in sorted(set(b) | set(a)):
                if b.get(k) != a.get(k):
                    print(f"  {k}: {b.get(k, 0)} -> {a.get(k, 0)}")
            return 1 if sum(1 for r in after if r["verdict"] == "REFUTED") > sum(1 for r in rows if r["verdict"] == "REFUTED") else 0
        print("dry run: nothing written. Re-run with --yes to apply.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
