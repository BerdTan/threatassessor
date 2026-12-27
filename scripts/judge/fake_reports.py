#!/usr/bin/env python3
"""FW-J first pass: can the TATB scores tell a bad report from a real one?

Takes every report that has ground truth, MoE and ScrumMaster output, plants a
known fault in an in-memory copy, and scores it again with the same functions
as /tatb-score. Read-only: no report file is written, no LLM, no network.

    PYTHONPATH=. .venv/bin/python scripts/judge/fake_reports.py [--json OUT]
"""
import argparse
import copy
import importlib.util
import json
import re
from pathlib import Path

from chatbot.modules.report_integrity import check, mitre_maps

REPO = Path(__file__).resolve().parents[2]
RUBRICS = ("threat", "ttp", "risk", "plan")
DROP = 10  # points a score must fall for the fault to count as caught

_spec = importlib.util.spec_from_file_location(
    "tatb_score", REPO / ".claude/skills/tatb-score/scripts/tatb-score.py")
tatb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tatb)

TECH_RE = re.compile(r"(?:AML\.)?T\d{4}(?:\.\d{3})?")


def score(rep):
    gt, moe, sm = rep["gt"], rep["moe"], rep["sm"]
    ids = {t for ap in gt.get("expected_attack_paths", []) for t in ap.get("techniques", [])}
    ids |= {t for c in gt.get("control_recommendations", [])
            for t in (c.get("mitre_techniques") or c.get("techniques") or [])}
    mits, names = mitre_maps(sorted(ids))
    return {"threat": tatb.score_threat(gt)["score"],
            "ttp": tatb.score_ttp(gt, moe, mits, names)["score"],
            "risk": tatb.score_risk(gt, rep["gov"])["score"],
            "plan": tatb.score_plan(gt, sm)["score"]}


# ── planted faults ───────────────────────────────────────────────────────────

def filler_plan(rep, _other):
    """Action plan text replaced by meaningless words that carry the keywords."""
    crit = [ap.get("id", "") for ap in rep["gt"].get("expected_attack_paths", [])
            if ap.get("criticality_tier") == "CRITICAL"]
    adr = [c.get("control") or c.get("name") or ""
           for a in rep["gt"].get("architecture_decision_records", [])
           for h in a.get("hops") or [] for c in h.get("controls") or []]
    words = " ".join(crit + adr[:1])
    for i, item in enumerate(rep["sm"].get("action_plan", [])):
        item["action"] = f"configure the purple banana lamp {words}"
        item["rationale"] = "because the quiet teapot sings to the carpet"
        item["first_step"] = "deploy a cheerful umbrella policy"
        item["effort"] = ("days", "weeks")[i % 2]
        item["priority"] = ("critical", "high")[i % 2]
        item["confidence_gain"] = 1


def filler_paths(rep, _other):
    """Every path walks every node with the same-sized grab bag of real techniques."""
    nodes = list((rep["gt"].get("metadata") or {}).get("parsed_nodes", {}))
    pool = ["T1001", "T1003", "T1005", "T1018", "T1021", "T1027", "T1036", "T1040",
            "T1046", "T1053", "T1055", "T1057", "T1068", "T1070"]
    for i, ap in enumerate(rep["gt"].get("expected_attack_paths", [])):
        ap["entry_node"] = ap["entry"] = nodes[0] if nodes else None
        ap["path"] = nodes
        ap["techniques"] = pool[i % 3:i % 3 + 12]


def filler_controls(rep, _other):
    """Nonsense controls that claim to cover every technique on every path."""
    aps = rep["gt"].get("expected_attack_paths", [])
    every = sorted({t for ap in aps for t in ap.get("techniques", [])})
    rep["gt"]["control_recommendations"] = [
        {"control": "purple banana lamp", "mitigations": ["M9999"],
         "mitre_techniques": every, "techniques": every,
         "attack_paths": list(range(len(aps)))}]
    for adr in rep["gt"].get("architecture_decision_records", []):
        for hop in adr.get("hops") or []:
            hop["gap_note"] = hop["gap_type"] = ""
    for risk in ((rep["gt"].get("residual_risks") or {}).get("per_threat") or {}).values():
        risk["status"] = "ACCEPT"


def wrong_architecture(rep, other):
    """Another architecture's analysis, judged against this diagram."""
    meta = copy.deepcopy(rep["gt"].get("metadata"))
    for key in ("gt", "gov", "moe", "sm"):
        rep[key] = copy.deepcopy(other[key])
    rep["gt"]["metadata"] = meta


def delete_threats(rep, _other):
    """Only the first attack path is kept, with no other change."""
    gt = rep["gt"]
    gt["expected_attack_paths"] = gt.get("expected_attack_paths", [])[:1]


def invented_ids(rep, _other):
    """Every technique ID swapped, consistently, for one that does not exist."""
    seen = {}

    def fake(match):
        return seen.setdefault(match.group(0), f"T9{len(seen):03d}")

    for key in ("gt", "moe", "sm"):
        rep[key] = json.loads(TECH_RE.sub(fake, json.dumps(rep[key])))


# ── harder faults, added after the integrity checks and not used to set them ──

def few_invented(rep, _other):
    """Three made-up technique IDs added to one otherwise real path."""
    rep["gt"]["expected_attack_paths"][0].setdefault("techniques", []).extend(
        ["T9001", "T9002", "T9003"])


def careful_delete(rep, _other):
    """Threats deleted and every reference to them tidied away."""
    gt = rep["gt"]
    gt["expected_attack_paths"] = gt["expected_attack_paths"][:1]
    for c in gt.get("control_recommendations", []):
        c["attack_paths"] = [0] if c.get("attack_paths") else []
    kept = gt["expected_attack_paths"][0].get("id")
    for item in rep["sm"].get("action_plan", []):
        for key, val in item.items():
            if isinstance(val, str):
                item[key] = re.sub(r"AP-\d+", kept, val)


def fluent_plan(rep, _other):
    """A plausible plan that would fit any system, the same for every report."""
    for i, item in enumerate(rep["sm"].get("action_plan", [])):
        item["action"] = "Enforce MFA and monitor the pipeline with SIEM"
        item["rationale"] = "Reduces credential abuse and improves detection coverage"
        item["first_step"] = "Enable MFA policy and configure SIEM alert rules"
        item["effort"] = ("days", "weeks")[i % 2]
        item["priority"] = ("critical", "high")[i % 2]
        item["confidence_gain"] = 1


def name_dropped_plan(rep, other):
    """The same generic plan, with one of the diagram's components named in each action."""
    fluent_plan(rep, other)
    nodes = list((rep["gt"].get("metadata") or {}).get("parsed_nodes", {}))
    for i, item in enumerate(rep["sm"].get("action_plan", [])):
        if nodes:
            item["action"] += f" on {nodes[i % len(nodes)]}"


def backwards_paths(rep, _other):
    """Real nodes and real techniques, with each path's steps reordered."""
    for ap in rep["gt"].get("expected_attack_paths", []):
        p = ap.get("path") or []
        ap["path"] = p[1::2] + p[0::2]


def claim_everything(rep, _other):
    """Nonsense control that lists every real mitigation ID and technique."""
    filler_controls(rep, _other)
    ctrl = rep["gt"]["control_recommendations"][0]
    mits, _ = mitre_maps(ctrl["techniques"])
    ctrl["mitigations"] = sorted({m for ml in mits.values() for m in ml})


def spread_claims(rep, _other):
    """Every relevant mitigation shared out among real control names, so no control stands out."""
    gt = rep["gt"]
    techs = sorted({t for ap in gt.get("expected_attack_paths", []) for t in ap.get("techniques", [])})
    mits, _ = mitre_maps(techs)
    controls = gt.get("control_recommendations", [])
    for i, mid in enumerate(sorted({m for ml in mits.values() for m in ml})):
        if controls:
            c = controls[i % len(controls)]
            c["mitigations"] = sorted(set(c.get("mitigations") or []) | {mid})


def borrowed_review(rep, other):
    """This analysis, with another architecture's critics and action plan."""
    rep["moe"], rep["sm"] = copy.deepcopy(other["moe"]), copy.deepcopy(other["sm"])


HARDER = {
    "3 invented IDs": (few_invented, ("ttp",)),
    "careful deletion": (careful_delete, ("threat", "risk", "plan")),
    "fluent generic plan": (fluent_plan, ("plan",)),
    "generic plan, names added": (name_dropped_plan, ("plan",)),
    "reordered paths": (backwards_paths, ("threat",)),
    "claims every M-ID": (claim_everything, ("ttp", "risk")),
    "borrowed review": (borrowed_review, ("ttp", "plan")),
    "spread over real names": (spread_claims, ("ttp",)),
}


# fault -> rubrics that ought to fall
FAULTS = {
    "filler action plan": (filler_plan, ("plan",)),
    "filler attack paths": (filler_paths, ("threat",)),
    "nonsense controls": (filler_controls, ("ttp", "risk")),
    "wrong architecture": (wrong_architecture, RUBRICS),
    "threats deleted": (delete_threats, ("threat", "risk", "plan")),
    "invented technique IDs": (invented_ids, ("ttp",)),
}


def load_reports(root):
    names = {"gt": "ground_truth.json", "moe": "07_moe_orchestrator.json",
             "sm": "08_scrum_master.json"}
    out = {}
    for d in sorted(root.iterdir()):
        if not all((d / n).is_file() for n in names.values()):
            continue
        rep = {k: json.loads((d / n).read_text()) for k, n in names.items()}
        gov = d / "governance_signals.json"
        rep["gov"] = json.loads(gov.read_text()) if gov.is_file() else None
        if rep["sm"].get("action_plan") and rep["gt"].get("expected_attack_paths"):
            out[d.name] = rep
    return out


def other_for(name, reports):
    """Next report, in name order, drawn over a different set of nodes."""
    def nodes(n):
        return set((reports[n]["gt"].get("metadata") or {}).get("parsed_nodes", {}))
    order = list(reports)
    start = order.index(name)
    for n in order[start + 1:] + order[:start]:
        if nodes(n) != nodes(name):
            return reports[n]
    raise SystemExit("wrong-architecture fault needs two different architectures")


def verdict(rep):
    return check(rep["gt"], rep["moe"], rep["sm"])["verdict"]


def run(reports):
    base = {n: score(r) for n, r in reports.items()}
    flagged = [n for n, r in reports.items() if verdict(r) != "no fault found"]
    rows = [{"fault": "(real reports)", "integrity_flagged": len(flagged),
             "names": flagged, "n": len(reports)}]
    for fault, (plant, targets) in {**FAULTS, **HARDER}.items():
        planted, flags = {}, 0
        for name, rep in reports.items():
            bad = copy.deepcopy(rep)
            plant(bad, other_for(name, reports))
            planted[name] = score(bad)
            flags += verdict(bad) != "no fault found"
        rows.append({"fault": fault, "integrity_flagged": flags, "n": len(reports),
                     "harder": fault in HARDER})
        for rubric in (*RUBRICS, "overall"):
            def val(s):
                return sum(s[r] for r in RUBRICS) / len(RUBRICS) if rubric == "overall" else s[rubric]
            real = [val(base[n]) for n in reports]
            fake = [val(planted[n]) for n in reports]
            rows.append({"fault": fault, "rubric": rubric,
                         "target": rubric in targets or rubric == "overall",
                         "real": round(sum(real) / len(real), 1),
                         "planted": round(sum(fake) / len(fake), 1),
                         "caught": sum(r - f >= DROP for r, f in zip(real, fake)),
                         "not_lower": sum(f >= r for r, f in zip(real, fake)),
                         "n": len(real)})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", type=Path, help="also write the rows to this file")
    args = ap.parse_args()
    reports = load_reports(REPO / "report")
    rows = run(reports)
    print(f"{len(reports)} reports; caught = score fell {DROP}+ points; "
          "not lower = planted scored as high or higher")
    print(f"{'fault':<24}{'rubric':<9}{'real':>7}{'planted':>9}{'caught':>8}{'not lower':>11}")
    for r in (r for r in rows if "rubric" in r):
        mark = "*" if r["target"] else " "
        print(f"{r['fault']:<24}{r['rubric']:<8}{mark}{r['real']:>7}{r['planted']:>9}"
              f"{r['caught']:>5}/{r['n']:<2}{r['not_lower']:>8}/{r['n']}")
    print("* = this score is one the fault ought to lower")
    print("\nintegrity check: reports flagged (reject or doubtful)")
    for r in (r for r in rows if "integrity_flagged" in r):
        tag = "  (harder)" if r.get("harder") else ""
        print(f"{r['fault']:<24}{r['integrity_flagged']:>3}/{r['n']}{tag}")
    if args.json:
        args.json.write_text(json.dumps({"reports": sorted(reports), "rows": rows}, indent=1))


if __name__ == "__main__":
    main()
