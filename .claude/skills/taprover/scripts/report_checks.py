#!/usr/bin/env python3
"""Report-vs-record checks (V-3): does what a saved report SAYS match what happened?

Reads report folders only. Imports nothing from chatbot/, calls no model, edits no report. Warn-only: exit 0.
Each check answers PASS, FAIL or NOT_ASSESSED (it could not run, which is not a pass).

  verdict_content   a critic verdict that claims a result has something behind it
  critics_answered  the combined review does not count a critic that gave no answer
  model_named       the model named in the combined review is the one the critic file records
  recount           counts a critic states about after.mmd are recounted (catches the underscore undercount)
  empty_sections    no report section is a heading with nothing under it
  components        every component is on an attack path or listed as not on one

Not caught: a plausible but wrong judgement, or a threat nobody listed.

  report_checks.py [REPORT_ROOT] [--out FILE] [--quiet]
"""
import argparse
import json
import re
import sys
from pathlib import Path

CRITICS = {"architect": "04_architect_critique.json", "tester": "05_tester_critique.json",
           "red_team": "06_red_team_critique.json", "purple_team": "06b_purple_team_critique.json",
           "blackhat": "06c_blackhat_critique.json"}
COMBINED = "07_moe_orchestrator.json"
MARKDOWN = ("00_executive_dashboard.md", "01_executive_summary.md", "02_technical_report.md",
            "03_action_plan.md", "08_improvement_summary.md", "09_threat_model.md")
NODE_UNDERSCORE = r"^\s*NEW_([A-Z0-9_]+)\["
NODE_LETTERS_ONLY = r"^\s*NEW_([A-Z]+)\["   # the old counter: names with an underscore were dropped
CLAIMS = (r"(\d+)\s+NEW_\*?\s*(?:control\s+)?nodes?", r"node count \((\d+)", r"(?:visualizes|visualises|contains) only (\d+)")


def _json(path):
    try:
        data = json.loads(path.read_text(errors="replace"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _result(checked, problems, why):
    if problems:
        return {"status": "FAIL", "detail": problems}
    return {"status": "PASS", "detail": []} if checked else {"status": "NOT_ASSESSED", "detail": [why]}


def _blank(review):
    """No breakdown, gap, strength or reasoning: the critic said nothing."""
    return not any(review.get(k) for k in ("breakdown", "gaps", "strengths", "reasoning"))


def _says_failed(review):
    return "ERROR" in (str(review.get("rating", "")).upper(), str(review.get("validation_status", "")).upper())


def _strings(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)
    elif isinstance(node, str):
        yield node


def check_verdict_content(folder):
    reviews = {n: r for n, f in CRITICS.items() if (r := _json(folder / f)) is not None}
    bad = [f"{n}: rating {r.get('rating')!r}, score {r.get('score')}, no content"
           for n, r in reviews.items() if _blank(r) and not _says_failed(r)]
    return _result(len(reviews), bad, "no critic file")


def check_critics_answered(folder):
    combined = _json(folder / COMBINED) or {}
    checked, bad = 0, []
    for name, entry in (combined.get("expert_validations") or {}).items():
        review = _json(folder / CRITICS.get(name, "-"))
        if review is None or not isinstance(entry, dict):
            continue
        checked += 1
        if _blank(review) and not _says_failed(entry):
            bad.append(f"{name}: counted as {entry.get('validation_status')!r} but its answer is blank")
    return _result(checked, bad, "no combined review beside a critic file")


def check_model_named(folder):
    perf = ((_json(folder / COMBINED) or {}).get("pipeline_perf") or {}).get("critics") or {}
    checked, bad = 0, []
    for name, entry in perf.items():
        named, review = (entry or {}).get("llm_model"), _json(folder / CRITICS.get(name, "-"))
        called = (review or {}).get("llm_model")
        if not (named and called):
            continue
        checked += 1
        if named != called:
            bad.append(f"{name}: combined review names {named}, critic file records {called}")
    return _result(checked, bad, "no model recorded in both places")


def _count_nodes(text, pattern):
    return len({m.group(1) for line in text.split("\n") if (m := re.match(pattern, line))})


def check_recount(folder):
    try:
        diagram = (folder / "after.mmd").read_text(errors="replace")
    except OSError:
        return _result(0, [], "no after.mmd")
    real, old = _count_nodes(diagram, NODE_UNDERSCORE), _count_nodes(diagram, NODE_LETTERS_ONLY)
    checked, bad, other = 0, [], 0
    for name, filename in CRITICS.items():
        claimed = {int(n) for s in _strings(_json(folder / filename) or {}) for p in CLAIMS for n in re.findall(p, s)}
        if old != real and old in claimed:
            checked += 1
            bad.append(f"{name}: says after.mmd has {old} controls; it has {real} (undercount)")
        elif real in claimed:
            checked += 1
        elif claimed:
            other += 1
    why = "stated counts match neither recount (diagram may have changed)" if other else "no critic states a count"
    return _result(checked, bad, why)


def check_empty_sections(folder):
    checked, bad = 0, []
    for filename in MARKDOWN:
        try:
            lines = (folder / filename).read_text(errors="replace").split("\n")
        except OSError:
            continue
        checked += 1
        open_heading, fenced = None, False   # (level, title) with nothing under it yet
        for line in lines + ["# end"]:
            if line.lstrip().startswith("```"):
                fenced = not fenced
            match = None if fenced else re.match(r"^(#{1,6})\s+(.*)", line)
            if match:
                if open_heading and len(match.group(1)) <= open_heading[0]:
                    bad.append(f"{filename}: '{open_heading[1]}' is empty")
                open_heading = (len(match.group(1)), match.group(2).strip())
            elif line.strip() not in ("", "---"):
                open_heading = None
    return _result(checked, bad, "no markdown report")


def check_components(folder):
    truth = _json(folder / "ground_truth.json") or {}
    nodes = (truth.get("metadata") or {}).get("parsed_nodes") or {}
    paths = truth.get("expected_attack_paths") or []
    if not nodes or not paths:
        return _result(0, [], "no parsed components or attack paths")
    pathed = {n for p in paths for n in p.get("path", [])}
    off = [n for n in nodes if n not in pathed]
    try:
        model = (folder / "09_threat_model.md").read_text(errors="replace")
    except OSError:
        model = ""
    listed = model.partition("## Components in no attack path")[2].split("\n## ")[0]
    silent = [n for n in off if f"`{n}`" not in listed]
    bad = [f"{len(silent)} of {len(nodes)} on no path and not listed: {', '.join(silent[:8])}"] if silent else []
    return _result(1, bad, "")


CHECKS = {"verdict_content": check_verdict_content, "critics_answered": check_critics_answered,
          "model_named": check_model_named, "recount": check_recount, "empty_sections": check_empty_sections,
          "components": check_components}


def run(root):
    folders = [d for d in sorted(Path(root).iterdir()) if d.is_dir() and (d / "ground_truth.json").exists()]
    return {d.name: {name: check(d) for name, check in CHECKS.items()} for d in folders}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("root", nargs="?", default="report")
    ap.add_argument("--out")
    ap.add_argument("--quiet", action="store_true", help="counts only")
    args = ap.parse_args(argv)
    if not Path(args.root).is_dir():
        print(f"no report folder at {args.root}: nothing assessed", file=sys.stderr)
        return 0
    results = run(args.root)
    print(f"{len(results)} report folders under {args.root}")
    print(f"{'check':18} {'FAIL':>5} {'PASS':>5} {'NOT_ASSESSED':>13}")
    for name in CHECKS:
        statuses = [r[name]["status"] for r in results.values()]
        print(f"{name:18} {statuses.count('FAIL'):5} {statuses.count('PASS'):5} {statuses.count('NOT_ASSESSED'):13}")
    if not args.quiet:
        for folder, checks in results.items():
            for name, result in checks.items():
                if result["status"] == "FAIL":
                    more = f" (+{len(result['detail']) - 1})" if len(result["detail"]) > 1 else ""
                    print(f"{folder} [{name}] {result['detail'][0]}{more}")
    if args.out:
        Path(args.out).write_text(json.dumps(results, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
