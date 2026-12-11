#!/usr/bin/env python3
"""TAfamily (FM-1): deterministic orphan check for the TA family.

Reads docs/FAMILY.yaml (the registry) and checks that every skill, open ADR,
roadmap item and managed-agent module belongs to a named family member, and that
the registry points at things that exist. No LLM, no network, read-only. Exit 1 on
any error. It checks that a mapping EXISTS, not that the sequencing is right
(see COVERAGE). Reuses recall.py's roadmap and ADR parsers so there is one parser.
"""
import fnmatch, importlib.util, json, re, sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[4]
REGISTRY = ROOT / "docs/FAMILY.yaml"
SKILLS = ROOT / ".claude/skills"
KINDS = {"engine", "gym", "watch", "guard", "bench", "agent", "tool", "content", "housekeeping"}
STATUS = {"built", "building", "planned", "idea"}
COVERAGE = ("Checks that every skill dir, open ADR (Status: design intent/pending/design "
            "constraint), roadmap item and chatbot/agents/managed module maps to a member, and "
            "that registry patterns match something real, and that every member sits on one declared branch whose direction and recording entry exist (branch `candidate` is allowed but warned). NOT seen: ideas only in memory or "
            "blog drafts, closed ADRs, whether a mapping is the right one, or whether the "
            "sequencing is sound.")

F = []  # (severity, where, message)
CROSS = {}  # (branch, needs-branch) -> [item<-needed]


def add(sev, where, msg):
    F.append((sev, str(where), msg))


def load_recall():
    p = ROOT / ".claude/skills/recall/scripts/recall.py"
    spec = importlib.util.spec_from_file_location("recall_mod", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def matches(patterns, name):
    return [p for p in patterns if fnmatch.fnmatchcase(name, p)]


def main():
    as_json = "--json" in sys.argv
    if not REGISTRY.exists():
        add("error", "docs/FAMILY.yaml", "registry missing")
        return finish(as_json, {})
    try:
        reg = yaml.safe_load(REGISTRY.read_text()) or {}
    except yaml.YAMLError as e:
        add("error", "docs/FAMILY.yaml", f"registry does not parse: {str(e).splitlines()[0]}")
        return finish(as_json, {})
    members = reg.get("members") or []
    recall = load_recall()
    items = recall.parse_roadmap(recall.read_file(ROOT / "docs/ROADMAP.md"))
    decisions = recall.read_file(ROOT / "docs/DECISIONS.md")
    open_adrs = recall.extract_open_adrs(decisions)
    all_entries = {int(n) for n in re.findall(r"^### Entry (\d+)", decisions, re.M)}
    skills = sorted(d.name for d in SKILLS.iterdir() if d.is_dir())
    mods = sorted(p.name for p in (ROOT / "chatbot/agents/managed").glob("*.py")
                  if p.name not in {"__init__.py"})

    branches = reg.get("branches") or []
    bnames = {b.get("name") for b in branches}
    for b in branches:
        bn = b.get("name", "?")
        if len(str(b.get("direction") or "")) < 20:
            add("error", f"branch {bn}", "no direction sentence (>=20 chars): a branch must say where it is heading")
        if b.get("entry") is None or int(b["entry"]) not in all_entries:
            add("error", f"branch {bn}", "needs `entry:` pointing at the DECISIONS entry that records why it exists")
    candidates = []
    names = set()
    for m in members:
        n = m.get("name", "?")
        if n in names:
            add("error", n, "duplicate member name")
        names.add(n)
        br = m.get("branch")
        if br == "candidate":
            candidates.append(n)
        elif br not in bnames:
            add("error", n, f"branch {br!r} is not a declared branch (or `candidate`)")
        if m.get("kind") not in KINDS:
            add("error", n, f"kind {m.get('kind')!r} not in {sorted(KINDS)}")
        if m.get("status") not in STATUS:
            add("error", n, f"status {m.get('status')!r} not in {sorted(STATUS)}")
        if m.get("status") in {"planned", "idea"} and not m.get("roadmap"):
            add("error", n, f"status {m['status']} but no roadmap item: unsequenced member")
        for e in m.get("entries") or []:
            if int(e) not in all_entries:
                add("error", n, f"entry {e} not in DECISIONS.md")

    def owners(kind, name, field):
        return [m["name"] for m in members if matches(m.get(field) or [], name)]

    def orphan_scan(label, universe, field, where):
        for u in universe:
            o = owners(label, u, field)
            if not o:
                add("error", where, f"{label} {u!r} belongs to no family member")
            elif len(o) > 1:
                add("warn", where, f"{label} {u!r} claimed by several members: {o}")
        for m in members:  # stale patterns
            for p in m.get(field) or []:
                if not any(fnmatch.fnmatchcase(u, p) for u in universe):
                    add("error", m["name"], f"{field} pattern {p!r} matches nothing (stale registry)")

    orphan_scan("skill", skills, "skills", "skills")
    orphan_scan("roadmap item", [i["id"] for i in items], "roadmap", "ROADMAP.md")
    orphan_scan("managed module", mods, "modules", "chatbot/agents/managed")

    adr_to_items = {}
    for i in items:
        for n in i["adrs"]:
            adr_to_items.setdefault(n, []).append(i["id"])
    member_entries = {int(e) for m in members for e in (m.get("entries") or [])}
    for num, title, _ in open_adrs:
        if num not in adr_to_items and num not in member_entries:
            add("error", f"Entry {num}", f"open ADR ({title[:50]}) has no roadmap item and no member")
        elif num not in adr_to_items:
            add("warn", f"Entry {num}", "open ADR is on a member but has no roadmap item (not sequenced)")

    # candidates, stalled branches, crossings
    if candidates:
        add("warn", "candidate", f"{len(candidates)} member(s) on no branch yet: {candidates}; "
            "promote with a DECISIONS entry or drop")
    def member_of(item_id):
        return next((m for m in members if matches(m.get("roadmap") or [], item_id)), None)
    open_by_branch = {}
    for i in items:
        m = member_of(i["id"])
        if m:
            open_by_branch.setdefault(m.get("branch"), []).append(i["id"])
    for b in branches:
        if not open_by_branch.get(b.get("name")):
            add("warn", f"branch {b.get('name')}", "no open roadmap item: stalled or finished")
    ids = {i["id"] for i in items}
    for i in items:
        m = member_of(i["id"])
        for n in i["needs"]:
            if n in ids and (mm := member_of(n)) and m and mm.get("branch") != m.get("branch"):
                CROSS.setdefault((m.get("branch"), mm.get("branch")), []).append(f"{i['id']}<-{n}")
    finish(as_json, {"members": len(members), "branches": len(branches), "skills": len(skills), "roadmap_items": len(items),
                     "open_adrs": len(open_adrs), "managed_modules": len(mods)})


def finish(as_json, counts):
    errs = [f for f in F if f[0] == "error"]
    if as_json:
        print(json.dumps({"counts": counts, "findings": F, "crossings": {f"{a}<-{b}": v for (a, b), v in CROSS.items()}, "coverage": COVERAGE}, indent=1))
    else:
        print("TAfamily  " + "  ".join(f"{k}={v}" for k, v in counts.items()))
        for sev in ("error", "warn"):
            for s, w, m in F:
                if s == sev:
                    print(f"  {s:5} {w}: {m}")
        if CROSS:
            print("crossings (branch needs branch):")
            for (a, b), v in sorted(CROSS.items()):
                print(f"  {a} <- {b}: {len(v)}  ({', '.join(v[:4])}{'...' if len(v) > 4 else ''})")
        print(f"summary: {len(errs)} error(s), {len(F) - len(errs)} warn(s)")
        print("coverage:", COVERAGE)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
