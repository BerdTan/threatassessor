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
FITS = {"dual", "shortcut", "best-effort"}
CODE_DIRS = ["chatbot", "mcp_server", "agentic", "taclaw"]
COVERAGE = ("Checks that every skill dir, open ADR (Status: design intent/pending/design "
            "constraint), roadmap item and chatbot/agents/managed module maps to a member, and "
            "that registry patterns match something real, that `needs` links point at real members with no silo "
            "or cycle (Entry 314), that extensions (Entry 315) point at a real parent, and that every member sits on one declared branch whose direction and recording entry exist (branch `candidate` is allowed but warned). NOT seen: ideas only in memory or "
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
    if "--isolate" in sys.argv:
        isolate(yaml.safe_load(REGISTRY.read_text()), sys.argv[sys.argv.index("--isolate") + 1])
        return
    if "--graph" in sys.argv:
        print(graph(yaml.safe_load(REGISTRY.read_text())))
        return
    if "--drift" in sys.argv:
        reg = yaml.safe_load(REGISTRY.read_text()) or {}
        placement(reg.get("members") or [], reg.get("extensions") or [], reg.get("code") or {})
        sys.exit(drift("--update" in sys.argv))
    if not REGISTRY.exists():
        add("error", "docs/FAMILY.yaml", "registry missing")
        return finish(as_json, {})
    try:
        reg = yaml.safe_load(REGISTRY.read_text()) or {}
    except yaml.YAMLError as e:
        add("error", "docs/FAMILY.yaml", f"registry does not parse: {str(e).splitlines()[0]}")
        return finish(as_json, {})
    members = reg.get("members") or []
    local_only = set(reg.get("local_only") or [])  # skills kept out of git on purpose: absent in a clean clone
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
                if p not in local_only and not any(fnmatch.fnmatchcase(u, p) for u in universe):
                    add("error", m["name"], f"{field} pattern {p!r} matches nothing (stale registry)")

    orphan_scan("skill", skills, "skills", "skills")
    orphan_scan("roadmap item", [i["id"] for i in items], "roadmap", "ROADMAP.md")

    # Criteria tags (Entry 319): every open item says why it exists. Family is computed from needs.
    ub = recall.unblocks(items)
    ids = {i["id"] for i in items}
    for i in items:
        bad = [t for t in i["why"] if t not in recall.WHY_WORDS and t not in ids]
        if bad:
            add("error", i["id"], f"why: names {bad}, which are not cap/adopt/innov/blog or a roadmap id")
        c = recall.criteria(i, ub[i["id"]])
        if not (c["family"] or c["blog"] or c["cap"] or c["adopt"] or c["innov"]):
            add("warn", i["id"], "orphan: meets no criterion (unblocks nothing, feeds no blog, no cap/adopt/innov tag); tag it or drop it")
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

    exts = reg.get("extensions") or []
    link_checks(members, names, exts)
    placement(members, exts, reg.get("code") or {})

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


def link_checks(members, names, exts=()):
    """Entry 314: the graph rules. `needs` edges must point at real members, nothing may be
    a silo (no edge in or out), the graph has no cycle, and near-twins are flagged."""
    needs = {m["name"]: list(m.get("needs") or []) for m in members if m.get("name")}
    ext_names = set()
    for e in exts:
        en = e.get("name", "?")
        if en in names or en in ext_names:
            add("error", en, "extension name clashes with another member or extension")
        ext_names.add(en)
        if e.get("extends") not in names:
            add("error", en, f"extends {e.get('extends')!r}, which is not a member")
        if e.get("fit") not in FITS:
            add("error", en, f"fit {e.get('fit')!r} not in {sorted(FITS)}")
        needs[en] = list(e.get("needs") or [])
    allnames = set(names) | ext_names
    for m in list(members) + list(exts):
        for sf in m.get("soft") or []:
            if sf not in (m.get("needs") or []):
                add("error", m.get("name", "?"), f"soft {sf!r} is not in its `needs` (a soft need is a need that degrades, not stops)")
    needed_by = {n: [] for n in needs}
    for a, deps in needs.items():
        seen = set()
        for b in deps:
            if b == a:
                add("error", a, "needs itself")
            elif b not in allnames:
                add("error", a, f"needs {b!r}, which is not a member (dangling link)")
            elif b in seen:
                add("warn", a, f"needs {b!r} listed twice")
            else:
                needed_by[b].append(a)
            seen.add(b)
    for n in needs:
        if n in ext_names:
            if needed_by[n]:
                add("warn", n, f"extension is needed by {needed_by[n]}: it has its own dependants, promote it to a member")
        elif not needs[n] and not needed_by[n]:
            add("error", n, "silo: no member needs it and it needs none; link it or drop it")
    # cycle: iterative colouring
    state = {}
    def visit(n, path):
        state[n] = 1
        for b in needs.get(n, []):
            if b not in needs:
                continue
            if state.get(b) == 1:
                add("error", n, "cycle: " + " -> ".join(path[path.index(b):] + [b] if b in path else [n, b]))
            elif b not in state:
                visit(b, path + [b])
        state[n] = 2
    for n in sorted(needs):
        if n not in state:
            visit(n, [n])
    # case-insensitive twin names and same-kind/branch members with near-identical needs
    low = {}
    for n in names:
        low.setdefault(n.lower(), []).append(n)
    for k, v in low.items():
        if len(v) > 1:
            add("error", ", ".join(v), "names differ only by case: one member twice")
    ms = [m for m in members if m.get("name") in needs]
    for i, a in enumerate(ms):
        for b in ms[i + 1:]:
            if a.get("kind") == b.get("kind") and a.get("branch") == b.get("branch"):
                sa, sb = set(needs[a["name"]]), set(needs[b["name"]])
                if len(sa) >= 2 and len(sb) >= 2 and len(sa & sb) / len(sa | sb) >= 0.8:
                    add("warn", f"{a['name']} / {b['name']}", "same kind, branch and near-identical needs: possible duplicate")


def code_universe():
    out = []
    for d in CODE_DIRS:
        for f in (ROOT / d).rglob("*.py"):
            r = f.relative_to(ROOT).as_posix()
            if "/tests/" in r or "__pycache__" in r or f.name == "__init__.py" or r.startswith("chatbot/data/"):
                continue
            out.append(r)
    return sorted(out)


PLACED = {}
OWNERS = {}  # file -> sorted owner names (a file may be claimed by more than one)
BASELINE = ROOT / "docs/FAMILY.drift.json"


def placement(members, exts, code_map):
    """Best effort, never an error: which code files some member or extension claims."""
    uni = code_universe()
    known = {o.get("name") for o in list(members) + list(exts)}
    for k in code_map:
        if k not in known:
            add("error", f"code: {k}", "code map names a member or extension that does not exist")
    owners = [{"name": k, "code": v} for k, v in code_map.items()]
    claimed = set()
    for o in owners:
        for pat in o.get("code") or []:
            hit = [u for u in uni if fnmatch.fnmatchcase(u, pat)]
            if not hit:
                add("warn", o.get("name", "?"), f"code pattern {pat!r} matches nothing (stale)")
            claimed.update(hit)
            for u in hit:
                OWNERS.setdefault(u, set()).add(o.get("name", "?"))
    un = [u for u in uni if u not in claimed]
    by = {}
    for u in un:
        by[str(Path(u).parent)] = by.get(str(Path(u).parent), 0) + 1
    PLACED.update({"files": len(uni), "placed": len(claimed), "unplaced_by_dir": dict(sorted(by.items(), key=lambda kv: -kv[1]))})


def drift(update=False):
    """TAdrift (Entry 316): compare the hand-written code map with a committed baseline.
    Errors: a file the map used to place is now unplaced, was re-owned, or has gone.
    Info: new files (placed or not). New unplaced files are never an error (no force-feed)."""
    cur = {f: "+".join(sorted(OWNERS.get(f, []))) for f in code_universe()}
    if update:
        BASELINE.write_text(json.dumps({"files": cur}, indent=0, sort_keys=True) + "\n")
        print(f"drift baseline written: {len(cur)} files, {sum(1 for v in cur.values() if v)} placed")
        return 0
    if not BASELINE.exists():
        print("no baseline: run `tafamily.py --drift --update` once and commit docs/FAMILY.drift.json")
        return 1
    base = json.loads(BASELINE.read_text())["files"]
    lost = sorted(f for f in cur if base.get(f) and not cur[f])
    moved = sorted(f for f in cur if base.get(f) and cur[f] and cur[f] != base[f])
    gone = sorted(f for f in base if f not in cur and base[f])
    new = sorted(f for f in cur if f not in base)
    new_un = [f for f in new if not cur[f]]
    for label, items, fmt in (("lost its owner", lost, lambda f: f"{f} (was {base[f]})"),
                              ("changed owner", moved, lambda f: f"{f}: {base[f]} -> {cur[f]}"),
                              ("placed file gone", gone, lambda f: f"{f} (was {base[f]})")):
        for f in items:
            print(f"  error {label}: {fmt(f)}")
    print(f"  info  new files: {len(new)} ({len(new) - len(new_un)} placed, {len(new_un)} unplaced: allowed, never forced)")
    bad = len(lost) + len(moved) + len(gone)
    print(f"TAdrift  files={len(cur)} drift_errors={bad}")
    if bad:
        print("  fix the code map in docs/FAMILY.yaml, then `--drift --update` to accept the new baseline")
    return 1 if bad else 0


def isolate(reg, target):
    """Blast radius: what stops if `target` is taken out, and what keeps running.
    Only hard `needs` stop a dependant; a `soft` need (FM-3) leaves it running, degraded."""
    members = {m["name"]: m for m in reg.get("members") or []}
    exts = {e["name"]: e for e in reg.get("extensions") or []}
    allm = {**members, **exts}
    needs = {n: list(m.get("needs") or []) for n, m in allm.items()}
    soft = {n: set(m.get("soft") or []) for n, m in allm.items()}
    if target not in needs:
        print(f"unknown member or extension {target!r}")
        sys.exit(2)
    down = {target}
    if target in members:
        down |= {n for n, e in exts.items() if e.get("extends") == target}
    changed = True
    while changed:  # transitive hard dependants
        changed = False
        for n, deps in needs.items():
            if n not in down and any(d in down and d not in soft[n] for d in deps):
                down.add(n)
                changed = True
    degraded = sorted(n for n, deps in needs.items() if n not in down and any(d in down and d in soft[n] for d in deps))
    if target in exts:
        print(f"{target} is an extension of {exts[target]['extends']}: the parent keeps running")
    lost = sorted(down - {target})
    ok = sorted(set(needs) - down)
    print(f"isolating {target}")
    print(f"  stops with it ({len(lost)}): {', '.join(lost) or 'nothing'}")
    print(f"  keeps running, degraded ({len(degraded)}): {', '.join(degraded) or 'none'}")
    print(f"  keeps running ({len(ok)}): {', '.join(ok)}")
    roots = sorted(n for n in ok if not needs[n] and n in members)
    print(f"  roots still up: {', '.join(roots)}")


def graph(reg):
    """Deterministic Mermaid: same registry in, same text out (safe to regenerate)."""
    members = sorted(reg.get("members") or [], key=lambda m: m["name"])
    out = ["flowchart BT", "  %% generated by tafamily.py --graph; arrow = 'needs' (points at what it builds on)"]
    for b in reg.get("branches") or []:
        out.append(f"  subgraph {b['name']}")
        for m in members:
            if m.get("branch") == b["name"]:
                out.append(f"    {m['name']}[\"{m['name']}\\n{m['status']}\"]")
        out.append("  end")
    for m in members:
        for d in sorted(m.get("needs") or []):
            out.append(f"  {m['name']} -. soft .-> {d}" if d in (m.get("soft") or []) else f"  {m['name']} --> {d}")
    for e in sorted(reg.get("extensions") or [], key=lambda e: e["name"]):
        eid = e["name"].replace(":", "_")
        out.append(f"  {eid}([\"{e['name']}\\n{e['fit']}\"])")
        out.append(f"  {eid} -.-> {e['extends']}")
        for d in sorted(e.get("needs") or []):
            out.append(f"  {eid} --> {d.replace(':', '_')}")
    for m in members:
        if m.get("status") in {"planned", "idea"}:
            out.append(f"  style {m['name']} stroke-dasharray: 4 3")
    return "\n".join(out)


def finish(as_json, counts):
    errs = [f for f in F if f[0] == "error"]
    if as_json:
        print(json.dumps({"counts": counts, "findings": F, "crossings": {f"{a}<-{b}": v for (a, b), v in CROSS.items()}, "coverage": COVERAGE, "code_placement": PLACED}, indent=1))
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
        if PLACED:
            top = ", ".join(f"{d}:{c}" for d, c in list(PLACED["unplaced_by_dir"].items())[:6])
            print(f"code placement (best effort, never an error): {PLACED['placed']}/{PLACED['files']} files claimed; unplaced by dir: {top}")
        print(f"summary: {len(errs)} error(s), {len(F) - len(errs)} warn(s)")
        print("coverage:", COVERAGE)
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
