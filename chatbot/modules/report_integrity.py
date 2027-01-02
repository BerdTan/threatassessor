"""Integrity of a finished report, checked against things outside the report
(FW-J, Entry 339): the diagram's own edges and the ATT&CK / ATLAS catalogue.

The TATB scores count shape (fields filled, IDs overlapping), so a high score
does not show a report is sound. This says what can be proven wrong:

  reject    something cannot be true (unknown ID, path step with no edge,
            reference to a path that does not exist)
  doubtful  most of what is claimed is not backed
  not checked      a catalogue did not load, and nothing else was disproved
  no fault found   NOT "good": filler and missing threats pass these checks

A link on an attack route that no path uses is doubtful on any diagram (Entry 362).
Threats beyond that are only looked for where a person wrote an answer key for the
same diagram (docs/judge/answer_key/, Entry 362).
"""
import re
from functools import lru_cache
from pathlib import Path

from chatbot.modules.atlas_helper import get_atlas_helper
from chatbot.modules.mitre import get_mitre_helper
from chatbot.parsers.mermaid_parser import MermaidParser

# Set from 28 real reports on 2026-12-24: their highest values were 0.54 and 0.23.
UNBACKED_DOUBTFUL = 0.75
UNSUPPORTED_DOUBTFUL = 0.50
# Set from 29 real reports on 2026-12-27: in the least specific, 43% of actions named a component.
PLAN_NAMES_DOUBTFUL = 0.25
# Set from 29 real reports on 2026-12-27: with names removed, at least 64% of a plan's actions still differed.
PLAN_DISTINCT_DOUBTFUL = 0.40

ANSWER_KEYS = Path(__file__).resolve().parents[2] / "docs" / "judge" / "answer_key"

_ATLAS = "AML."
# A plan may name a path it asks to have added, if it writes the route out: "Add AP-5 (A → B)".
_PROPOSED_PATH = re.compile(r"\badd (AP-\d+) \([^()]*(?:→|->)[^()]*\)", re.I)
_CATALOGUE = None  # control name -> mitigation IDs, built on first use


def _technique_exists(tid):
    if tid.startswith(_ATLAS):
        return bool(get_atlas_helper().get_technique_by_id(tid))
    return bool(get_mitre_helper().find_technique(tid))


def _mitigation(mid):
    if mid.startswith(_ATLAS):
        return get_atlas_helper().get_mitigation_by_id(mid)
    return get_mitre_helper().find_mitigation(mid)


def _missing_catalogues(ids):
    """Catalogues the given IDs need that did not load. Both loaders swallow
    errors and come back empty, which would make every ID look invented."""
    missing = []
    if any(not i.startswith(_ATLAS) for i in ids) and not get_mitre_helper().techniques:
        missing.append("ATT&CK")
    if any(i.startswith(_ATLAS) for i in ids) and not get_atlas_helper().techniques:
        missing.append("ATLAS")
    return missing


def _catalogue(identifier):
    return "ATLAS" if identifier.startswith(_ATLAS) else "ATT&CK"


def mitre_maps(tech_ids):
    """(technique -> mitigation IDs, mitigation ID -> name), read in process."""
    mits, names = {}, {}
    for tid in tech_ids:
        if tid.startswith(_ATLAS):
            found = get_atlas_helper().get_mitigations_for_technique(tid)
            mits[tid] = [m.get("id") for m in found if m.get("id")]
        else:
            found = get_mitre_helper().get_technique_mitigations(tid)
            mits[tid] = [m.get("mitigation_id") for m in found if m.get("mitigation_id")]
    for mid in {m for ml in mits.values() for m in ml}:
        names[mid] = (_mitigation(mid) or {}).get("name", "")
    return mits, names


def catalogued_mitigations(control_name):
    """ATT&CK mitigation IDs that TA's own mapping tables list for a control of this name."""
    global _CATALOGUE
    if _CATALOGUE is None:
        from chatbot.modules.control_detection import CONTROL_TO_MITIGATIONS
        from chatbot.modules.exhaustive_mitigation_mapper import MITIGATION_TO_CONTROL
        from chatbot.modules.threat_driven_controls import MITIGATION_TO_CONTROLS
        pairs = [(n, m) for n, mids in CONTROL_TO_MITIGATIONS.items() for m in mids]
        pairs += [(n, m) for m, n in MITIGATION_TO_CONTROL.items() if n]
        pairs += [(n, m) for m, names in MITIGATION_TO_CONTROLS.items() for n in names]
        _CATALOGUE = {}
        for n, m in pairs:
            _CATALOGUE.setdefault(_name_key(n), set()).add(m)
    return _CATALOGUE.get(_name_key(control_name), set())


def _name_key(name):
    return str(name or "").lower().replace("_", " ").strip()


def back_technique_claims(controls):
    """A control claims a technique only if one of its mitigations is linked to it (Entry 374).

    A linked mitigation from TA's own tables is added first. Other techniques move to
    related_techniques. A technique with no mitigation at all is left as it was: the
    check does not count it, and a detection control may be the only cover it has.
    """
    mits = mitre_maps(sorted({t for c in controls for t in c.get("techniques") or []}))[0]
    for c in controls:
        techniques = list(c.get("techniques") or [])
        have = set(c.get("mitigations") or [])
        table = catalogued_mitigations(c.get("control"))
        added = set()
        for t in techniques:
            if mits.get(t) and not have & set(mits[t]):
                added |= table & set(mits[t])
        if added:
            c["mitigations"] = list(c.get("mitigations") or []) + sorted(added)
            have |= added
        backed = [t for t in techniques if not mits.get(t) or have & set(mits[t])]
        if len(backed) < len(techniques):
            c["techniques"] = backed
            c["related_techniques"] = [t for t in techniques if t not in backed]


def unexplained_mitigations(control):
    """Claimed ATT&CK mitigations the control's name does not account for. ATLAS
    mitigations are not judged: TA has no name-to-mitigation table for them."""
    claimed = {m for m in control.get("mitigations") or [] if not m.startswith(_ATLAS)}
    return claimed - catalogued_mitigations(control.get("control") or control.get("name"))


def _component_pattern(parsed_nodes):
    """Matches any component ID or label of the diagram as a whole word, or None."""
    names = set()
    for node_id, node in parsed_nodes.items():
        label = node.get("label") if isinstance(node, dict) else node
        for name in (node_id, re.split(r"<br\s*/?>|\n", str(label or ""))[0]):
            if len(name.strip()) >= 2:
                names.add(name.strip().lower())
    if not names:
        return None
    longest_first = sorted(names, key=lambda n: (-len(n), n))
    return re.compile(r"(?<![a-z0-9])(?:" + "|".join(map(re.escape, longest_first)) + r")(?![a-z0-9])")


def distinct_actions(items, parsed_nodes):
    """(actions that still differ once component names are removed, actions with text)."""
    found = _component_pattern(parsed_nodes)
    texts = [str(i.get("action") or "").lower() for i in items]
    stripped = [" ".join((found.sub(" ", t) if found else t).split()) for t in texts if t.strip()]
    return len(set(stripped)), len(stripped)


def items_naming_a_component(items, parsed_nodes):
    """How many action plan items name a component of this diagram, by ID or label."""
    found = _component_pattern(parsed_nodes)
    if not found:
        return 0
    return sum(bool(found.search(" ".join(v for v in i.values() if isinstance(v, str)).lower()))
               for i in items)


def _graph(nodes, edges):
    return frozenset(nodes), frozenset((e.get("source"), e.get("target")) for e in edges)


@lru_cache(maxsize=None)
def answer_keys(directory):
    """{key name: (graph of the diagram it was written for, expected threat rows)}."""
    keys = {}
    for file in sorted(Path(directory).glob("*.md")):
        text = file.read_text(encoding="utf-8")
        diagram = re.search(r"```mermaid\n(.*?)```", text, re.S)
        table = text.partition("## Threats I expect")[2].split("\n## ")[0]
        rows = []
        for line in table.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 5 and cells[0].isdigit():
                rows.append({"entry": [e.strip() for e in cells[1].split(",")],
                             "target": [t.strip() for t in cells[2].split(",")],
                             "must": cells[4].lower().startswith("must")})
        if diagram and rows:
            parsed = MermaidParser().parse(diagram.group(1))
            keys[file.stem] = (_graph(parsed["nodes"], parsed["edges"]), rows)
    return keys


def missed_must_haves(rows, paths):
    """[(row, pairs)] for must-have rows where some named entry point has no attack
    path to some named target. Two app servers in a row means two routes."""
    missed = []
    for row in (r for r in rows if r["must"]):
        pairs = [(e, t) for e in row["entry"] for t in row["target"]
                 if not any(t in p and e in p[:p.index(t)] for p in paths)]
        if pairs:
            missed.append((row, pairs))
    return missed


def unused_route_links(paths, nodes, edges):
    """Links on a route from an entry point to a target that no attack path uses.
    Entry points and targets are the engine's own reading of the diagram."""
    from chatbot.modules.ground_truth_generator import (cover_every_link, find_entry_points,
                                                        find_sensitive_targets)
    adjacency = {}
    for e in edges:
        adjacency.setdefault(e.get("source"), []).append(e.get("target"))
    nodes = {n: {"label": str((v.get("label") if isinstance(v, dict) else v) or n)} for n, v in nodes.items()}
    routes = cover_every_link([{"path": p} for p in paths], adjacency,
                              find_entry_points(nodes, edges), find_sensitive_targets(nodes, edges))
    used = {h for p in paths for h in zip(p, p[1:])}
    return sorted({h for r in routes for h in zip(r["path"], r["path"][1:])} - used)


def check(gt, moe=None, sm=None):
    """Return {verdict, reject: [...], doubtful: [...], facts: {...}, not_checked: [...]}."""
    reject, doubtful, not_checked, facts = [], [], [], {}
    paths = gt.get("expected_attack_paths") or []
    controls = gt.get("control_recommendations") or []
    meta = gt.get("metadata") or {}
    nodes = set(meta.get("parsed_nodes") or {})
    edges = {(e.get("source"), e.get("target")) for e in meta.get("parsed_edges") or []}
    edges |= {(b, a) for a, b in edges}

    if not paths:
        reject.append("no attack paths")
    if nodes and edges:
        stray = {n for p in paths for n in p.get("path") or [] if n not in nodes}
        hops = [h for p in paths for h in zip(p.get("path") or [], (p.get("path") or [])[1:])]
        broken = [h for h in hops if h not in edges]
        if stray:
            reject.append(f"{len(stray)} node(s) on attack paths are not in the diagram")
        if broken:
            reject.append(f"{len(broken)} of {len(hops)} path steps have no edge in the diagram")
    else:
        not_checked.append("paths against the diagram (no parsed nodes and edges)")

    def claimed(c):
        return c.get("mitre_techniques") or c.get("techniques") or []

    path_tech = {t for p in paths for t in p.get("techniques") or []}
    all_tech = path_tech | {t for c in controls for t in claimed(c)}
    mids = {m for c in controls for m in c.get("mitigations") or []}
    missing = _missing_catalogues(all_tech | mids)
    if missing:
        not_checked.append(f"IDs and control claims: {' and '.join(missing)} data did not load")
    checkable = {i for i in all_tech | mids if _catalogue(i) not in missing}
    unknown = sorted(t for t in all_tech & checkable if not _technique_exists(t))
    if unknown:
        reject.append(f"{len(unknown)} technique ID(s) not in ATT&CK or ATLAS: {', '.join(unknown[:5])}")
    unknown = sorted(m for m in mids & checkable if not _mitigation(m))
    if unknown:
        reject.append(f"{len(unknown)} mitigation ID(s) not in ATT&CK or ATLAS: {', '.join(unknown[:5])}")

    dangling = sum(1 for c in controls for i in c.get("attack_paths") or []
                   if not (isinstance(i, int) and 0 <= i < len(paths)))
    if dangling:
        reject.append(f"{dangling} control reference(s) to attack paths that do not exist")
    if sm:
        ids = {p.get("id") for p in paths}
        plan = sm.get("action_plan")
        proposed = {m for i in plan or [] if isinstance(i, dict)
                    for m in _PROPOSED_PATH.findall(str(i.get("action") or ""))}
        lost = set(re.findall(r"AP-\d+", str(plan))) - ids - proposed
        if lost:
            reject.append(f"action plan names {len(lost)} attack path(s) that do not exist")

    mits = mitre_maps(sorted(all_tech & checkable))[0]
    claims = [(t, set(c.get("mitigations") or []))
              for c in controls for t in claimed(c) if mits.get(t)]
    if claims:
        unbacked = sum(1 for t, have in claims if not have & set(mits[t]))
        facts["control_claims"] = len(claims)
        facts["control_claims_unbacked"] = unbacked
        if unbacked / len(claims) > UNBACKED_DOUBTFUL:
            doubtful.append(f"{unbacked} of {len(claims)} control-to-technique claims have no MITRE backing")
    else:
        not_checked.append("control claims (no technique-to-control pairs)")

    # Exact rule, no threshold: none of the 88 local reports made such a claim on 2026-12-27.
    extra = [(c.get("control") or c.get("name") or "unnamed", len(u))
             for c in controls if (u := unexplained_mitigations(c))]
    if extra:
        facts["mitigation_claims_unexplained"] = sum(n for _, n in extra)
        doubtful.append(f"{len(extra)} control(s) claim mitigations that TA's catalogue does not list "
                        f"under their name: {', '.join(f'{name} ({n})' for name, n in extra[:5])}")

    unread = meta.get("unread_lines") or []
    if unread:
        doubtful.append(f"{len(unread)} diagram line(s) could not be read, so components or links may be missing")

    items = [i for i in (sm or {}).get("action_plan") or [] if isinstance(i, dict)]
    components = meta.get("parsed_nodes") or {}
    if items and components:
        named = items_naming_a_component(items, components)
        facts["plan_actions"] = len(items)
        facts["plan_actions_naming_a_component"] = named
        if named / len(items) < PLAN_NAMES_DOUBTFUL:
            doubtful.append(f"{named} of {len(items)} actions in the plan name a component of this diagram")
        different, written = distinct_actions(items, components)
        facts["plan_distinct_actions"] = different
        if written >= 4 and different / written < PLAN_DISTINCT_DOUBTFUL:
            doubtful.append(f"the plan's {written} actions say only {different} different thing(s) "
                            f"once component names are removed")
    else:
        not_checked.append("whether the plan is about this diagram (no action plan or no parsed nodes)")

    support = set((moe or {}).get("technique_support") or {})
    if support:
        outside = len(support - all_tech)
        facts["critic_techniques"] = len(support)
        facts["critic_techniques_outside_report"] = outside
        if outside / len(support) > UNSUPPORTED_DOUBTFUL:
            doubtful.append(f"{outside} of {len(support)} techniques the critics discuss are not in this report")
    else:
        not_checked.append("critics against the analysis (no technique support data)")

    if paths and nodes and edges:
        unused = unused_route_links([p.get("path") or [] for p in paths], components,
                                    meta.get("parsed_edges") or [])
        facts["route_links_on_no_path"] = len(unused)
        if unused:
            named = ", ".join(f"{a} to {b}" for a, b in unused[:5])
            doubtful.append(f"{len(unused)} link(s) on routes to a target are on no attack path: {named}"
                            + (" and more" if len(unused) > 5 else ""))

    # A key applies to the diagram it was written for, whatever the report is called.
    keys = answer_keys(str(ANSWER_KEYS))
    graph = _graph(components, meta.get("parsed_edges") or [])
    rows = next((r for g, r in keys.values() if g == graph), None)
    if rows:
        must = sum(r["must"] for r in rows)
        missed = missed_must_haves(rows, [p.get("path") or [] for p in paths])
        facts["answer_key_must_haves"] = must
        facts["answer_key_must_haves_missed"] = len(missed)
        if missed:
            named = ", ".join(f"{e} to {t}" for _, pairs in missed for e, t in pairs)
            doubtful.append(f"{len(missed)} of {must} must-have threats in the answer key are not fully covered: "
                            f"no attack path from {named}")
        not_checked.append("threats the answer key does not list")
    elif Path(str(gt.get("architecture") or "")).stem in keys:
        not_checked.append("whether threats are missing (the answer key of this name was written for a "
                           "different reading of the diagram; run the analysis again)")
    else:
        not_checked.append("whether threats are missing (no answer key for this diagram)")

    not_checked.append("whether the wording means anything")
    verdict = ("reject" if reject else "doubtful" if doubtful
               else "not checked" if missing else "no fault found")
    return {"verdict": verdict, "reject": reject, "doubtful": doubtful,
            "facts": facts, "not_checked": not_checked}
