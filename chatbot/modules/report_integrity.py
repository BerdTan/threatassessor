"""Integrity of a finished report, checked against things outside the report
(FW-J, Entry 339): the diagram's own edges and the ATT&CK / ATLAS catalogue.

The TATB scores count shape (fields filled, IDs overlapping), so a high score
does not show a report is sound. This says what can be proven wrong:

  reject    something cannot be true (unknown ID, path step with no edge,
            reference to a path that does not exist)
  doubtful  most of what is claimed is not backed
  not checked      a catalogue did not load, and nothing else was disproved
  no fault found   NOT "good": filler and missing threats pass these checks
"""
import re

from chatbot.modules.atlas_helper import get_atlas_helper
from chatbot.modules.mitre import get_mitre_helper

# Set from 28 real reports on 2026-12-24: their highest values were 0.54 and 0.23.
UNBACKED_DOUBTFUL = 0.75
UNSUPPORTED_DOUBTFUL = 0.50
# Set from 29 real reports on 2026-12-27: in the least specific, 43% of actions named a component.
PLAN_NAMES_DOUBTFUL = 0.25

_ATLAS = "AML."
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


def unexplained_mitigations(control):
    """Claimed ATT&CK mitigations the control's name does not account for. ATLAS
    mitigations are not judged: TA has no name-to-mitigation table for them."""
    claimed = {m for m in control.get("mitigations") or [] if not m.startswith(_ATLAS)}
    return claimed - catalogued_mitigations(control.get("control") or control.get("name"))


def items_naming_a_component(items, parsed_nodes):
    """How many action plan items name a component of this diagram, by ID or label."""
    names = set()
    for node_id, node in parsed_nodes.items():
        label = node.get("label") if isinstance(node, dict) else node
        for name in (node_id, re.split(r"<br\s*/?>|\n", str(label or ""))[0]):
            if len(name.strip()) >= 2:
                names.add(name.strip().lower())
    if not names:
        return 0
    found = re.compile(r"(?<![a-z0-9])(?:" + "|".join(map(re.escape, sorted(names))) + r")(?![a-z0-9])")
    return sum(bool(found.search(" ".join(v for v in i.values() if isinstance(v, str)).lower()))
               for i in items)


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
        lost = set(re.findall(r"AP-\d+", str(sm.get("action_plan")))) - ids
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

    not_checked += ["whether threats are missing", "whether the wording means anything"]
    verdict = ("reject" if reject else "doubtful" if doubtful
               else "not checked" if missing else "no fault found")
    return {"verdict": verdict, "reject": reject, "doubtful": doubtful,
            "facts": facts, "not_checked": not_checked}
