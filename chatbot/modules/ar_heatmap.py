#!/usr/bin/env python3
"""Architecture-review heatmap (AR-1, Entry 356): which component lacks which protection, seen from whom.

Deterministic and read-only: no model calls, no change to any score. It reads only what the diagram draws,
so "not drawn" means the diagram is silent, not that the protection is proven absent.

    PYTHONPATH=. python3 -m chatbot.modules.ar_heatmap diagram.mmd [...] --out report/_ar_heatmap
"""
import argparse
import html
import re
from collections import deque
from pathlib import Path

from chatbot.modules.control_detection import has_authentication
from chatbot.parsers.mermaid_parser import MermaidParser


def _rx(pattern):
    return re.compile(pattern, re.IGNORECASE)


# Who is on the other end of an entry point (first match wins)
ACTORS = [
    ("vendor", _rx(r"\b(partners?|vendors?|third[- ]?part\w*|suppliers?|contractors?)\b")),
    ("remote", _rx(r"\b(vpn|remote)\b")),
    ("insider", _rx(r"\b(employees?|admins?|insiders?|staff|internal users?|workstations?|operators?)\b")),
    ("internet", _rx(r"\b(internet|users?|public|clients?|customers?|anonymous|attacker|external|tenants?|peers?)\b")),
]

# Component type (first match wins; anything else is an app)
TYPES = [
    ("identity", _rx(r"\b(auth\w*|identity|iam|sso|oauth\d?|idp|active directory|entra|domain controller|mfa|keycloak|cognito)\b")),
    ("device", _rx(r"\b(workstation|laptop|endpoint|devices?|iot(?! hub)|sensors?|scanners?|controllers?(?<!ingress controller)|printer|paw|ws\d+)\b")),
    ("apps", _rx(r"\b(llm|model|ai) (api )?gateway\b|\btools?\b")),
    ("network", _rx(r"\b(waf|firewall|load ?balancer|alb|proxy|gateway|router|vpn|cdn|ddos|edge|ingress|dmz|mesh|vnet|hub)\b")),
    ("data", _rx(r"(database|\bdb\b|store|storage|bucket|lake|warehouse|vector|cache|redis|queue|kafka|vault|backup|replica|\blogs?\b|schema|\bsql\b)")),
]

PROTECTIONS = ["identity check", "least privilege", "filtering", "input defence", "encryption",
               "logging", "endpoint protection", "recovery"]
PATTERNS = {
    "least privilege": _rx(r"\b(least privilege|rbac|iam|zero trust|just[- ]in[- ]time|jit|role[- ]based)\b"),
    "filtering": _rx(r"\b(waf|firewall|ids|ips|ddos|security group|nsg)\b"),
    "input defence": _rx(r"(\bwaf\b|input validation|saniti[sz]|prompt (injection )?filter|rate[- ]limit|(?<!llm )api gateway)"),
    "encryption": _rx(r"(encrypt|\btls\b|\bhttps\b|\bmtls\b|\btde\b)"),
    "logging": _rx(r"(\blogg?ing\b|\blogs?\b|\bsiem\b|monitor|audit|cloudwatch)"),
    "endpoint protection": _rx(r"\b(edr|antivirus|host firewall|defender)\b"),
    "recovery": _rx(r"(backup|replica|snapshot|disaster|standby|failover)"),
}
# What each component type needs
NEEDS = {
    "identity": ["identity check", "least privilege", "logging"],
    "device": ["identity check", "endpoint protection", "logging"],
    "network": ["filtering", "logging"],
    "apps": ["identity check", "least privilege", "input defence", "logging"],
    "data": ["identity check", "least privilege", "encryption", "logging", "recovery"],
}
INLINE = {"identity check", "least privilege", "filtering", "input defence", "encryption"}   # can sit on the way in
BESIDE = {"logging", "recovery"}                                                             # can sit next to it
UNTRUSTED = {"internet", "vendor", "remote"}

_NEGATED = _rx(r"\b(no|without|missing|lacking|absent)\b[\s\-]+\w*\s*\w+|unauthenticated|unencrypted|unpatched")
_SECRET = _rx(r"(password|passwd|secret|token|api[_ -]?key|credentials?|connection_string)\s*[=:]\s*\S+")
_ADMIN = _rx(r"\b(admin|management console|console|ad ?cs|domain controller)\b")


def _provides(protection: str, label: str) -> bool:
    text = _NEGATED.sub(" ", label or "")
    if protection == "identity check":
        return has_authentication([{"id": "x", "label": text}], [])
    return bool(PATTERNS[protection].search(text))


def _walk(start, out_edges, stop_at=frozenset(), protection=None):
    """Nodes reachable from start. With a protection, do not pass through anything that provides it."""
    seen, queue = set(), deque([start])
    while queue:
        node = queue.popleft()
        for target, label in out_edges.get(node, []):
            if target in seen or target in stop_at or (protection and _provides(protection, label)):
                continue
            seen.add(target)
            queue.append(target)
    return seen


def assess(mermaid_text: str, name: str = "") -> dict:
    graph = MermaidParser().parse(mermaid_text)
    nodes = {i: (n.get("label") or i) for i, n in graph["nodes"].items()}
    out_edges, in_edges = {}, {}
    for e in graph["edges"]:
        pairs = [(e["source"], e["target"])] + ([(e["target"], e["source"])] if e.get("bidirectional") else [])
        for s, t in pairs:
            out_edges.setdefault(s, []).append((t, e.get("label") or ""))
            in_edges.setdefault(t, []).append((s, e.get("label") or ""))

    entries = {}
    for i, label in nodes.items():
        if in_edges.get(i):
            continue
        kind = next((k for k, rx in ACTORS if rx.search(f"{label} {i}")), None)
        if kind:
            entries[i] = kind
    assumed = not entries
    if assumed:
        entries = {i: "unknown" for i in nodes if out_edges.get(i) and not in_edges.get(i)}

    reach = {e: _walk(e, out_edges) for e in entries}
    providers = {p: {i for i, label in nodes.items() if _provides(p, label)} for p in PROTECTIONS}
    open_reach = {p: {e: _walk(e, out_edges, stop_at=providers[p], protection=p) for e in entries} for p in INLINE}
    negations = [label for label in nodes.values() if _NEGATED.search(label)]

    components = []
    for i, label in nodes.items():
        if i in entries:
            continue
        kind = next((k for k, rx in TYPES if rx.search(f"{label}")), "apps")
        if graph["nodes"][i].get("shape") == "cylinder" and kind == "apps":
            kind = "data"   # drawn as a database, whatever it is called
        seen_by = sorted({k for e, k in entries.items() if i in reach[e]})
        cells = {}
        for p in NEEDS[kind]:
            local = _provides(p, label)
            if p == "encryption":
                local = local or any(_provides(p, l) for _, l in in_edges.get(i, []))
            if p in BESIDE:
                beside = [n for n, _ in out_edges.get(i, []) + in_edges.get(i, [])]
                local = local or any(n in providers[p] for n in beside)
            stated = next((m.group(0) for m in _NEGATED.finditer(label)), None)
            if local:
                cells[p] = "present"
            elif p in INLINE and any(i in reach[e] for e in entries):
                open_from = [e for e in entries if i in open_reach[p][e]]
                on_a_route = any(i in _walk(g, out_edges) for g in providers[p])
                cells[p] = "present" if not open_from else "bypass" if on_a_route else "not drawn"
            else:
                cells[p] = "not drawn"
            if stated and p.split()[0][:5] in stated.lower():
                cells[p] = "stated absent"
        components.append({"id": i, "label": label, "type": kind, "reached_by": seen_by, "cells": cells})

    return {"name": name, "components": components, "entries": {nodes[i]: k for i, k in entries.items()},
            "entries_assumed": assumed, "assessed": bool(entries), "antipatterns": _antipatterns(nodes, out_edges, entries, components, open_reach,
                                                                      providers, negations)}


def _antipatterns(nodes, out_edges, entries, components, open_reach, providers, negations):
    found = []

    def add(severity, title, consequence, where):
        if where:
            found.append({"severity": severity, "title": title, "consequence": consequence, "where": sorted(set(where))})

    outside = {e: k for e, k in entries.items() if k in UNTRUSTED | {"unknown"}}
    by_id = {c["id"]: c for c in components}
    no_login = {i for e in outside for i in open_reach["identity check"][e]}
    data = [i for i, c in by_id.items() if c["type"] == "data"]
    add("critical", "Secret written in the diagram",
        "Anyone who reads the file, or any model it is sent to, has the credential.",
        [nodes[i].split("=")[0].strip() for i in nodes if _SECRET.search(nodes[i])])
    add("critical", "Data reachable from outside with no identity check",
        "Whoever compromises a front component can read or change the data.",
        [by_id[i]["label"] for i in data if i in no_login])
    add("critical", "Outside actor connects straight to data",
        "No application logic stands between the adversary and the records.",
        [f"{nodes[e]} to {nodes[t]}" for e in outside for t, _ in out_edges.get(e, []) if t in data])
    add("critical", "Administration reachable with no identity check",
        "One request from outside can take over configuration and everything behind it.",
        [by_id[i]["label"] for i in by_id if i in no_login and _ADMIN.search(by_id[i]["label"])])
    shared = []
    public_first = {t for e, k in entries.items() if k == "internet" for t, _ in out_edges.get(e, [])}
    for e, k in entries.items():
        if k == "vendor":
            shared += [f"{nodes[e]} at {nodes[t]}" for t, _ in out_edges.get(e, []) if t in public_first
                       and t not in providers["identity check"]]
    add("high", "Third party enters by the public door",
        "A partner is trusted no differently from a stranger, and a breached partner looks like normal traffic.", shared)
    direct = []
    for e, k in entries.items():
        if k in ("insider", "remote"):
            for i in _walk(e, out_edges):
                direct += [f"{nodes[e]}: {nodes[i]} to {nodes[t]}" for t, _ in out_edges.get(i, [])
                           if t in data and _ADMIN.search(nodes[i])]
    add("high", "Privileged path straight to data",
        "A rogue insider or a stolen remote login changes data without passing the application's checks.", direct)
    add("high", "Reached from outside with nothing filtering",
        "Exploit traffic arrives unexamined.",
        [c["label"] for c in components if c["type"] in ("apps", "data") and any(
            c["id"] in open_reach["filtering"][e] for e in outside)])
    agentic = any(re.search(r"\bagent\b", label, re.IGNORECASE) for label in nodes.values())
    approval = any(re.search(r"approv|human|review gate|oversight", label, re.IGNORECASE) for label in nodes.values())
    if agentic and not approval:
        add("high", "Agent uses powerful tools with no approval step",
            "A planted instruction can run code or change data through the agent.",
            [c["label"] for c in components if re.search(r"code exec|database tool|external api|shell", c["label"], re.IGNORECASE)])
    add("high", "Diagram says a protection is absent", "The gap is known and open.", negations)
    return found


_CLASS = {"present": "ok", "bypass": "warn", "not drawn": "nd", "stated absent": "bad"}
_CSS = """body{font:14px system-ui,sans-serif;margin:24px;background:#fff;color:#111;max-width:1200px}
table{border-collapse:collapse;margin:8px 0 20px}td,th{border:1px solid #bbb;padding:4px 9px;text-align:left}
td.ok{background:#2e7d32;color:#fff}td.warn{background:#ffb300}td.bad{background:#c62828;color:#fff}
td.nd{background:#f4c7c3}td.na{background:#eee;color:#999}.critical{color:#c62828;font-weight:700}.high{color:#b26a00;font-weight:700}"""


def render_html(results: list) -> str:
    e = html.escape
    parts = [f"<!doctype html><meta charset=utf-8><title>Architecture review heatmap</title><style>{_CSS}</style>",
             "<h1>Architecture review heatmap</h1><p>Read from the diagrams only. <b>not drawn</b> means the diagram "
             "is silent, which is not proof the protection is missing. <b>bypass</b>: some route has it, another goes round.</p>"]
    for r in results:
        cells = [v for c in r["components"] for v in c["cells"].values()]
        shown = sum(v == "present" for v in cells)
        who = ", ".join(f"{e(n)} ({k})" for n, k in r["entries"].items()) or "none found"
        parts.append(f"<h2>{e(r['name'])}</h2><p>{shown} of {len(cells)} needed protections shown. Entry points: {who}"
                     + (" (assumed: no actor is named)" if r["entries_assumed"] else "") + ".</p>")
        parts.append("<table><tr><th>Component<th>Type<th>Reached by" + "".join(f"<th>{p}" for p in PROTECTIONS) + "</tr>")
        for c in sorted(r["components"], key=lambda c: (list(NEEDS).index(c["type"]), c["label"])):
            row = f"<tr><td>{e(c['label'])}<td>{c['type']}<td>{', '.join(c['reached_by']) or '-'}"
            for p in PROTECTIONS:
                v = c["cells"].get(p)
                row += f"<td class={_CLASS[v]}>{v}" if v else "<td class=na>"
            parts.append(row + "</tr>")
        parts.append("</table><h3>Anti-patterns to avert</h3>")
        if not r["assessed"]:
            parts.append("<p><b>Routes not assessed:</b> the diagram names no one who enters it, so reach from outside "
                         "was not checked. Draw the users, partners or networks that connect.</p>")
        parts.append("<ul>" + "".join(
            f"<li><span class={a['severity']}>{a['severity']}</span> <b>{e(a['title'])}</b>: {e(a['consequence'])} "
            f"<br>{e('; '.join(a['where']))}</li>" for a in r["antipatterns"]) + "</ul>"
            if r["antipatterns"] else "<p>None of the checked patterns found. Unchecked patterns may exist.</p>"
                                      if r["assessed"] else "")
    return "".join(parts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Architecture review heatmap from Mermaid diagrams")
    ap.add_argument("diagrams", nargs="+")
    ap.add_argument("--out", default="report/_ar_heatmap")
    a = ap.parse_args(argv)
    results = []
    for path in map(Path, a.diagrams):
        name = path.parent.name if path.name == "before.mmd" else path.stem
        results.append(assess(path.read_text(encoding="utf-8"), name))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "heatmap.html").write_text(render_html(results), encoding="utf-8")
    for r in results:
        print(f"{r['name']}: " + ("" if r["assessed"] else "ROUTES NOT ASSESSED (no entry point drawn) ") + "; ".join(f"[{x['severity']}] {x['title']} ({', '.join(x['where'])})" for x in r["antipatterns"]))
    print(f"wrote {out / 'heatmap.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
