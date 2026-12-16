#!/usr/bin/env python3
"""
recall.py — print open work from docs/ROADMAP.md plus new/open items from DECISIONS.md.

ROADMAP.md is the single source for "what is next". This script holds no priority
table of its own. Line format in ROADMAP.md:
  - [ID] status | label | file hint | needs: ID,ID | adr: N,N
Status `review` = a blog draft the author is reading; shown in its own section, never "Next up".
"""

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
ROADMAP_FILE = ROOT / "docs/ROADMAP.md"
DECISIONS_FILE = ROOT / "docs/DECISIONS.md"

ITEM_RE = re.compile(r"^- \[([^\]]+)\]\s+(\w+)\s*\|(.*)$")


def read_file(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def parse_roadmap(text: str) -> list[dict]:
    """Return items in file order: id, status, label, hint, needs, adrs, section."""
    items, section = [], ""
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        m = ITEM_RE.match(line)
        if not m:
            continue
        fields = [f.strip() for f in m.group(3).split("|")]
        label = fields[0] if fields else ""
        hint = fields[1] if len(fields) > 1 else ""
        needs, adrs, why = [], [], []
        for f in fields[2:]:
            if f.startswith("needs:"):
                needs = [x.strip() for x in f[6:].split(",") if x.strip() and x.strip() != "—"]
            elif f.startswith("adr:"):
                adrs = [int(x) for x in re.findall(r"\d+", f)]
            elif f.startswith("why:"):
                why = [x.strip() for x in f[4:].split(",") if x.strip()]
        items.append({"id": m.group(1), "status": m.group(2), "label": label,
                      "hint": hint, "needs": needs, "adrs": adrs, "why": why, "section": section})
    return items


WHY_WORDS = {"cap", "adopt", "innov", "blog"}


def unblocks(items: list[dict]) -> dict[str, int]:
    """Transitive count of open items that wait on each item (from `needs:` ids only)."""
    ids = {i["id"] for i in items}
    rev: dict[str, set] = {}
    for i in items:
        for n in i["needs"]:
            if n in ids and n != i["id"]:
                rev.setdefault(n, set()).add(i["id"])

    def down(x, seen):
        for d in rev.get(x, ()):
            if d not in seen:
                seen.add(d)
                down(d, seen)
        return seen
    return {i["id"]: len(down(i["id"], set())) for i in items}


def criteria(item: dict, ub: int) -> dict:
    """Family is computed (it unblocks something); the rest are the author's tags in `why:`."""
    w = item["why"]
    return {"family": ub > 0, "blog": [x for x in w if x not in WHY_WORDS] + (["self"] if "blog" in w else []),
            "cap": "cap" in w, "adopt": "adopt" in w, "innov": "innov" in w}


def rank_view(items: list[dict]) -> str:
    ub = unblocks(items)
    rows = []
    for i in items:
        c = criteria(i, ub[i["id"]])
        score = sum([c["family"], bool(c["blog"]), c["cap"], c["adopt"], c["innov"]])
        rows.append((score, ub[i["id"]], i, c))
    rows.sort(key=lambda r: (-r[0], -r[1], r[2]["id"]))
    out = ["**Ranked by criteria** (F family = unblocks something, computed; B blog it feeds; C capability; A adoption; I innovation; "
           "tags are the author's, in `why:`)", "", "  score  ID      F  B  C  A  I  unblocks  feeds"]
    for score, u, i, c in rows:
        if i["status"] == "review":
            continue
        feeds = ",".join(x for x in c["blog"] if x != "self") or ("is a blog" if c["blog"] else "")
        out.append(f"  {score}      {i['id']:<7} {'F' if c['family'] else '.'}  {'B' if c['blog'] else '.'}  "
                   f"{'C' if c['cap'] else '.'}  {'A' if c['adopt'] else '.'}  {'I' if c['innov'] else '.'}  {u:<9} {feeds}")
    orphans = [i["id"] for s_, u, i, c in rows if s_ == 0]
    thin = [i["id"] for s_, u, i, c in rows if s_ == 1 and not c["family"] and not c["blog"]]
    out.append("")
    out.append("**Orphans (meet no criterion, unblock nothing):** " + (", ".join(orphans) or "none"))
    out.append("**Single-criterion only, no blog and nothing waits on them:** " + (", ".join(thin) or "none"))
    return "\n".join(out)


def extract_recent_decisions(decisions: str, max_sessions: int = 2) -> list[str]:
    """Pull open/pending items from the last N session blocks in DECISIONS.md."""
    sessions = re.split(r"(?=^## Session)", decisions, flags=re.M)
    open_items, seen = [], set()
    target_kws = ["blog candidate", "planned", "next steps", "todo", "pending"]
    skip_kws = ["why now", "depends on", "prerequisite", "recursive", "answer arc", "alternatives rejected"]
    for session in sessions[1 : max_sessions + 1]:
        for line in session.splitlines():
            stripped = line.strip()
            if len(stripped) < 10:
                continue
            low = stripped.lower()
            if any(kw in low for kw in skip_kws):
                continue
            if any(kw in low for kw in target_kws):
                if not re.match(r"^[-*#]|^\*\*|^Entry", stripped):
                    continue
                clean = re.sub(r"^[-*#]+\s*|\*\*", "", stripped).strip()
                if len(clean) > 100:
                    clean = clean[:97] + "..."
                key = clean.lower()[:40]
                if clean and key not in seen:
                    seen.add(key)
                    open_items.append(clean)
    return open_items


def extract_open_adrs(decisions: str) -> list[tuple[int, str, str]]:
    """(entry_num, title, status) for entries whose Status says design intent / pending / design constraint."""
    out = []
    for block in re.split(r"(?=^### Entry \d+)", decisions, flags=re.M):
        m = re.match(r"^### Entry (\d+) — (.+)", block)
        if not m:
            continue
        sm = re.search(r"^\*\*Status:\*\*\s*(.+)", block, re.M)
        if sm and any(k in sm.group(1).lower() for k in ("design intent", "pending", "design constraint")):
            out.append((int(m.group(1)), m.group(2).strip(), sm.group(1).strip()))
    return out


def main() -> None:
    items = parse_roadmap(read_file(ROADMAP_FILE))
    decisions = read_file(DECISIONS_FILE)
    lines = ["## Recall\n"]

    if not items:
        lines.append("docs/ROADMAP.md missing or has no items.")
    else:
        open_ids = {i["id"] for i in items}
        reviews = [i for i in items if i["status"] == "review"]
        if reviews:
            lines.append(f"**Under your review, not published ({len(reviews)}):** in roadmap order; "
                         "I do not edit these or send them out; you highlight changes in the draft")
            for i in reviews:
                dm = re.search(r"docs/blog/drafts/\S+?\.md", i["label"] + " " + i["hint"])
                when = ""
                if dm and (ROOT / dm.group(0)).exists():
                    ts = (ROOT / dm.group(0)).stat().st_mtime
                    when = "  (draft last edited " + time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) + ")"
                lines.append(f"  {i['id']:<6} 📖 {i['label'][:90]}{when}")
                if dm:
                    lines.append(f"           → {dm.group(0)}")
            lines.append("")
        lines.append(f"**Open ({len(items) - len(reviews)}):** source docs/ROADMAP.md")
        current = None
        for i in items:
            if i["status"] == "review":
                continue
            if i["section"] != current:
                current = i["section"]
                lines.append(f"\n  [{current}]")
            mark = "▶" if i["status"] == "doing" else "⬜"
            blocked = [n for n in i["needs"] if n in open_ids]
            dep = f"  ← needs {', '.join(blocked)}" if blocked else ""
            lines.append(f"  {i['id']:<6} {mark} {i['label']}{dep}")
            if i["hint"] and i["hint"] != "—":
                lines.append(f"           → {i['hint']}")

        adr_map: dict[int, list[str]] = {}
        for i in items:
            for n in i["adrs"]:
                adr_map.setdefault(n, []).append(i["id"])
        open_adrs = extract_open_adrs(decisions)
        if open_adrs:
            lines.append("\n**Open ADRs:**")
            for num, title, _ in open_adrs:
                ids = adr_map.get(num)
                tag = f"→ {', '.join(ids)}" if ids else "⚠ no roadmap item yet, needs sequencing"
                lines.append(f"  Entry {num}  {title if len(title) <= 65 else title[:62] + '…'}")
                lines.append(f"           {tag}")

    new_items = [x for x in extract_recent_decisions(decisions)
                 if not any(x.lower()[:30] in i["label"].lower() for i in items)]
    if new_items:
        lines.append("\n**From recent DECISIONS (not on roadmap):**")
        lines.extend(f"  • {x}" for x in new_items[:4])

    live = [i for i in items if i["status"] != "review"]   # review items wait on the author
    ready = next((i for i in live
                  if i["status"] == "doing"), None) or next(
        (i for i in live if not [n for n in i["needs"] if n in {j["id"] for j in items}]), None)
    if ready:
        lines.append(f"\n**Next up:** {ready['id']} — {ready['label']}")
        if ready["hint"] and ready["hint"] != "—":
            lines.append(f"  → {ready['hint']}")

    if "--rank" in sys.argv:
        lines = [rank_view(items)]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
