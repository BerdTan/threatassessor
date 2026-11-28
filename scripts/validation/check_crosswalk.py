#!/usr/bin/env python3
"""Deterministic check of policies/watch/iopc_crosswalk.yaml (no LLM, no network).

Verifies: every DETECT id exists in soc_detection_rules.yaml, every IoPC id is in the
pinned technique list, relation/confidence/status values are legal, no duplicate rows.
Prints coverage: IoPC techniques with no DETECT rule (gaps) and DETECT rules with no
IoPC technique (TA-internal or out of IoPC scope). Exit 1 on any error.
"""
import sys
from datetime import date, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RELATIONS = {"equivalent", "narrower", "broader", "related"}
CONFIDENCE = {"high", "medium", "low"}
STATUS = {"proposed", "model_reviewed", "reviewed"}
DEFAULT_REVIEW_DAYS = 30


def review_due(cw: dict, today: date = None) -> list:
    """Reasons the mapping should be looked at again. Empty list = nothing due.

    A crosswalk is a judgement made on one date against one taxonomy release, so it goes stale by
    itself. Reasons: the last check is older than source.review_every_days, or rows still wait for
    a human (status != reviewed). The taxonomy-release trigger needs the feed and is
    promptintel.version_drift(); this function needs no network.
    """
    today = today or date.today()
    src = cw["source"]
    out = []
    every = int(src.get("review_every_days", DEFAULT_REVIEW_DAYS))
    last = date.fromisoformat(str(src["checked_at"]))
    due = last + timedelta(days=every)
    if today >= due:
        out.append(f"last check {last} is {(today - last).days} days old (review every {every}); due {due}")
    pending = [m for m in cw["mappings"] if m["status"] != "reviewed"]
    if pending:
        out.append(f"{len(pending)} of {len(cw['mappings'])} rows have no human review yet")
    return out


def main() -> int:
    cw = yaml.safe_load((ROOT / "policies/watch/iopc_crosswalk.yaml").read_text())
    rules = yaml.safe_load((ROOT / "policies/soc_detection_rules.yaml").read_text())
    rules = rules.get("rules", rules)
    detect_ids = {r["id"] for r in rules}
    techniques = cw["techniques"]
    errors, seen = [], set()

    for key in ("name", "publisher", "url", "version", "content_digest", "checked_at"):
        if not cw["source"].get(key):
            errors.append(f"source.{key} missing")
    for i, m in enumerate(cw["mappings"]):
        tag = f"row {i + 1} ({m.get('iopc')} -> {m.get('detect')})"
        if m["iopc"] not in techniques:
            errors.append(f"{tag}: unknown IoPC id")
        if m["detect"] not in detect_ids:
            errors.append(f"{tag}: DETECT id not in soc_detection_rules.yaml")
        if m["relation"] not in RELATIONS:
            errors.append(f"{tag}: bad relation {m['relation']!r}")
        if m["confidence"] not in CONFIDENCE:
            errors.append(f"{tag}: bad confidence {m['confidence']!r}")
        if m["status"] not in STATUS:
            errors.append(f"{tag}: bad status {m['status']!r}")
        if m["status"] != "proposed" and not m.get("note"):
            errors.append(f"{tag}: reviewed row needs a note")
        pair = (m["iopc"], m["detect"])
        if pair in seen:
            errors.append(f"{tag}: duplicate row")
        seen.add(pair)

    mapped_iopc = {m["iopc"] for m in cw["mappings"]}
    mapped_detect = {m["detect"] for m in cw["mappings"]}
    gaps = [f"{t} {n}" for t, n in techniques.items() if t not in mapped_iopc]
    unmapped = sorted(detect_ids - mapped_detect)

    print(f"IoPC {cw['source']['version']} | {len(techniques)} techniques | "
          f"{len(detect_ids)} DETECT rules | {len(cw['mappings'])} rows")
    print(f"IoPC techniques covered: {len(mapped_iopc)}/{len(techniques)}")
    print(f"DETECT rules mapped:     {len(mapped_detect)}/{len(detect_ids)}")
    from collections import Counter
    print("row status:", dict(Counter(m["status"] for m in cw["mappings"])))
    strong = {m["iopc"] for m in cw["mappings"] if m["confidence"] != "low"}
    print("IoPC techniques with only low-confidence rows:", sorted(mapped_iopc - strong))
    print("\nIoPC gaps (no DETECT rule):")
    for g in gaps:
        print("  -", g)
    print(f"\nDETECT rules with no IoPC technique ({len(unmapped)}): " + ", ".join(unmapped))
    due = review_due(cw)
    print("\nReview due:" if due else "\nReview due: nothing")
    for d in due:
        print("  -", d)
    if errors:
        print("\nERRORS:")
        for e in errors:
            print("  -", e)
        return 1
    if "--strict" in sys.argv and any("days old" in d for d in due):
        return 2  # stale: exit 2 so a scheduled run can tell stale from broken
    return 0


if __name__ == "__main__":
    sys.exit(main())
