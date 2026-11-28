"""PromptIntel adapter (PI-1, Entry 267/269): read the IoPC feed in memory, translate to DETECT, cite.

Licence (PromptIntel Terms, Entry 267): feed records are held in memory only. Nothing here writes a
record, description or indicator to disk; output cites record ids and URLs. Credit:
"PromptIntel by SecurityBreak", https://promptintel.securitybreak.io. Never send TA content to the
service: this client only issues GET requests with no body and takes no architecture text.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

ROOT = Path(__file__).resolve().parents[2]
CROSSWALK = ROOT / "policies/watch/iopc_crosswalk.yaml"
BASE = "https://api.promptintel.securitybreak.io/api/v1"
CREDIT = "PromptIntel by SecurityBreak (https://promptintel.securitybreak.io)"
USER_AGENT = "ThreatAssessor-promptintel/1.0 (research; open-source security tooling)"


@dataclass(frozen=True)
class FeedRecord:
    """Shared watch contract: every claim from a feed carries these fields."""
    source_id: str
    source_version: str
    source_digest: str
    record_id: str
    taxonomy_ids: tuple
    url: str
    fetched_at: str
    severity: str = ""
    category: str = ""


@dataclass
class Translation:
    record: FeedRecord
    detect_ids: List[str] = field(default_factory=list)
    gap_ids: List[str] = field(default_factory=list)       # IoPC ids known to the crosswalk, no DETECT rule
    unknown_ids: List[str] = field(default_factory=list)   # ids the crosswalk has never seen (taxonomy moved?)

    def citation(self) -> Dict[str, Any]:
        r = self.record
        return {"source": r.source_id, "version": r.source_version, "digest": r.source_digest,
                "record_id": r.record_id, "url": r.url, "fetched_at": r.fetched_at, "credit": CREDIT}


def load_crosswalk(path: Path = CROSSWALK) -> dict:
    return yaml.safe_load(path.read_text())


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PromptIntelClient:
    """Read-only, in-memory. Community key: summaries only (indicators and rule pack are Enterprise)."""

    def __init__(self, api_key: Optional[str] = None, session=None, base: str = BASE):
        self.key = api_key or os.environ.get("PROMPTINTEL_API_KEY", "")
        if not self.key:
            raise RuntimeError("PROMPTINTEL_API_KEY not set")
        if session is None:
            import requests
            session = requests.Session()
        self.s, self.base = session, base
        self.s.headers.update({"Authorization": f"Bearer {self.key}", "User-Agent": USER_AGENT})

    def _get(self, path: str, **params):
        r = self.s.get(f"{self.base}{path}", params=params or None, timeout=20)
        r.raise_for_status()
        return r.json()

    def release(self) -> dict:
        return self._get("/taxonomy/releases")

    def agent_feed(self, limit: int = 50) -> dict:
        return self._get("/agent-feed", limit=limit)


def records_from_feed(feed: Any, release: Any, fetched_at: Optional[str] = None) -> List[FeedRecord]:
    """Normalise an /agent-feed payload plus a /taxonomy/releases payload into FeedRecords.

    Field names beyond id/category/severity/technique_ids are undocumented, so this reads only those
    and tolerates a list or a {"data"|"items"|"records": [...]} wrapper. Missing id -> record skipped.
    """
    rel = release[0] if isinstance(release, list) and release else release
    rel = rel.get("data", rel) if isinstance(rel, dict) else {}
    if isinstance(rel, list):
        rel = rel[0] if rel else {}
    items = feed
    if isinstance(feed, dict):
        items = next((feed[k] for k in ("data", "items", "records", "results") if isinstance(feed.get(k), list)), [])
    ts = fetched_at or _now()
    out = []
    for it in items or []:
        rid = it.get("id")
        if not rid or it.get("revoked"):
            continue   # no id, or the publisher revoked it
        out.append(FeedRecord(
            source_id="promptintel-agent-feed",
            source_version=str(rel.get("version", "")),
            source_digest=str(rel.get("content_digest", "")),
            record_id=str(rid), taxonomy_ids=tuple(it.get("technique_ids") or ()),
            url=f"https://promptintel.securitybreak.io/prompt/{rid}",
            fetched_at=ts, severity=str(it.get("severity", "")), category=str(it.get("category", ""))))
    return out


def translate(records: Iterable[FeedRecord], crosswalk: Optional[dict] = None) -> List[Translation]:
    cw = crosswalk or load_crosswalk()
    by_iopc: Dict[str, List[str]] = {}
    for m in cw["mappings"]:
        by_iopc.setdefault(m["iopc"], []).append(m["detect"])
    known = set(cw["techniques"])
    out = []
    for r in records:
        t = Translation(r)
        for tid in r.taxonomy_ids:
            if tid in by_iopc:
                t.detect_ids += [d for d in by_iopc[tid] if d not in t.detect_ids]
            elif tid in known:
                t.gap_ids.append(tid)
            else:
                t.unknown_ids.append(tid)
        out.append(t)
    return out


def version_drift(records: List[FeedRecord], crosswalk: Optional[dict] = None) -> Optional[str]:
    """Non-empty string when the feed's taxonomy release differs from the crosswalk's pinned one."""
    cw = crosswalk or load_crosswalk()
    seen = {(r.source_version, r.source_digest) for r in records}
    pinned = (cw["source"]["version"], cw["source"]["content_digest"])
    bad = sorted(s for s in seen if s != pinned)
    return f"feed taxonomy {bad} differs from crosswalk pin {pinned}: re-verify the crosswalk" if bad else None


def gap_report(translations: List[Translation]) -> Dict[str, Any]:
    """Which IoPC techniques the live feed shows that no DETECT rule covers, with citing record ids."""
    gaps: Dict[str, List[str]] = {}
    unknown: Dict[str, List[str]] = {}
    for t in translations:
        for g in t.gap_ids:
            gaps.setdefault(g, []).append(t.record.record_id)
        for u in t.unknown_ids:
            unknown.setdefault(u, []).append(t.record.record_id)
    return {"records": len(translations),
            "covered": sum(1 for t in translations if t.detect_ids),
            "gaps": {k: sorted(v) for k, v in sorted(gaps.items())},
            "unknown_taxonomy_ids": {k: sorted(v) for k, v in sorted(unknown.items())},
            "credit": CREDIT}


def export_block(detect_rule_ids: Iterable[str], translations: Optional[List[Translation]] = None,
                 crosswalk: Optional[dict] = None) -> Optional[Dict[str, Any]]:
    """Citation block for ta-export: ids, versions and URLs only, never feed content (licence).

    `crosswalk_matches`: for each fired DETECT rule, the IoPC techniques our crosswalk links it to
    (offline, re-verifiable against policies/watch/iopc_crosswalk.yaml and the pinned release).
    `feed_records`: only when the caller fetched a live feed and passes translations.
    Returns None when there is nothing to cite.
    """
    cw = crosswalk or load_crosswalk()
    fired = set(detect_rule_ids)
    matches = [{"detect": m["detect"], "iopc": m["iopc"], "relation": m["relation"],
                "confidence": m["confidence"], "status": m["status"]}
               for m in cw["mappings"] if m["detect"] in fired]
    feed = [t.citation() for t in (translations or []) if t.detect_ids and fired & set(t.detect_ids)]
    if not matches and not feed:
        return None
    s = cw["source"]
    return {"source": s["name"], "publisher": s["publisher"], "taxonomy_url": s["url"],
            "version": s["version"], "content_digest": s["content_digest"],
            "crosswalk": "policies/watch/iopc_crosswalk.yaml", "credit": CREDIT,
            "crosswalk_matches": sorted(matches, key=lambda m: (m["detect"], m["iopc"])),
            "feed_records": feed}
