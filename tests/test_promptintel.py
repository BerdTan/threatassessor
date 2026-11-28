"""PI-1 adapter tests. Fixtures are self-written synthetic payloads, not PromptIntel content."""
import pytest
from chatbot.modules import promptintel as pi

REL = {"version": "2.2.0", "content_digest": "e5eb02db2eb43363d4c4be1dacc3e37bbe7faf1d4c30558f01393ce1f620ffcb"}
FEED = {"data": [
    {"id": "syn-1", "severity": "high", "category": "x", "technique_ids": ["IOPC-T1.002"]},
    {"id": "syn-2", "technique_ids": ["IOPC-T4.002"]},
    {"id": "syn-3", "technique_ids": ["IOPC-T99.999"]},
    {"id": "syn-4", "technique_ids": []},
    {"technique_ids": ["IOPC-T1.002"]},
]}


def test_records_skip_missing_id_and_carry_contract():
    recs = pi.records_from_feed(FEED, REL, "2026-11-28T00:00:00Z")
    assert [r.record_id for r in recs] == ["syn-1", "syn-2", "syn-3", "syn-4"]
    r = recs[0]
    assert (r.source_version, r.source_digest) == (REL["version"], REL["content_digest"])
    assert r.url.endswith("/prompt/syn-1") and r.fetched_at.startswith("2026-11-28")


def test_translate_and_gaps():
    ts = pi.translate(pi.records_from_feed(FEED, REL))
    assert ts[0].detect_ids and not ts[0].gap_ids
    assert ts[1].gap_ids == ["IOPC-T4.002"] and not ts[1].detect_ids   # known IoPC gap
    assert ts[2].unknown_ids == ["IOPC-T99.999"]
    rep = pi.gap_report(ts)
    assert rep["gaps"] == {"IOPC-T4.002": ["syn-2"]}
    assert rep["unknown_taxonomy_ids"] == {"IOPC-T99.999": ["syn-3"]}
    assert rep["covered"] == 1 and "PromptIntel by SecurityBreak" in rep["credit"]


def test_citation_has_verifiable_fields():
    c = pi.translate(pi.records_from_feed(FEED, REL))[0].citation()
    assert {"source", "version", "digest", "record_id", "url", "fetched_at", "credit"} <= set(c)


def test_version_drift():
    recs = pi.records_from_feed(FEED, REL)
    assert pi.version_drift(recs) is None
    drifted = pi.records_from_feed(FEED, {"version": "2.3.0", "content_digest": "ab"})
    assert "re-verify" in pi.version_drift(drifted)


def test_client_requires_key_and_is_get_only(monkeypatch):
    monkeypatch.delenv("PROMPTINTEL_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        pi.PromptIntelClient()

    class S:
        headers = {}
        calls = []
        def get(self, url, params=None, timeout=None):
            S.calls.append((url, params))
            class R:
                def raise_for_status(self): pass
                def json(self): return {"data": []}
            return R()
    c = pi.PromptIntelClient("ak_test", session=S())
    c.release(); c.agent_feed(5)
    assert [u.split("/v1")[1] for u, _ in S.calls] == ["/taxonomy/releases", "/agent-feed"]
    assert S.headers["Authorization"] == "Bearer ak_test"


def test_no_disk_writes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pi.gap_report(pi.translate(pi.records_from_feed(FEED, REL)))
    assert list(tmp_path.iterdir()) == []


def test_revoked_records_skipped():
    recs = pi.records_from_feed({"data": [{"id": "a", "revoked": True}, {"id": "b"}]}, REL)
    assert [r.record_id for r in recs] == ["b"]


def test_export_block_cites_without_content():
    b = pi.export_block(["DETECT-INJ-001", "DETECT-ZZZ-999"])
    assert b["version"] == "2.2.0" and b["content_digest"] and "PromptIntel by SecurityBreak" in b["credit"]
    assert b["crosswalk_matches"] and all(m["detect"] == "DETECT-INJ-001" for m in b["crosswalk_matches"])
    assert set(b) == {"source", "publisher", "taxonomy_url", "version", "content_digest", "crosswalk",
                      "credit", "crosswalk_matches", "feed_records"}
    assert pi.export_block(["DETECT-ZZZ-999"]) is None


def test_export_block_feed_records_only_when_rule_fired():
    ts = pi.translate(pi.records_from_feed(FEED, REL))
    fired = ts[0].detect_ids[0]
    b = pi.export_block([fired], ts)
    assert b["feed_records"] and b["feed_records"][0]["record_id"] == "syn-1"
    assert "description" not in b["feed_records"][0]
