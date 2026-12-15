"""TAchannel CH-1: envelope stamp, allowlist, fail-closed, breakglass."""
import datetime as dt
import hashlib

import pytest
import yaml

from chatbot.adapters import channel as ch


def _pol(tmp_path, mode="observe", bg=None, **chan):
    p = tmp_path / "channels.yaml"
    p.write_text(yaml.safe_dump({"mode": mode, "breakglass": bg or {}, "channels": chan or {
        "cli": {"enabled": True, "authorised_by": "operator", "max_bytes": 100}}}))
    return p


def _stamp(tmp_path, pol, data=b"abc", channel="cli", rec=None):
    return ch.stamp(data, channel=channel, policy_path=pol, record_path=rec or tmp_path / "rec.jsonl")


def test_envelope_fields_and_hash(tmp_path):
    e = _stamp(tmp_path, _pol(tmp_path))
    assert e.sha256 == hashlib.sha256(b"abc").hexdigest()
    assert e.verdict == "allow" and e.authorised_by == "operator" and e.provenance_grade == 4
    assert (tmp_path / "rec.jsonl").read_text().count("\n") == 1


def test_observe_never_refuses(tmp_path):
    e = _stamp(tmp_path, _pol(tmp_path), channel="nope")
    assert e.verdict == "would_refuse" and "allowlisted" in e.reason


def test_enforce_refuses_unknown_and_oversize(tmp_path):
    pol = _pol(tmp_path, "enforce")
    with pytest.raises(ch.ChannelRefused):
        _stamp(tmp_path, pol, channel="nope")
    with pytest.raises(ch.ChannelRefused):
        _stamp(tmp_path, pol, data=b"x" * 101)


def test_unreadable_policy_fails_closed(tmp_path):
    with pytest.raises(ch.ChannelRefused):
        _stamp(tmp_path, tmp_path / "missing.yaml")


def test_unwritable_record_spills_then_refuses_in_enforce(tmp_path, monkeypatch):
    spill = tmp_path / "spill.jsonl"
    monkeypatch.setattr(ch, "SPILL_PATH", spill)
    bad = tmp_path / "f"; bad.write_text("x")
    e = _stamp(tmp_path, _pol(tmp_path), rec=bad / "rec.jsonl")  # parent is a file
    assert spill.exists() and e.verdict == "allow"
    monkeypatch.setattr(ch, "_append", lambda *a, **k: False)
    with pytest.raises(ch.ChannelRefused):
        _stamp(tmp_path, _pol(tmp_path, "enforce"))


def test_breakglass_allows_and_logs(tmp_path, monkeypatch):
    monkeypatch.setattr(ch, "SPILL_PATH", tmp_path / "spill.jsonl")
    exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat()
    pol = _pol(tmp_path, "enforce", bg={"enabled": True, "reason": "incident 1", "expires": exp})
    e = _stamp(tmp_path, pol, channel="nope")
    assert e.verdict == "breakglass_allow"
    assert (tmp_path / "spill.jsonl").exists()


def test_crawler_stamps_each_file_with_one_lineage(tmp_path, monkeypatch):
    from chatbot.adapters.crawler import RepoCrawler
    monkeypatch.setattr(ch, "RECORD_PATH", tmp_path / "rec.jsonl")
    (tmp_path / "a.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    (tmp_path / "b.tf").write_text('resource "aws_sqs_queue" "q" {}\n')
    arts = RepoCrawler().crawl(tmp_path)
    assert len(arts) == 2 and all(a.envelope for a in arts)
    assert len({a.envelope["lineage_id"] for a in arts}) == 1
    assert {a.envelope["channel"] for a in arts} == {"repo-crawl"}


def test_mcp_and_brain_doors_stamp(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(ch, "RECORD_PATH", tmp_path / "rec.jsonl")
    from chatbot.modules.ta_brain_builder import BrainGuardian
    ok, _ = BrainGuardian().ingest_guard({"metadata": {"generated_by": "engine"}})
    assert ok
    from mcp_server import server
    assert server._mcp_content_trust_check("analyze_architecture", "graph TD\n A-->B") is None
    chans = [json.loads(l)["channel"] for l in (tmp_path / "rec.jsonl").read_text().splitlines()]
    assert chans == ["brain-ingest", "mcp"]


def test_artifact_route_stamps_and_reports_envelope(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from chatbot.api.app import create_app
    from chatbot.api.routes import artifact
    from chatbot.harness import spend_gate as sg
    pol = tmp_path / "p.yaml"; pol.write_text("bouncer: {}\n")
    monkeypatch.setenv("API_KEY", "k")
    monkeypatch.setattr(sg, "POLICY_PATH", pol)
    monkeypatch.setattr(ch, "RECORD_PATH", tmp_path / "rec.jsonl")

    async def _fake(*a, **k):
        yield 'event: complete\ndata: {"ok": true}\n\n'
    monkeypatch.setattr(artifact, "analyze_with_progress", _fake)
    r = TestClient(create_app()).post(
        "/api/v1/analyze/artifact", headers={"TM-API-KEY": "k"},
        files={"artifact_file": ("main.tf", b'resource "aws_s3_bucket" "b" {}\nresource "aws_sqs_queue" "q" {}\n')})
    assert r.status_code == 200, r.text
    meta = __import__("json").loads(r.text.split("data: ", 1)[1])["adapter_metadata"]["channel"]
    assert meta["channel"] == "artifact-upload" and meta["provenance_grade"] == 4 and meta["verdict"] == "allow"


def _prio(tmp_path, rules, default="normal"):
    p = tmp_path / "pr.yaml"
    p.write_text(yaml.safe_dump({"mode": "observe", "channels": {
        "cli": {"enabled": True, "max_bytes": 1000}, "mcp": {"enabled": True, "max_bytes": 1000}},
        "priority": {"default": default, "rules": rules}}))
    return p


def test_priority_first_match_wins_and_default(tmp_path):
    rules = [{"when": {"channel": "mcp"}, "priority": "high", "why": "agent waiting"},
             {"when": {"channel": "mcp"}, "priority": "low"}]
    pol = _prio(tmp_path, rules, default="low")
    e = _stamp(tmp_path, pol, channel="mcp")
    assert e.priority == "high" and e.extra["priority_why"] == "agent waiting"
    assert _stamp(tmp_path, pol, channel="cli").priority == "low"


def test_priority_keys_and_bad_rules(tmp_path):
    rules = ["junk", {"when": {"channel": "cli"}, "priority": "urgent"},  # unknown priority: skipped
             {"when": {"channel": "cli", "size_over": 5}, "priority": "critical"}]
    pol = _prio(tmp_path, rules)
    assert _stamp(tmp_path, pol, data=b"x" * 6).priority == "critical"
    assert _stamp(tmp_path, pol, data=b"x" * 5).priority == "normal"


def test_shipped_policy_priorities_are_valid():
    pol, ok = ch._policy()
    assert ok and pol["priority"]["default"] in ch.PRIORITIES
    assert all(r["priority"] in ch.PRIORITIES for r in pol["priority"]["rules"])


def _gpol(tmp_path, mode="observe"):
    p = tmp_path / "g.yaml"
    p.write_text(yaml.safe_dump({"mode": mode, "channels": {
        "repo-crawl": {"enabled": True, "max_bytes": 1000, "fetch_hosts": ["github.com"]}}}))
    return p


def _g(tmp_path, pol, **kw):
    return ch.stamp(b"abc", channel="repo-crawl", policy_path=pol, record_path=tmp_path / "r.jsonl", **kw)


def test_grades(tmp_path):
    pol = _gpol(tmp_path)
    assert _g(tmp_path, pol).provenance_grade == 4
    assert _g(tmp_path, pol, source_url="https://github.com/o/r", fetched_by_ta=True).provenance_grade == 2
    good = hashlib.sha256(b"abc").hexdigest()
    assert _g(tmp_path, pol, expected_sha256=good.upper()).provenance_grade == 3


def test_grade_2_needs_https_allowlisted_host_and_ta_fetch(tmp_path):
    pol = _gpol(tmp_path)
    for kw in ({"source_url": "http://github.com/o/r", "fetched_by_ta": True},
               {"source_url": "https://evil.example/o/r", "fetched_by_ta": True},
               {"source_url": "https://github.com/o/r", "fetched_by_ta": False}):
        assert _g(tmp_path, pol, **kw).provenance_grade == 4


def test_hash_mismatch_is_flagged_and_refused_in_enforce(tmp_path):
    e = _g(tmp_path, _gpol(tmp_path), expected_sha256="0" * 64)
    assert e.verdict == "would_refuse" and e.provenance_grade == 4 and "match" in e.reason
    with pytest.raises(ch.ChannelRefused):
        _g(tmp_path, _gpol(tmp_path, "enforce"), expected_sha256="0" * 64)


def _opol(tmp_path, mode, hosts):
    p = tmp_path / "o.yaml"
    p.write_text(yaml.safe_dump({"mode": mode, "channels": {
        "siem-webhook": {"enabled": True, "direction": "out", "max_bytes": 1000, "allowed_hosts": hosts},
        "ta-export": {"enabled": True, "direction": "out", "max_bytes": 1000}}}))
    return p


def test_outbound_destination_allowlist(tmp_path):
    e = ch.stamp(b"{}", channel="siem-webhook", destination="https://siem.example/x",
                 policy_path=_opol(tmp_path, "observe", ["siem.example"]), record_path=tmp_path / "r.jsonl")
    assert e.direction == "out" and e.verdict == "allow" and e.extra["destination"].startswith("https://siem")
    e = ch.stamp(b"{}", channel="siem-webhook", destination="https://other.example/x",
                 policy_path=_opol(tmp_path, "observe", ["siem.example"]), record_path=tmp_path / "r.jsonl")
    assert e.verdict == "would_refuse" and "not allowlisted" in e.reason
    with pytest.raises(ch.ChannelRefused):  # empty list refuses every network destination
        ch.stamp(b"{}", channel="siem-webhook", destination="https://siem.example/x",
                 policy_path=_opol(tmp_path, "enforce", []), record_path=tmp_path / "r.jsonl")


def test_local_outbound_has_no_host_check(tmp_path):
    e = ch.stamp(b"{}", channel="ta-export", destination="report:x", policy_path=_opol(tmp_path, "enforce", []),
                 record_path=tmp_path / "r.jsonl")
    assert e.direction == "out" and e.verdict == "allow"


def test_gate_post_false_only_when_enforce_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(ch, "POLICY_PATH", _opol(tmp_path, "enforce", []))
    monkeypatch.setattr(ch, "RECORD_PATH", tmp_path / "r.jsonl")
    assert ch.gate_post("https://x.example/h", b"{}", "siem-webhook") is False
    monkeypatch.setattr(ch, "POLICY_PATH", _opol(tmp_path, "observe", []))
    assert ch.gate_post("https://x.example/h", b"{}", "siem-webhook") is True


def test_sinks_do_not_post_when_refused(tmp_path, monkeypatch):
    import urllib.request
    from chatbot.modules.harness_siem import SiemEmitter, SiemEvent
    monkeypatch.setattr(ch, "POLICY_PATH", _opol(tmp_path, "enforce", []))
    monkeypatch.setattr(ch, "RECORD_PATH", tmp_path / "r.jsonl")
    called = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: called.append(1))
    em = SiemEmitter(sink_path=str(tmp_path / "s.jsonl"), webhook_url="https://x.example/h")
    ev = SiemEvent.__new__(SiemEvent)
    import dataclasses
    for f in dataclasses.fields(SiemEvent):
        setattr(ev, f.name, "x")
    em.emit(ev)
    assert called == []
