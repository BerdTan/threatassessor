import json

import pytest

from agentic import redact

KEY = "canary0123456789abcdef0123456789ab"


@pytest.fixture(autouse=True)
def _cfg(tmp_path, monkeypatch):
    monkeypatch.delenv("TA_REDACT", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"REAL_API_KEY={KEY}\n")
    redact.configure(env_files=[env])
    yield
    redact.configure(env_files=None)


def test_embedding_request_body_is_redacted(monkeypatch):
    # code review 2026-12-20: the embeddings call also leaves the machine and bypassed the model-call redaction
    import chatbot.modules.embeddings as emb
    monkeypatch.setenv("OPENROUTER_API_KEY", "x" * 20)
    seen = {}

    class R:
        status_code = 500
        text = "stop"

    def post(url, **kw):
        seen["body"] = json.dumps(kw.get("json"))
        return R()

    monkeypatch.setattr(emb.requests, "post", post)
    with pytest.raises(Exception):
        emb.get_embedding("describe " + KEY)
    assert "body" in seen and KEY not in seen["body"]


def test_jev_state_is_redacted_before_it_is_sent(monkeypatch):
    import requests
    from chatbot.modules.jev_client import JevClient
    monkeypatch.setenv("JEV_ENABLED", "1")
    monkeypatch.setenv("JEV_API_KEY", "jev-test-key-0123456789")
    seen = {}

    def post(url, **kw):
        seen["body"] = json.dumps(kw.get("json"))
        raise RuntimeError("stop")

    monkeypatch.setattr(requests, "post", post)
    JevClient().ask({"label": "db " + KEY}, {"q": "?"})
    assert "body" in seen and KEY not in seen["body"]
