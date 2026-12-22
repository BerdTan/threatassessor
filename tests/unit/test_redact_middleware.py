import io
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.testclient import TestClient

from agentic import redact
from chatbot.api.redact_middleware import RedactResponseMiddleware

KEY = "canary0123456789abcdef0123456789ab"


@pytest.fixture(autouse=True)
def _cfg(tmp_path, monkeypatch):
    monkeypatch.delenv("TA_REDACT", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"REAL_API_KEY={KEY}\n")
    redact.configure(env_files=[env])
    yield
    redact.configure(env_files=None)


def _app():
    app = FastAPI()
    app.add_middleware(RedactResponseMiddleware)

    @app.get("/j")
    def j():
        return JSONResponse({"label": "db " + KEY, "n": 1})

    @app.get("/t")
    def t():
        return PlainTextResponse("diagram " + KEY)

    @app.get("/sse")
    def sse():
        def gen():
            yield ("data: " + KEY + "\n\n").encode()
            yield b"data: fine\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/zip")
    def z():
        return Response(b"PK-binary-" + KEY.encode(), media_type="application/zip")

    return TestClient(app, raise_server_exceptions=False)


def test_json_and_text_bodies_are_redacted_and_length_is_correct():
    c = _app()
    r = c.get("/j")
    assert KEY not in r.text and "[REDACTED:REAL_API_KEY]" in r.text and r.json()["n"] == 1
    assert int(r.headers["content-length"]) == len(r.content)
    assert KEY not in c.get("/t").text


def test_event_stream_chunks_are_redacted():
    r = _app().get("/sse")
    assert KEY not in r.text and "data: fine" in r.text


def test_binary_responses_pass_through_untouched():
    assert KEY.encode() in _app().get("/zip").content


def test_off_switch_passes_everything(monkeypatch):
    monkeypatch.setenv("TA_REDACT", "0")
    assert KEY in _app().get("/j").text


def test_fails_closed_when_redaction_cannot_run(monkeypatch):
    def boom(text):
        raise redact.RedactionError("rules unreadable")
    monkeypatch.setattr(redact, "redact_text", boom)
    r = _app().get("/j")
    assert r.status_code == 500 and KEY not in r.text
