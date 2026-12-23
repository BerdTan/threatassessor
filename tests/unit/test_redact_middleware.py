import asyncio
import io
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.testclient import TestClient

from agentic import redact
from chatbot.api import redact_middleware as mw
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


def _file_app(tmp_path):
    body = "diagram label " + KEY + " end\n"
    path = tmp_path / "report.md"
    path.write_text(body)
    app = FastAPI()
    app.add_middleware(RedactResponseMiddleware)

    @app.get("/f")
    def f():
        return FileResponse(path, media_type="text/markdown")

    return TestClient(app, raise_server_exceptions=False), body


def test_range_request_cannot_read_a_file_around_redaction(tmp_path):
    c, body = _file_app(tmp_path)
    mid = body.index(KEY) + len(KEY) // 2
    for header in (f"bytes=0-{mid - 1}", f"bytes={mid}-", f"bytes=0-{mid - 1},{mid}-"):
        r = c.get("/f", headers={"Range": header})
        assert r.status_code == 200, header
        assert "[REDACTED:REAL_API_KEY]" in r.text and KEY[: len(KEY) // 2] not in r.text, header
        assert "accept-ranges" not in r.headers


def test_oversized_body_in_chunks_is_withheld_without_crashing(monkeypatch):
    monkeypatch.setattr(mw, "MAX_BODY", 10)
    sent = []

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        for i in range(3):  # driven directly: the test client stops listening after the 500 and would hide a crash
            await send({"type": "http.response.body", "body": b"x" * 20, "more_body": i < 2})

    async def send(message):
        sent.append(message)

    asyncio.run(RedactResponseMiddleware(inner)({"type": "http", "headers": []}, None, send))
    assert [m.get("status") for m in sent] == [500, None] and b"x" * 20 not in sent[1]["body"]


def test_off_switch_passes_everything(monkeypatch):
    monkeypatch.setenv("TA_REDACT", "0")
    assert KEY in _app().get("/j").text


def test_fails_closed_when_redaction_cannot_run(monkeypatch):
    def boom(text):
        raise redact.RedactionError("rules unreadable")
    monkeypatch.setattr(redact, "redact_text", boom)
    r = _app().get("/j")
    assert r.status_code == 500 and KEY not in r.text
