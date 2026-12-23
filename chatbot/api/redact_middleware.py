"""Redaction of live secrets from API response bodies (LG-5, Entry 330).

The route probe (scripts/leakguard/routes_probe.py) found three read routes that served a secret typed into a diagram label
back verbatim: the original diagram, any report file, and the perspective scenarios. Rather than patch each route, every
non-binary response passes through agentic.redact on its way out, so a route added later is covered too.

  json, text, html, markdown  buffered (up to MAX_BODY bytes), redacted, Content-Length corrected
  text/event-stream           redacted chunk by chunk; a secret split across two chunks is NOT caught (stated limit)
  anything else (zip, image)  passed through untouched (the zip route redacts its members itself)
Range / If-Range are dropped from every request, so a file is always sent whole: a byte range comes back as
multipart/byteranges (not redacted) or cuts a secret in two. No resumable downloads while redaction is on.
Fails closed: if redaction cannot run, the caller gets a 500 and no body. TA_REDACT=0 turns it off.
"""
from __future__ import annotations

import logging

from agentic import redact

logger = logging.getLogger(__name__)

MAX_BODY = 32 * 1024 * 1024
_TEXT = (b"application/json", b"text/", b"application/x-ndjson", b"application/xml")


def _kind(headers) -> str:
    ct = b""
    for k, v in headers:
        if k.lower() == b"content-type":
            ct = v.lower()
    if ct.startswith(b"text/event-stream"):
        return "stream"
    if any(ct.startswith(t) for t in _TEXT):
        return "text"
    return "other"


def _clean(raw: bytes) -> bytes:
    text, labels = redact.redact_text(raw.decode("utf-8", "replace"))
    if labels:
        logger.warning("response: %d secret value(s) redacted (%s)", len(labels), ", ".join(sorted(set(labels))))
    return text.encode("utf-8")


class RedactResponseMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not redact.enabled():
            return await self.app(scope, receive, send)
        # FileResponse reads these from the scope: no partial bodies, and no "send this path yourself" shortcut.
        scope = {**scope, "headers": [(k, v) for k, v in scope.get("headers", [])
                                      if k.lower() not in (b"range", b"if-range")]}
        scope["extensions"] = {k: v for k, v in (scope.get("extensions") or {}).items()
                               if k not in ("http.response.pathsend", "http.response.zerocopysend")}
        state = {"kind": "other", "start": None, "chunks": [], "size": 0, "passthrough": False}

        async def fail(status_msg: bytes = b'{"detail":"response withheld: redaction unavailable"}'):
            await send({"type": "http.response.start", "status": 500,
                        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(status_msg)).encode())]})
            await send({"type": "http.response.body", "body": status_msg})

        async def wrapped(message):
            if message["type"] == "http.response.start":
                state["kind"] = _kind(message.get("headers", []))
                if state["kind"] == "other":
                    state["passthrough"] = True
                    return await send(message)
                message = {**message, "headers": [(k, v) for k, v in message.get("headers", [])
                                                  if k.lower() != b"accept-ranges"]}
                state["start"] = message
                if state["kind"] == "stream":
                    h = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"content-length"]
                    return await send({**message, "headers": h})
                return
            if message["type"] == "http.response.body":
                if state["passthrough"]:
                    return await send(message)
                body = message.get("body", b"")
                if state["kind"] == "stream":
                    try:
                        body = _clean(body) if body else body
                    except Exception:
                        logger.error("response redaction failed; stream chunk withheld", exc_info=True)
                        body = b""
                    return await send({**message, "body": body})
                if state["chunks"] is None:  # already answered 500: drop the rest
                    return
                state["chunks"].append(body)
                state["size"] += len(body)
                if state["size"] > MAX_BODY:
                    logger.error("response over %d bytes: withheld (cannot redact)", MAX_BODY)
                    state["chunks"] = None
                    return await fail()
                if message.get("more_body"):
                    return
                try:
                    clean = _clean(b"".join(state["chunks"]))
                except Exception:
                    logger.error("response redaction failed; response withheld", exc_info=True)
                    return await fail()
                start = state["start"]
                h = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
                h.append((b"content-length", str(len(clean)).encode()))
                await send({**start, "headers": h})
                await send({"type": "http.response.body", "body": clean})
                return

        await self.app(scope, receive, wrapped)
