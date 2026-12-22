import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from agentic import redact

KEY = "canary0123456789abcdef0123456789ab"


def test_report_zip_members_are_redacted(tmp_path, monkeypatch):
    # route probe 2026-12-21: the zip is compressed, so a body scan sees nothing; the members must be cleaned before zipping
    monkeypatch.delenv("TA_REDACT", raising=False)
    monkeypatch.setenv("API_KEY", "k")
    env = tmp_path / ".env"
    env.write_text(f"REAL_API_KEY={KEY}\n")
    redact.configure(env_files=[env])
    rep = tmp_path / "report" / "arch1"
    rep.mkdir(parents=True)
    (rep / "before.mmd").write_text("graph LR\n  A[db " + KEY + "] --> B\n")
    (rep / "ground_truth.json").write_text('{"label": "db ' + KEY + '"}')
    from chatbot.api.app import create_app
    from chatbot.config import get_settings
    app = create_app()
    get_settings().system.report_dir = str(tmp_path / "report")
    try:
        r = TestClient(app).get("/api/v1/reports/arch1/download", headers={"TM-API-KEY": "k"})
        assert r.status_code == 200
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            blob = b"".join(zf.read(n) for n in zf.namelist())
        assert KEY.encode() not in blob and b"[REDACTED:REAL_API_KEY]" in blob
    finally:
        redact.configure(env_files=None)
        get_settings().system.report_dir = "report"
