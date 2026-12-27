"""The dashboard must get the same integrity verdict as the CLI and the export."""
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from chatbot.api.routes import reports

GT = {"metadata": {"parsed_nodes": {"Web": "Web Server", "DB": "Database"},
                   "parsed_edges": [{"source": "Web", "target": "DB"}]},
      "expected_attack_paths": [{"id": "AP-1", "path": ["Web", "DB"], "techniques": ["T9999"]}],
      "control_recommendations": []}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(reports, "get_report_dir", lambda: tmp_path)
    for name, text in (("planted", json.dumps(GT)), ("broken", json.dumps(GT))):
        (tmp_path / name).mkdir()
        (tmp_path / name / "ground_truth.json").write_text(text)
    (tmp_path / "broken" / "08_scrum_master.json").write_text("{not json")
    app = FastAPI()
    app.include_router(reports.router)
    return TestClient(app)


def test_single_report_verdict(client):
    body = client.get("/api/v1/reports/planted/integrity").json()
    assert body["verdict"] == "reject"
    assert any("T9999" in r for r in body["reject"])
    assert "whether threats are missing (no answer key for this diagram)" in body["not_checked"]


def test_unreadable_file_is_not_checked_never_clean(client):
    assert client.get("/api/v1/reports/broken/integrity").json()["verdict"] == "not checked"


def test_no_analysis_is_404(client):
    assert client.get("/api/v1/reports/nothing/integrity").status_code == 404


def test_corpus_rows_carry_the_verdict(client):
    rows = {r["name"]: r for r in client.get("/api/v1/tatb-corpus").json()["architectures"]}
    assert rows["planted"]["integrity"]["verdict"] == "reject"
