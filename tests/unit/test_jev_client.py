"""
Unit tests — JevClient (chatbot/modules/jev_client.py).

All offline. No network calls.
"""
import os
from unittest.mock import MagicMock, patch

import pytest

from chatbot.modules.jev_client import JevClient, get_jev_client


@pytest.fixture(autouse=True)
def reset_circuit():
    """Reset class-level circuit state before every test."""
    JevClient.reset_circuit()
    yield
    JevClient.reset_circuit()


# ── is_enabled ────────────────────────────────────────────────────────────────

def test_is_enabled_false_when_no_api_key(monkeypatch):
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    monkeypatch.delenv("JEV_ENABLED", raising=False)
    assert JevClient.is_enabled() is False


def test_is_enabled_false_when_disabled_env(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "some-key")
    monkeypatch.setenv("JEV_ENABLED", "0")
    assert JevClient.is_enabled() is False


def test_is_enabled_false_when_disabled_false(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "some-key")
    monkeypatch.setenv("JEV_ENABLED", "false")
    assert JevClient.is_enabled() is False


def test_is_enabled_false_when_key_set_but_not_opted_in(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "some-key")
    monkeypatch.delenv("JEV_ENABLED", raising=False)
    assert JevClient.is_enabled() is False


def test_is_enabled_true_when_opted_in(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "some-key")
    monkeypatch.setenv("JEV_ENABLED", "1")
    assert JevClient.is_enabled() is True


# ── ask: disabled / fallback ──────────────────────────────────────────────────

def test_ask_returns_empty_when_disabled(monkeypatch):
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    client = JevClient(api_key="")
    result = client.ask({"x": 1}, {"q": {"type": "noul", "instructions": "test"}})
    assert result == {}


def test_ask_returns_answers_on_success(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "test-key")
    monkeypatch.setenv("JEV_ENABLED", "1")
    mock_resp = MagicMock()
    mock_resp.json.return_value = {"answers": {"is_ok": {"noul": 0.9}}}
    with patch("requests.post", return_value=mock_resp):
        client = JevClient(api_key="test-key")
        result = client.ask({"x": 1}, {"is_ok": {"type": "noul", "instructions": "test?"}})
    assert result == {"is_ok": {"noul": 0.9}}


# ── Circuit breaker ────────────────────────────────────────────────────────────

def test_circuit_breaker_opens_after_3_failures(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "test-key")
    monkeypatch.setenv("JEV_ENABLED", "1")
    client = JevClient(api_key="test-key")
    with patch("requests.post", side_effect=ConnectionError("timeout")):
        client.ask({}, {})
        client.ask({}, {})
        assert not JevClient._circuit_open
        client.ask({}, {})
        assert JevClient._circuit_open


def test_circuit_breaker_blocks_subsequent_calls(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "test-key")
    monkeypatch.setenv("JEV_ENABLED", "1")
    client = JevClient(api_key="test-key")
    with patch("requests.post", side_effect=ConnectionError("timeout")):
        for _ in range(3):
            client.ask({}, {})
    assert JevClient._circuit_open
    # After circuit opens, ask() should return {} without calling requests.post
    with patch("requests.post") as mock_post:
        result = client.ask({"x": 1}, {})
        mock_post.assert_not_called()
    assert result == {}


def test_reset_circuit_re_enables(monkeypatch):
    monkeypatch.setenv("JEV_API_KEY", "test-key")
    monkeypatch.setenv("JEV_ENABLED", "1")
    client = JevClient(api_key="test-key")
    with patch("requests.post", side_effect=ConnectionError("timeout")):
        for _ in range(3):
            client.ask({}, {})
    assert JevClient._circuit_open
    JevClient.reset_circuit()
    assert not JevClient._circuit_open
    assert JevClient._consecutive_failures == 0


# ── Singleton ─────────────────────────────────────────────────────────────────

def test_get_jev_client_returns_same_instance():
    import chatbot.modules.jev_client as mod
    mod._DEFAULT_CLIENT = None  # reset singleton
    c1 = get_jev_client()
    c2 = get_jev_client()
    assert c1 is c2
    mod._DEFAULT_CLIENT = None  # cleanup


# ── per-use switches (Entry 373) ──────────────────────────────────────────────

def _opt_in(monkeypatch):
    from chatbot.modules.jev_client import JEV_USES
    monkeypatch.setenv("JEV_ENABLED", "1")
    monkeypatch.setenv("JEV_API_KEY", "placeholder")
    for use in JEV_USES:
        monkeypatch.delenv(f"JEV_{use}", raising=False)
        monkeypatch.delenv(f"JEV_{use}_THRESHOLD", raising=False)
    JevClient.reset_circuit()


def test_master_off_beats_a_use_switched_on(monkeypatch):
    _opt_in(monkeypatch)
    monkeypatch.setenv("JEV_ENABLED", "0")
    monkeypatch.setenv("JEV_TECHNIQUE_FILTER", "1")
    assert JevClient.is_enabled("TECHNIQUE_FILTER") is False


def test_one_use_switched_off_leaves_the_others(monkeypatch):
    _opt_in(monkeypatch)
    monkeypatch.setenv("JEV_ROUTING", "0")
    assert JevClient.is_enabled("ROUTING") is False
    assert JevClient.is_enabled("MCP_GATE") is True
    assert JevClient.is_enabled("TECHNIQUE_FILTER") is False


def test_unreadable_switch_keeps_the_default(monkeypatch):
    _opt_in(monkeypatch)
    monkeypatch.setenv("JEV_MCP_GATE", "flase")
    assert JevClient.is_enabled("MCP_GATE") is True


def test_threshold_override_and_bad_value(monkeypatch):
    from chatbot.modules.jev_client import jev_threshold
    _opt_in(monkeypatch)
    monkeypatch.setenv("JEV_MCP_GATE_THRESHOLD", "0.4")
    assert jev_threshold("MCP_GATE") == 0.4
    for bad in ("high", "7", "nan"):
        monkeypatch.setenv("JEV_MCP_GATE_THRESHOLD", bad)
        assert jev_threshold("MCP_GATE") == 0.10


def test_env_example_lists_every_use():
    from pathlib import Path
    from chatbot.modules.jev_client import JEV_USES
    text = (Path(__file__).resolve().parents[2] / ".env.example").read_text()
    assert [u for u in JEV_USES if f"# JEV_{u}=" not in text] == []
