"""
Tests for _mcp_behavioral_gate and _mcp_jev_gate in mcp_server/server.py.

_mcp_behavioral_gate: Layer 1 — session behavioral signals (probe_pattern,
  path_enum_velocity, caller_fingerprint_drift). Not semantic; not gameable.

_mcp_jev_gate: Layer 2 — Jev noul semantic consistency check. Catches
  confused agents; behavioral gate catches adversarial ones.

The mcp package is not installed in the test environment, so server.py is
imported with a lightweight stub for mcp.server.fastmcp.
"""
from chatbot.modules.jev_client import jev_threshold
import sys
import types
import os
import pytest
from unittest.mock import MagicMock, patch


# ---------------------------------------------------------------------------
# Bootstrap: stub the mcp package so server.py can be imported
# ---------------------------------------------------------------------------

def _stub_mcp():
    if "mcp" in sys.modules and hasattr(sys.modules["mcp"], "_stubbed"):
        return  # already done

    mcp_stub = types.ModuleType("mcp")
    mcp_stub._stubbed = True
    server_stub = types.ModuleType("mcp.server")
    fastmcp_stub = types.ModuleType("mcp.server.fastmcp")

    class FakeFastMCP:
        def __init__(self, **k):
            pass
        def tool(self):
            return lambda f: f

    fastmcp_stub.FastMCP = FakeFastMCP
    sys.modules["mcp"] = mcp_stub
    sys.modules["mcp.server"] = server_stub
    sys.modules["mcp.server.fastmcp"] = fastmcp_stub

    # stub mcp_server sub-modules to avoid circular import noise
    jc = types.ModuleType("mcp_server.job_client")
    al_mod = types.ModuleType("mcp_server.access_logger")

    class FakeLog:
        def record_tool_call(self, *a, **k):
            pass
        def get_signals(self):
            return {}

    al_mod.get_access_logger = lambda: FakeLog()
    sys.modules["mcp_server.job_client"] = jc
    sys.modules["mcp_server.access_logger"] = al_mod


_stub_mcp()

from mcp_server import server  # noqa: E402

# Un-pollute: the stubs were only needed to import server. Leaving them in
# sys.modules made every later `import mcp_server.access_logger` in the same
# pytest session resolve to an empty module (found in Entry 264 step 5).
import mcp_server as _pkg  # noqa: E402
for _n in ("job_client", "access_logger"):
    _full = f"mcp_server.{_n}"
    if getattr(sys.modules.get(_full), "__file__", None) is None:
        sys.modules.pop(_full, None)
        if hasattr(_pkg, _n):
            delattr(_pkg, _n)

# Import the behavioral gate too
_mcp_behavioral_gate = server._mcp_behavioral_gate


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def reset_jev_circuit():
    """Ensure JevClient circuit breaker is reset before each test."""
    try:
        from chatbot.modules.jev_client import JevClient
        JevClient.reset_circuit()
    except Exception:
        pass
    yield


# ---------------------------------------------------------------------------
# _mcp_behavioral_gate
# ---------------------------------------------------------------------------

def test_behavioral_gate_allows_read_tier():
    assert _mcp_behavioral_gate("list_architectures") is None


def test_behavioral_gate_allows_clean_session():
    with patch.object(server._access_log, "get_signals", return_value={}):
        assert _mcp_behavioral_gate("analyze_architecture") is None


def test_behavioral_gate_denies_on_probe_pattern():
    sigs = {"probe_pattern": True, "probe_pattern_arch": "target_arch"}
    with patch.object(server._access_log, "get_signals", return_value=sigs):
        result = _mcp_behavioral_gate("analyze_architecture")
    assert result is not None
    assert "probe_pattern" in result
    assert "analyze_architecture" in result


def test_behavioral_gate_denies_on_path_enum_velocity():
    sigs = {"path_enum_velocity": True, "path_enum_rate": 15.0}
    with patch.object(server._access_log, "get_signals", return_value=sigs):
        result = _mcp_behavioral_gate("export_assessment")
    assert result is not None
    assert "path_enum_velocity" in result


def test_behavioral_gate_denies_on_fingerprint_drift():
    sigs = {"caller_fingerprint_drift": True}
    with patch.object(server._access_log, "get_signals", return_value=sigs):
        result = _mcp_behavioral_gate("run_taclaw")
    assert result is not None
    assert "fingerprint_drift" in result


def test_behavioral_gate_fails_open_on_exception():
    with patch.object(server._access_log, "get_signals", side_effect=RuntimeError("down")):
        assert _mcp_behavioral_gate("analyze_architecture") is None


def test_behavioral_gate_denies_all_high_risk_tools_on_probe():
    sigs = {"probe_pattern": True, "probe_pattern_arch": "x"}
    with patch.object(server._access_log, "get_signals", return_value=sigs):
        for tool in server._HIGH_RISK_TOOLS:
            assert _mcp_behavioral_gate(tool) is not None, f"Expected deny for {tool}"


# ---------------------------------------------------------------------------
# _HIGH_RISK_TOOLS coverage
# ---------------------------------------------------------------------------

def test_high_risk_tools_contains_expected():
    expected = {
        "analyze_architecture", "run_expert_review", "export_assessment",
        "record_brain_feedback", "generate_synthetic_architectures", "run_taclaw",
    }
    assert expected == server._HIGH_RISK_TOOLS


def test_high_risk_tools_excludes_read_tier():
    read_tools = {"list_architectures", "get_threat_briefing", "get_tatb_scores",
                  "lookup_mitre_technique", "query_ta_brain", "get_ciso_brief"}
    assert not (read_tools & server._HIGH_RISK_TOOLS)


def test_threshold_is_conservative():
    assert jev_threshold("MCP_GATE") <= 0.15


# ---------------------------------------------------------------------------
# Gate: fail-open behaviour
# ---------------------------------------------------------------------------

def test_gate_allows_when_jev_disabled():
    with patch.dict(os.environ, {"JEV_ENABLED": "0"}):
        result = server._mcp_jev_gate("analyze_architecture", "test_arch", "ssp=low")
    assert result is None


def test_gate_allows_when_no_api_key():
    env = {k: v for k, v in os.environ.items() if k != "JEV_API_KEY"}
    env.pop("JEV_API_KEY", None)
    with patch.dict(os.environ, env, clear=True):
        result = server._mcp_jev_gate("run_taclaw", "my_repo", "type=directory")
    assert result is None


def test_gate_allows_read_tier_tools():
    result = server._mcp_jev_gate("list_architectures", "", "")
    assert result is None


def test_gate_allows_when_jev_returns_empty():
    mock_jev = MagicMock()
    mock_jev.is_enabled.return_value = True
    mock_jev.ask.return_value = {}   # empty → default 1.0 → allow
    with patch("chatbot.modules.jev_client.get_jev_client", return_value=mock_jev):
        result = server._mcp_jev_gate("analyze_architecture", "arch", "ctx")
    assert result is None


def test_gate_allows_when_jev_raises():
    mock_jev = MagicMock()
    mock_jev.is_enabled.return_value = True
    mock_jev.ask.side_effect = RuntimeError("network error")
    with patch("chatbot.modules.jev_client.get_jev_client", return_value=mock_jev):
        result = server._mcp_jev_gate("export_assessment", "arch", "save=True")
    assert result is None


# ---------------------------------------------------------------------------
# Gate: deny behaviour
# ---------------------------------------------------------------------------

def test_gate_denies_when_noul_below_threshold():
    mock_jev = MagicMock()
    mock_jev.is_enabled.return_value = True
    mock_jev.ask.return_value = {"invocation_authorized": {"noul": 0.05}}
    with patch("chatbot.modules.jev_client.get_jev_client", return_value=mock_jev):
        result = server._mcp_jev_gate("run_expert_review", "arch", "mode=parallel")
    assert result is not None
    assert "consistency gate" in result
    assert "run_expert_review" in result
    assert "0.05" in result or "0.050" in result


def test_gate_allows_when_noul_at_threshold():
    mock_jev = MagicMock()
    mock_jev.is_enabled.return_value = True
    mock_jev.ask.return_value = {"invocation_authorized": {"noul": jev_threshold("MCP_GATE")}}
    with patch("chatbot.modules.jev_client.get_jev_client", return_value=mock_jev):
        result = server._mcp_jev_gate("run_taclaw", "arch", "ctx")
    assert result is None  # < threshold → deny; == threshold → allow


def test_gate_denies_all_high_risk_tools_on_low_noul():
    mock_jev = MagicMock()
    mock_jev.is_enabled.return_value = True
    mock_jev.ask.return_value = {"invocation_authorized": {"noul": 0.01}}
    with patch("chatbot.modules.jev_client.get_jev_client", return_value=mock_jev):
        for tool in server._HIGH_RISK_TOOLS:
            result = server._mcp_jev_gate(tool, "arch", "ctx")
            assert result is not None, f"Expected deny for {tool}"


# ---------------------------------------------------------------------------
# Gate: state payload reaches Jev
# ---------------------------------------------------------------------------

def test_gate_passes_tool_name_in_state():
    mock_jev = MagicMock()
    mock_jev.is_enabled.return_value = True
    mock_jev.ask.return_value = {}
    with patch("chatbot.modules.jev_client.get_jev_client", return_value=mock_jev):
        server._mcp_jev_gate("export_assessment", "my_arch", "save=True")
    call_kwargs = mock_jev.ask.call_args
    state = call_kwargs[1]["state"] if call_kwargs[1] else call_kwargs[0][0]
    assert state["tool_name"] == "export_assessment"
    assert state["arch_name"] == "my_arch"
