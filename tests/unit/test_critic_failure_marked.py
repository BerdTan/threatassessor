"""TC-1: a critic that produced no valid output is rated ERROR, not a plain score of 0."""
import inspect
from chatbot.modules import agent_framework as af


def test_failed_validation_is_marked_error():
    src = inspect.getsource(af.CriticAgent.critique)
    assert 'critique_data["rating"] = "ERROR"' in src
    assert "CRITIC FAILED" in src


def test_nemotron_gets_a_larger_budget():
    src = inspect.getsource(af.CriticAgent.critique)
    assert '"nemotron" in _model_lower' in src and "16000" in src


def _agent(role="tester"):
    a = af.CriticAgent.__new__(af.CriticAgent)
    a.role = role
    return a


def test_other_nemotrons_fall_back_to_super_vl(monkeypatch):
    monkeypatch.delenv("AGENT_MODEL_TESTER_FALLBACK", raising=False)
    for model in ("openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
                  "openrouter/nvidia/nemotron-3.5-lightning:free"):
        assert "super-vl" in _agent()._fallback_model(model)


def test_super_vl_and_non_nemotron_have_no_default_fallback(monkeypatch):
    monkeypatch.delenv("AGENT_MODEL_TESTER_FALLBACK", raising=False)
    assert _agent()._fallback_model("openrouter/nvidia/nemotron-3.5-super-vl:free") is None
    assert _agent()._fallback_model("openai/qwen/qwen3.6-35b") is None


def test_env_fallback_overrides(monkeypatch):
    monkeypatch.setenv("AGENT_MODEL_TESTER_FALLBACK", "gemini/gemini-3.6-flash")
    assert _agent()._fallback_model("openai/qwen/qwen3.6-35b") == "gemini/gemini-3.6-flash"
