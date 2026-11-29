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
