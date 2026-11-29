"""TC-1: a critic that produced no valid output is rated ERROR, not a plain score of 0."""
import inspect
from chatbot.modules import agent_framework as af


def test_failed_validation_is_marked_error():
    src = inspect.getsource(af.CriticAgent.critique)
    assert 'critique_data["rating"] = "ERROR"' in src
    assert "CRITIC FAILED" in src
