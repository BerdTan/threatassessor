"""no_think critics must actually turn Qwen thinking off (tester returned truncated JSON, score 0)."""
import inspect
from chatbot.modules import agent_framework as af


def test_no_think_passes_chat_template_flag_and_resolves_default_model():
    src = inspect.getsource(af.CriticAgent.critique)
    assert "enable_thinking" in src          # "/no_think" alone is ignored by the endpoint
    assert "PROVIDER_MODELS" in src          # model=None must still be recognised as Qwen
