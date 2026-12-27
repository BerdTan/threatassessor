"""A model that answers in place of the one asked for is named, not silent (Entry 350)."""
from types import SimpleNamespace

from agentic.llm_client import LLMClient, LLMProvider
from chatbot.modules.review_coverage import mark_substitution, recovery_line, review_coverage


def _reply(text):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text), finish_reason="stop")],
                           usage=None)


def _client(monkeypatch, fail_primary):
    # Placeholders: the call is stubbed, and the test must not depend on anyone's .env.
    monkeypatch.setenv("HETZNER_API_KEY", "placeholder")
    monkeypatch.setenv("OPENROUTER_API_KEY", "placeholder")
    client = LLMClient(primary_provider=LLMProvider.HETZNER)
    client.fallback_providers = [LLMProvider.OPENROUTER]

    def call(messages, model, config, temperature, max_tokens, **kw):
        if fail_primary and model == "openai/asked-model":
            raise RuntimeError("litellm.AuthenticationError: AuthenticationError: OpenAIException - key sk-secret")
        return _reply("OK")

    monkeypatch.setattr(client, "_call_litellm", call)
    return client


def test_a_fallback_answer_says_what_was_asked_and_why(monkeypatch):
    response = _client(monkeypatch, True).generate(prompt="p", model="openai/asked-model", max_tokens=50)
    assert response.requested_model == "openai/asked-model"
    assert response.fallback_reason == "AuthenticationError"


def test_the_asked_model_answering_leaves_no_mark(monkeypatch):
    response = _client(monkeypatch, False).generate(prompt="p", model="openai/asked-model", max_tokens=50)
    assert (response.requested_model, response.fallback_reason) == ("", "")


def test_the_mark_reaches_the_report_line():
    score = SimpleNamespace(recovered_by="", first_failure="")
    mark_substitution(score, SimpleNamespace(model="free-model", requested_model="paid-model",
                                             fallback_reason="AuthenticationError"))
    line = recovery_line(review_coverage({"tester": {"validation_status": "PASS",
                                                     "recovered_by": score.recovered_by,
                                                     "first_failure": score.first_failure}}))
    assert "free-model" in line and "paid-model" in line and "AuthenticationError" in line


def test_a_missing_or_mock_response_marks_nothing():
    for response in (None, SimpleNamespace()):
        score = SimpleNamespace(recovered_by="", first_failure="")
        mark_substitution(score, response)
        assert score.recovered_by == ""
