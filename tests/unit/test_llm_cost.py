"""RT-8 step 1 (Entry 327): real cost per call, unknown price is never recorded as free."""
from agentic.llm_client import LLMResponse, _model_cost, _norm_model


def test_free_suffix_is_free_and_known():
    assert _model_cost("openrouter/nvidia/nemotron-3-ultra-550b-a55b:free", 5000, 9000) == (0.0, True)


def test_priced_model_cost_arithmetic():
    usd, known = _model_cost("gemini/gemini-3.6-flash", 1_000_000, 1_000_000)
    assert known and abs(usd - (0.75 + 3.75)) < 1e-9


def test_unpriced_model_is_unknown_not_free():
    usd, known = _model_cost("openai/Qwen/Qwen4-35B-A3B", 1000, 1000)
    assert (usd, known) == (0.0, False)


def test_unlisted_model_is_unknown():
    assert _model_cost("some/new-model", 10, 10) == (0.0, False)


def test_prefixes_are_stripped_and_case_folded():
    assert _norm_model("openai/Qwen/Qwen4-35B-A3B") == "qwen/qwen4-35b-a3b"
    assert _norm_model("anthropic/claude-sonnet-5-5") == "claude-sonnet-5-5"


def test_response_has_reasoning_and_cost_known_fields():
    r = LLMResponse(content="x", provider=None, model="m", tokens_used=1, cost_usd=0.0, latency_seconds=0.1)
    assert r.reasoning_tokens == 0 and r.cost_known is False
