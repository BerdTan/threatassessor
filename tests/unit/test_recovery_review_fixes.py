"""Entry 347: faults found in the review of PR #3. No model calls."""
import types

import pytest

from chatbot.modules.review_coverage import has_key


def test_backup_without_a_key_is_not_usable(monkeypatch):
    monkeypatch.setenv("HETZNER_API_KEY", "")   # empty, not unset: .env loading would restore it
    assert not has_key("openai/Qwen/Qwen4-35B-A3B")
    monkeypatch.setenv("HETZNER_API_KEY", "x")
    assert has_key("openai/Qwen/Qwen4-35B-A3B")


def test_keyless_foreign_provider_is_never_called_with_another_key(monkeypatch):
    import litellm
    from agentic import llm_client as lc

    monkeypatch.setenv("OPENROUTER_API_KEY", "other-providers-key")
    monkeypatch.setenv("HETZNER_API_KEY", "")   # empty, not unset: .env loading would restore it
    client = lc.LLMClient()
    client.primary_provider = lc.LLMProvider.OPENROUTER
    monkeypatch.setattr(litellm, "api_key", "other-providers-key")
    monkeypatch.setattr(litellm, "completion", lambda **k: pytest.fail("called without its own key"))
    with pytest.raises(Exception, match="HETZNER_API_KEY"):
        client.generate("p", model="openai/Qwen/Qwen4-35B-A3B")


def test_failed_critic_score_is_not_given_to_synthesis():
    from chatbot.modules.agents.orchestrators.moe_orchestrator import _score_text

    assert "not assessed" in _score_text(types.SimpleNamespace(validation_status="ERROR", original_score=0))
    assert _score_text(types.SimpleNamespace(validation_status="PASS", original_score=70)) == "70/100"


def test_failed_tester_is_not_rescored():
    from chatbot.modules.agent_framework import failed_critique
    from chatbot.modules.agents.critics.tester_critic import TesterCritic

    score = failed_critique("tester", "no breakdown")
    score.gaps = [{"description": "MFA claims M1032 mitigates T1485"}]
    assert TesterCritic._validate_gaps(None, score, None).rating == "ERROR"


def test_export_confidence_is_a_number_or_null():
    from chatbot.modules.ta_exporter import _build_moe_consensus

    ok = {"architect": {"validation_status": "PASS", "confidence_adjustment": -0.1}}
    out = _build_moe_consensus({"confidence": {"base": 0.99, "final": 0.89}, "expert_validations": ok})
    assert out["confidence"] == 0.89
    assert out["critics"]["architect"]["confidence_adjustment"] == -0.1
    failed = {"tester": {"validation_status": "ERROR"}}
    assert _build_moe_consensus({"confidence": {"final": 0.99}, "expert_validations": failed})["confidence"] is None
