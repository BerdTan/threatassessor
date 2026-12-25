"""Failure paths found by the review of the Entry 341 to 343 changes (Entry 344)."""

import json
import time
from types import SimpleNamespace

import pytest

from agentic.llm_client import LLMClient
from chatbot.modules.agent_framework import CritiqueScore, failed_critique
from chatbot.modules.agents.critics.red_teamer_critic import RedTeamerCritic
from chatbot.modules.agents.orchestrators import moe_orchestrator as moe
from chatbot.modules.base_agent import BaseAgent


def _orchestrator():
    return moe.MoEOrchestrator.__new__(moe.MoEOrchestrator)


def _response(truncated, max_tokens=6000):
    return SimpleNamespace(content="{", truncated=truncated, max_tokens=max_tokens, tokens_used=10,
                           prompt_tokens=0, completion_tokens=0, cost_usd=0.0, latency_seconds=1.0)


class _Client:
    def __init__(self, *answers):
        self.answers, self.sent = list(answers), 0

    def generate(self, **kwargs):
        self.sent += 1
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _critic(*answers):
    critic = RedTeamerCritic.__new__(RedTeamerCritic)
    critic.role = "Critic"
    critic.llm_client = _Client(*answers)
    return critic


def test_a_retry_that_raises_keeps_the_cut_off_answer():
    critic = _critic(_response(True), RuntimeError("429"))
    result = critic._generate_complete(prompt="p", max_tokens=6000)
    assert result.truncated and result.calls == 2


def test_no_retry_when_it_cannot_finish_in_time(monkeypatch):
    critic = _critic(_response(True), _response(False, 12000))
    ticks = iter([0.0, 200.0, 200.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(BaseAgent, "deadline", 300.0)
    assert critic._generate_complete(prompt="p", max_tokens=6000).truncated
    assert critic.llm_client.sent == 1


def test_a_retry_counts_as_a_second_call():
    critic = _critic(_response(True), _response(False, 12000))
    assert critic._generate_complete(prompt="p", max_tokens=6000).calls == 2


def test_an_empty_cut_off_answer_is_returned_as_cut_off(monkeypatch):
    client = LLMClient()
    reply = SimpleNamespace(usage=None, choices=[SimpleNamespace(
        finish_reason="length", message=SimpleNamespace(content=None))])
    monkeypatch.setattr(client, "_call_litellm", lambda **kwargs: reply)
    result = client.generate(prompt="p", max_tokens=6000)
    assert result.truncated and result.content == ""


@pytest.mark.parametrize("extra", [{}, {"breakdown": {"coverage_gaps": [{"technique": "T1"}]}}])
def test_an_old_blank_review_with_model_free_fields_is_not_reused(tmp_path, extra):
    path = tmp_path / "06b_purple_team_critique.json"
    path.write_text(json.dumps({"role": "PurpleTeamer", "score": 50, "rating": "UNKNOWN", **extra}))
    assert _orchestrator()._load_saved_critique(path) is None


def test_a_failed_result_keeps_the_model_free_findings():
    critique = failed_critique("Blackhat")
    critique.breakdown["shared_nodes"] = {"DB": ["AP-1"]}
    assert _orchestrator()._failed_result("Blackhat", critique).breakdown["shared_nodes"]


def test_a_failed_critic_removes_the_earlier_result(tmp_path):
    path = tmp_path / "06c_blackhat_critique.json"
    path.write_text('{"score": 72}')
    _orchestrator()._save_validation(failed_critique("Blackhat"), path)
    assert not path.exists()


def test_a_failed_critic_is_not_an_input_to_the_next_one():
    good = CritiqueScore(role="r", score=10, max_score=100, rating="LOW", breakdown={}, gaps=[],
                         strengths=[], improvement_roadmap=[], reasoning="x")
    assert moe._usable(failed_critique("Red Team")) is None and moe._usable(good) is good


def test_the_summary_says_not_assessed_and_keeps_the_findings(tmp_path):
    from chatbot.modules import improvement_summary_generator as gen
    (tmp_path / "ground_truth.json").write_text(json.dumps({"blackhat_critique": {
        "score": None, "rating": "ERROR", "chained_exploit_findings": ["AP-1 into AP-2 via DB"]}}))
    (tmp_path / "07_orchestrator_report.json").write_text("{}")
    gen.generate_summary(str(tmp_path))
    text = "".join(p.read_text() for p in tmp_path.glob("*.md"))
    assert "not assessed" in text and "AP-1 into AP-2 via DB" in text and "Cross-chain score:** 0" not in text
