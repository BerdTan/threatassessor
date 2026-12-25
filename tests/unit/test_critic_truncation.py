"""A cut-off or unreadable critic answer must count as a failed critic, not as a verdict (Entry 341)."""

from types import SimpleNamespace

import pytest

from agentic.llm_client import _output_floor, _was_truncated
from chatbot.modules.agents.critics.blackhat_critic import BlackhatCritic
from chatbot.modules.agents.critics.purple_teamer_critic import PurpleTeamerCritic
from chatbot.modules.agents.critics.red_teamer_critic import RedTeamerCritic
from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator

PARSERS = [RedTeamerCritic, PurpleTeamerCritic, BlackhatCritic]


def _response(content, truncated=False, max_tokens=6000, tokens=10):
    return SimpleNamespace(content=content, truncated=truncated, max_tokens=max_tokens, tokens_used=tokens,
                           prompt_tokens=0, completion_tokens=0, cost_usd=0.0, latency_seconds=1.0)


def _bare(cls):
    critic = cls.__new__(cls)   # parsing needs no model client
    critic.role = "Critic"
    return critic


@pytest.mark.parametrize("cls", PARSERS)
@pytest.mark.parametrize("response", [
    _response('{"score": 71, "reasoning": "cut'),
    _response('```json\n{"score": 71}\n```', truncated=True),
    _response('{"detail": {"score": 3}', truncated=True),
    _response('{"reasoning": "no score given"}'),
    _response("I cannot help with that."),
])
def test_an_unusable_answer_fails_the_critic(cls, response):
    result = _bare(cls)._parse_response_wrapper(response)
    assert (result.rating, result.score, result.gaps) == ("ERROR", 0, [])


@pytest.mark.parametrize("cls", PARSERS)
def test_a_complete_answer_is_still_read(cls):
    result = _bare(cls)._parse_response_wrapper(_response('{"score": 71, "rating": "HIGH"}'))
    assert (result.rating, result.score) == ("HIGH", 71)


class _Client:
    def __init__(self, *answers):
        self.answers, self.budgets = list(answers), []

    def generate(self, **kwargs):
        self.budgets.append(kwargs["max_tokens"])
        return self.answers.pop(0)


def test_a_cut_off_answer_is_retried_once_with_double_the_budget():
    critic = _bare(RedTeamerCritic)
    critic.llm_client = _Client(_response("{", True, 6000, 100), _response("{}", False, 12000, 50))
    result = critic._generate_complete(prompt="p", max_tokens=6000)
    assert critic.llm_client.budgets == [6000, 12000] and result.tokens_used == 150


def test_a_complete_answer_costs_one_call():
    critic = _bare(RedTeamerCritic)
    critic.llm_client = _Client(_response("{}"))
    critic._generate_complete(prompt="p", max_tokens=6000)
    assert critic.llm_client.budgets == [6000]


def test_the_retry_doubles_what_was_really_sent():
    critic = _bare(RedTeamerCritic)
    critic.llm_client = _Client(_response("{", True, 16000), _response("{}", False, 32000))
    critic._generate_complete(prompt="p", max_tokens=6000)
    assert critic.llm_client.budgets == [6000, 32000]


def test_truncation_is_read_from_the_finish_reason():
    reply = lambda reason: SimpleNamespace(choices=[SimpleNamespace(finish_reason=reason)])
    assert _was_truncated(reply("length")) and not _was_truncated(reply("stop"))


def test_qwen4_has_a_larger_floor_and_an_unlisted_model_has_none():
    assert _output_floor("openai/Qwen/Qwen4-35B-A3B") == 16000
    assert _output_floor("some/other-model") == 0


@pytest.mark.parametrize("saved,reused", [
    ('{"role": "Red Teamer", "score": "50", "rating": "UNKNOWN"}', False),
    ('{"role": "Red Teamer", "score": 0, "rating": "ERROR"}', False),
    ('{"role": "Red Teamer", "score": 60, "rating": "UNKNOWN", "gaps": [{"description": "x"}]}', True),
])
def test_a_saved_blank_review_is_not_reused(tmp_path, saved, reused):
    path = tmp_path / "06_red_team_critique.json"
    path.write_text(saved)
    orchestrator = MoEOrchestrator.__new__(MoEOrchestrator)
    assert (orchestrator._load_saved_critique(path) is not None) is reused
