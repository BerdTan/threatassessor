"""PS-1: every critic that puts diagram-derived text in a prompt fences it with as_data."""
import inspect
import pytest
from chatbot.modules.agents.critics import (
    architect_critic, purple_teamer_critic, red_teamer_critic, blackhat_critic,
    tester_critic, scrum_master_critic,
)

MODS = [architect_critic, purple_teamer_critic, red_teamer_critic, blackhat_critic,
        tester_critic, scrum_master_critic]


@pytest.mark.parametrize("mod", MODS, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_critic_module_imports_and_uses_fence(mod):
    src = inspect.getsource(mod)
    assert "from chatbot.modules.prompt_safety import as_data" in src
    assert src.count("as_data(") >= 2


def test_red_team_fences_paths_and_controls():
    src = inspect.getsource(red_teamer_critic)
    assert "as_data(paths_text, 'attack_paths')" in src and "as_data(controls_text" in src


def test_blackhat_fences_chain_summaries():
    src = inspect.getsource(blackhat_critic)
    for lbl in ("'attack_paths'", "'shared_nodes'", "'sequential_chains'", "'pivot_chains'"):
        assert lbl in src
