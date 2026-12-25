"""The reviewers are told which components no attack path reaches, instead of having to notice (Entry 342)."""

import json
from pathlib import Path

from chatbot.modules.artifact_extractor import ArtifactExtractor, unpathed_note
from chatbot.modules.agents.critics.architect_critic import EnhancedArchitectCritic
from chatbot.modules.agents.critics.red_teamer_critic import RedTeamerCritic


def _gt(path):
    nodes = {n: {"label": label} for n, label in (("Internet", "Internet"), ("App1", "Web App 1"), ("VPN", "VPN Gateway"))}
    return {"expected_attack_paths": [{"id": "AP-1", "path": path, "techniques": []}],
            "metadata": {"parsed_nodes": nodes}}


def test_the_missing_components_are_named():
    note = unpathed_note(ArtifactExtractor._extract_attack_paths(_gt(["Internet", "App1"])))
    assert "(1): VPN (VPN Gateway)" in note


def test_nothing_is_said_when_every_component_is_on_a_path():
    assert unpathed_note(ArtifactExtractor._extract_attack_paths(_gt(["Internet", "VPN", "App1"]))) == ""


def test_the_red_team_prompt_carries_the_note_inside_the_data_fence():
    gt = _gt(["Internet", "App1"])
    artifacts = type("A", (), {"tier1_critical": {"artifact_1_attack_paths": ArtifactExtractor._extract_attack_paths(gt)},
                               "indexes": {}})()
    critic = RedTeamerCritic.__new__(RedTeamerCritic)
    critic.prompt_template = "{deployed_controls}{attack_paths}{tester_validation}"
    prompt = critic._build_prompt(artifacts, gt, None)
    start = prompt.index("source=attack_paths")
    assert "VPN (VPN Gateway)" in prompt[start:]
