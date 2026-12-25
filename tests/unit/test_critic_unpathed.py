"""The reviewers are told which components no attack path reaches, instead of having to notice (Entry 342)."""

from chatbot.modules.prompt_safety import as_data
from chatbot.modules.artifact_extractor import ArtifactExtractor, unpathed_note
from chatbot.modules.agents.critics.architect_critic import EnhancedArchitectCritic
from chatbot.modules.agents.critics.red_teamer_critic import RedTeamerCritic


def _gt(path):
    nodes = {n: {"label": label} for n, label in (("Internet", "Internet"), ("App1", "Web App 1"), ("VPN", "VPN Gateway"))}
    return {"expected_attack_paths": [{"id": "AP-1", "path": path, "techniques": []}],
            "metadata": {"parsed_nodes": nodes}}


def test_the_missing_components_are_named():
    note = unpathed_note(ArtifactExtractor._extract_attack_paths(_gt(["Internet", "App1"])))
    assert "PATH (1)" in note and "VPN (VPN Gateway)" in note


def test_nothing_is_said_when_every_component_is_on_a_path():
    assert unpathed_note(ArtifactExtractor._extract_attack_paths(_gt(["Internet", "VPN", "App1"]))) == ""


def test_the_names_are_fenced_and_the_instruction_is_not():
    gt = _gt(["Internet", "App1"])
    artifacts = type("A", (), {"tier1_critical": {"artifact_1_attack_paths": ArtifactExtractor._extract_attack_paths(gt)},
                               "indexes": {}})()
    critic = RedTeamerCritic.__new__(RedTeamerCritic)
    critic.prompt_template = "{deployed_controls}{attack_paths}{tester_validation}"
    prompt = critic._build_prompt(artifacts, gt, None)
    paths_end = prompt.index("COMPONENTS IN NO ATTACK PATH")
    fence = prompt.index("source=unpathed_components")
    assert paths_end < prompt.index("report the missing path") < fence < prompt.index("VPN (VPN Gateway)", fence)
    # outside the attack_paths fence: that fence has already closed
    closing = as_data("x", "l").rsplit("\n", 1)[1]
    assert closing in prompt[prompt.index("source=attack_paths"):paths_end]
