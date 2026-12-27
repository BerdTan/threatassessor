"""The engine's fraction becomes a percentage before the critics adjust it (Entry 351)."""
import logging

import pytest

from chatbot.config import get_settings
from chatbot.modules.agents.orchestrators import moe_orchestrator as mo


@pytest.mark.parametrize("given, used", [(0.78, 78.0), (1.0, 100.0), (78.4, 78.4), (99.5, 99.5), (0, None), (None, None)])
def test_base_confidence_reaches_the_review_as_a_percentage(tmp_path, caplog, given, used):
    # An empty folder stops the run right after the base is chosen, before any model call
    orchestrator = mo.MoEOrchestrator.__new__(mo.MoEOrchestrator)
    with caplog.at_level(logging.INFO, logger=mo.logger.name), pytest.raises(mo.MissingPrerequisiteError):
        orchestrator.run_pipeline(str(tmp_path), base_confidence=given)
    used = get_settings().moe.base_confidence if used is None else used
    assert any(f"Base confidence = {used}%" in message for message in caplog.messages), caplog.messages


@pytest.mark.parametrize("entry", ["run_pipeline", "run_moe_pipeline", "run_targeted"])
def test_every_entry_point_starts_from_the_engines_own_confidence(tmp_path, caplog, entry):
    # A fraction in ground_truth.json and no other input: the review stops at the missing
    # analysis files, after the base is chosen and before any model call (Entry 357)
    (tmp_path / "ground_truth.json").write_text('{"confidence_breakdown": {"final": 0.78}}')
    orchestrator = mo.MoEOrchestrator.__new__(mo.MoEOrchestrator)
    calls = {
        "run_pipeline": lambda: orchestrator.run_pipeline(str(tmp_path)),
        "run_moe_pipeline": lambda: mo.run_moe_pipeline(str(tmp_path)),
        "run_targeted": lambda: orchestrator.run_targeted(str(tmp_path), [], {}),
    }

    class Stop(Exception):
        pass

    def stop(*args, **kwargs):
        raise Stop

    with pytest.MonkeyPatch.context() as patch, caplog.at_level(logging.INFO, logger=mo.logger.name):
        patch.setattr(mo, "extract_artifacts", stop)
        with pytest.raises(Stop):
            calls[entry]()
    assert any("Base confidence = 78.0%" in message for message in caplog.messages), caplog.messages
