"""
Tests for the _run_isolated critic subprocess isolation utility
(Engine Item 6.1 — chatbot/modules/agents/orchestrators/moe_orchestrator.py).
"""

import pytest
import time

import chatbot.modules.agents.orchestrators.moe_orchestrator as _mod
from chatbot.modules.agents.orchestrators.moe_orchestrator import _run_isolated, CRITIC_ISOLATION


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _identity(x):
    return x


def _raise_value_error():
    raise ValueError("critic exploded")


def _sleep_and_return(secs, value):
    time.sleep(secs)
    return value


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestRunIsolated:
    def test_returns_result_on_success(self):
        result = _run_isolated(_identity, 42)
        assert result == 42

    def test_passes_multiple_args(self):
        result = _run_isolated(lambda a, b: a + b, 3, 4)
        assert result == 7

    def test_propagates_exception_as_runtime_error(self):
        with pytest.raises(RuntimeError, match="critic exploded"):
            _run_isolated(_raise_value_error)

    def test_timeout_returns_error_marked_score_not_an_exception(self):
        # RT-7 (Entry 327): a timeout is a marked failure, so callers do not re-run the critic inline without a bound.
        t0 = time.time()
        res = _run_isolated(_sleep_and_return, 60, "never", timeout=1)
        assert time.time() - t0 < 10
        assert res.rating == "ERROR" and res.score == 0
        assert "timed out after 1s" in res.reasoning

    def test_timeout_score_carries_the_critic_role(self):
        class _Slow:
            role = "tester"

            def critique(self):
                time.sleep(60)

        res = _run_isolated(_Slow().critique, timeout=1)
        assert res.role == "tester" and res.rating == "ERROR"

    def test_inline_when_isolation_disabled(self, monkeypatch):
        monkeypatch.setattr(_mod, "CRITIC_ISOLATION", False)
        result = _run_isolated(_identity, "hello")
        assert result == "hello"

    def test_picklable_dataclass_roundtrip(self):
        from chatbot.modules.artifact_extractor import ArtifactSet
        a = ArtifactSet(tier1_critical={"k": 1}, tier2_important={}, completeness={})
        result = _run_isolated(_identity, a)
        assert result.tier1_critical == {"k": 1}

    def test_default_isolation_is_enabled(self):
        assert CRITIC_ISOLATION is True


# --- code review 2026-12-20, finding 1: a timed-out critic must not be read as a verdict --------------------------

def _failed(role="red_team"):
    from chatbot.modules.agent_framework import CritiqueScore
    return CritiqueScore(role=role, score=0, max_score=100, rating="ERROR", breakdown={}, gaps=[], strengths=[],
                         improvement_roadmap=[], reasoning="CRITIC FAILED: timed out")


@pytest.mark.parametrize("name", ["architect", "tester", "red_team"])
def test_failed_critic_maps_to_status_error_with_no_confidence_change(name):
    from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator
    o = MoEOrchestrator()
    vr = getattr(o, f"_process_{name}_validation")(_failed(name))
    # red team is inverted: a placeholder 0 would otherwise read as "hard to exploit" = PASS
    assert vr.validation_status == "ERROR" and vr.confidence_adjustment == 0.0


def test_failed_critic_is_not_saved_and_an_old_placeholder_is_not_reloaded(tmp_path):
    from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator
    o = MoEOrchestrator()
    p = tmp_path / "04_architect_critique.json"
    o._save_validation(_failed("architect"), p)
    assert not p.exists()
    import json
    p.write_text(json.dumps(_failed("architect").to_dict()))
    assert o._load_saved_critique(p) is None
