"""A re-run must not lose the old reviews unless the new run replaced them."""
import importlib.util
import sys
import types
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / ".claude/skills/rerun-moe/scripts/rerun_moe.py"
OLD = {"04_architect_critique.json": '"old"', "07_moe_orchestrator.json": '"old"', "08_scrum_master.json": '"old"'}
GOOD = '{"expert_validations": {"architect": {"validation_status": "PASS"}}}'
BAD = '{"expert_validations": {"architect": {"validation_status": "ERROR"}}}'


@pytest.fixture
def rerun(tmp_path, monkeypatch):
    monkeypatch.setenv("LANGFUSE_SKIP", "1")
    # the script loads .env on import; keep real keys out of the test process
    monkeypatch.setitem(sys.modules, "dotenv", types.SimpleNamespace(load_dotenv=lambda *a, **k: None))
    spec = importlib.util.spec_from_file_location("rerun_moe", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "REPORT_DIR", tmp_path)
    folder = tmp_path / "shop"
    folder.mkdir()
    (folder / "before.mmd").write_text("flowchart TB\n  A --> B\n")
    for name, text in OLD.items():
        (folder / name).write_text(text)

    (folder / "ground_truth.json").write_text('{"v": "old"}')

    def run(writes, success=True, error=None, combined=GOOD):
        def run_typed(self, request):
            for name in writes:
                (folder / name).write_text(combined if name.startswith("07_") else '"new"')
            (folder / "ground_truth.json").write_text('{"v": "new"}')
            with open(folder / "governance_signals_history.jsonl", "a") as log:
                log.write("run\n")
            if error:
                raise error
            return types.SimpleNamespace(success=success, confidence=0.5)

        controller = types.SimpleNamespace(
            ThreatAssessorHarness=type("H", (), {"__init__": lambda self, **k: None, "run_typed": run_typed}),
            PipelineRequest=lambda **k: None,
            ScenarioConfig=types.SimpleNamespace(FULL_MOE=None))
        monkeypatch.setitem(sys.modules, "chatbot.harness.controller", controller)
        return module._run_one("shop")

    run.decide = lambda keep: module._decide("shop", keep)

    return run, folder


def _reviews(folder):
    return {p.name: p.read_text() for p in folder.glob("0*.json")}


def _unchanged(folder):
    return (_reviews(folder) == OLD and (folder / "ground_truth.json").read_text() == '{"v": "old"}'
            and not list(folder.glob(".before_rerun*")))  # a held run may remain


@pytest.mark.parametrize("outcome", [
    {"writes": [], "error": RuntimeError("blocked by the safety gate")},
    {"writes": list(OLD), "success": False},
    {"writes": ["04_architect_critique.json", "07_moe_orchestrator.json"]},  # no ScrumMaster review
    {"writes": ["07_moe_orchestrator.json", "08_scrum_master.json"]},  # a critic's file is gone
    {"writes": list(OLD), "combined": BAD},  # a critic failed
])
def test_the_whole_folder_comes_back_when_the_run_falls_short(rerun, outcome):
    run, folder = rerun
    result = run(**outcome)
    assert not result["ok"] and result["error"]
    assert _unchanged(folder)
    assert (folder / "governance_signals_history.jsonl").read_text() == "run\n"


def test_interrupt_restores_too(rerun):
    run, folder = rerun
    with pytest.raises(KeyboardInterrupt):
        run(writes=[], error=KeyboardInterrupt())
    assert _unchanged(folder)


def test_a_finished_run_replaces_them(rerun):
    run, folder = rerun
    assert run(writes=list(OLD))["ok"]
    assert (folder / "08_scrum_master.json").read_text() == '"new"'
    assert (folder / "ground_truth.json").read_text() == '{"v": "new"}'
    assert not list(folder.glob(".before_rerun*"))


def test_a_killed_run_is_restored_by_the_next_one(rerun):
    run, folder = rerun
    aside = folder / ".before_rerun"
    aside.mkdir()
    for name in [*OLD, "ground_truth.json", "before.mmd"]:
        (aside / name).write_text((folder / name).read_text())
    (folder / "07_moe_orchestrator.json").write_text("half written")
    assert not run(writes=[], success=False)["ok"]
    assert _unchanged(folder)


def test_a_half_made_copy_is_never_restored(rerun):
    run, folder = rerun
    (folder / ".before_rerun.partial").mkdir()
    assert not run(writes=[], success=False)["ok"]
    assert _unchanged(folder)


@pytest.mark.parametrize("keep", [True, False])
def test_a_short_run_is_held_until_a_person_decides(rerun, keep):
    run, folder = rerun
    assert not run(writes=list(OLD), combined=BAD)["ok"]
    assert (folder / ".new_run" / "07_moe_orchestrator.json").read_text() == BAD
    again = run(writes=list(OLD))  # would write over the held run
    assert not again["ok"] and "--keep-new" in again["error"]
    run.decide(keep)
    assert (folder / "07_moe_orchestrator.json").read_text() == (BAD if keep else '"old"')
    assert (folder / "ground_truth.json").read_text() == ('{"v": "new"}' if keep else '{"v": "old"}')
    assert not (folder / ".new_run").exists()
    assert (folder / "governance_signals_history.jsonl").read_text() == "run\n"


def test_nothing_is_held_when_no_review_was_written(rerun):
    run, folder = rerun
    assert not run(writes=[], error=RuntimeError("blocked"))["ok"]
    assert not (folder / ".new_run").exists()
