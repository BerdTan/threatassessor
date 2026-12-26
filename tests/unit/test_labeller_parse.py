"""The TATB labeller reads the real answer and rejects invented technique IDs (Entry 349)."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

_spec = importlib.util.spec_from_file_location(
    "tatb_corpus", Path(__file__).resolve().parents[2] / ".claude/skills/tatb-corpus/scripts/tatb-corpus.py")
tc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tc)

KNOWN = {"T1190", "T1078", "T1059"}
ECHO = 'The format is {"techniques": ["T1190", "T1059", ...], "notes": "one sentence rationale"}. '


def test_skips_the_echoed_example_and_reads_the_answer():
    label = tc._parse_label(ECHO + 'So: {"techniques": ["t1078"], "notes": "x"}', KNOWN)
    assert label["techniques"] == ["T1078"]


def test_an_invented_id_is_dropped_and_recorded():
    label = tc._parse_label('{"techniques": ["T1190", "T1021.17"]}', KNOWN)
    assert label["techniques"] == ["T1190"]
    assert label["rejected_ids"] == ["T1021.17"]


@pytest.mark.parametrize("reply", ["", "thinking only", ECHO, '{"techniques": ["T9999"]}', '{"techniques": []}'])
def test_nothing_usable_is_an_error(reply):
    with pytest.raises(ValueError):
        tc._parse_label(reply, KNOWN)


def test_fallback_answers_and_is_named_with_low_reasoning():
    calls = []

    class Client:
        def generate(self, **kw):
            calls.append(kw)
            content = "" if "gemma" in kw["model"] else '{"techniques": ["T1190"]}'
            return SimpleNamespace(content=content, model=kw["model"])

    fallback = "openrouter/mistralai/mistral-5-nano"
    label = tc._ask_labeller("p", "openrouter/google/gemma-4-31b-it:free", fallback, KNOWN, lambda m: Client())
    assert label["labeller_model"] == fallback
    assert "extra_body" not in calls[0]
    assert calls[1]["extra_body"] == {"reasoning": {"effort": "low"}}
    assert all(c["max_tokens"] == 4000 for c in calls)


def test_both_failing_names_both():
    class Client:
        def generate(self, **kw):
            raise RuntimeError("404")

    with pytest.raises(RuntimeError, match="main.*backup"):
        tc._ask_labeller("p", "x/main", "x/backup", KNOWN, lambda m: Client())


def test_real_attack_data_loads():
    ids = tc._known_technique_ids()
    assert "T1190" in ids and "T1021.17" not in ids
