"""/tatb-corpus must score with /tatb-score's functions, not its own copy."""
import importlib.util
from pathlib import Path

SKILLS = Path(__file__).resolve().parents[2] / ".claude/skills"


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, SKILLS / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_corpus_scorer_uses_the_single_scorer():
    corpus = _load("tatb_corpus_t", "tatb-corpus/scripts/tatb-corpus.py")
    for name in ("score_threat", "score_ttp", "score_risk", "score_plan"):
        assert getattr(corpus, name).__code__.co_filename.endswith("tatb-score.py"), name
