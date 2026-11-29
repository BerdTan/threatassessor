"""TAprover advice loop (Entry 291): findings become actions; only the reference corpus and spec are ever written."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("advise", ROOT / ".claude/skills/taprover/scripts/advise.py")
adv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adv)


def row(lever, reason="withdrawn_in_2_0", file="x.json", **fix):
    base = {"category": "control_existence", "reason": reason, "verdict": "UNVERIFIABLE", "evidence": "e", "file": file, "lever": lever,
            "path": "ARCH", "technique_id": "NIST CSF PR.AC-4"}
    if fix:
        base["fix"] = {"from": "NIST CSF PR.AC-4", "kind": "control_successor", **fix}
    return base


ONE = dict(unambiguous=True, retag_to="NIST CSF PR.AA-05", candidates=["PR.AA-05"], or_pin_version="NIST CSF 1.1 PR.AC-4")
SPLIT = dict(unambiguous=False, retag_to=None, candidates=["PR.AA-01", "PR.AA-05"], or_pin_version="NIST CSF 1.1 PR.AC-4")


def test_unambiguous_successor_in_data_is_a_mechanical_retag():
    a = adv.diagnose([row("data", **ONE)])[0]
    assert a["mechanical"] and a["retag"] == ["NIST CSF PR.AC-4", "NIST CSF PR.AA-05"]


def test_split_successor_in_data_is_pinned_to_1_1_not_guessed():
    a = adv.diagnose([row("data", **SPLIT)])[0]
    assert a["mechanical"] and a["retag"][1] == "NIST CSF 1.1 PR.AC-4"


def test_split_successor_in_spec_needs_a_human_decision():
    a = adv.diagnose([row("spec", **SPLIT)])[0]
    assert a["adr"] and not a["mechanical"]


def test_records_are_never_mechanical_and_never_ask_for_an_adr():
    for fx in (ONE, SPLIT):
        a = adv.diagnose([row("record", **fx)])[0]
        assert not a["mechanical"] and not a["adr"]
        assert "never edited" in a["advice"]


def test_records_collapse_to_one_action_per_kind():
    rows = [row("record", file=f"r{i}.json", **ONE) for i in range(5)] + [row("record", file="z.json", **SPLIT)]
    assert len(adv.diagnose(rows)) == 1 and adv.diagnose(rows)[0]["count"] == 6


def test_apply_is_a_dry_run_unless_yes_and_never_writes_results(tmp_path, monkeypatch):
    corpus, results = tmp_path / "docs/tmbench/corpus", tmp_path / "docs/tmbench/results"
    corpus.mkdir(parents=True); results.mkdir(parents=True)
    body = json.dumps({"mitigations": [{"control_id": "NIST CSF PR.AC-4"}]}, indent=1)
    (corpus / "a.json").write_text(body); (results / "r.json").write_text(body)
    monkeypatch.setattr(adv, "ROOT", tmp_path)
    act = {"mechanical": True, "retag": ["NIST CSF PR.AC-4", "NIST CSF PR.AA-05"],
           "files": ["docs/tmbench/corpus/a.json", "docs/tmbench/results/r.json"]}
    assert sum(adv.apply([act], yes=False).values()) == 1
    assert (corpus / "a.json").read_text() == body                       # dry run wrote nothing
    adv.apply([act], yes=True)
    assert "PR.AA-05" in (corpus / "a.json").read_text()
    assert (results / "r.json").read_text() == body                      # a record of what a model said is never edited


def test_tier_adjusted_is_a_review_item_for_the_author_now_that_the_spec_has_the_rule():
    r = {"category": "cvss_validity", "reason": "tier_adjusted", "verdict": "UNVERIFIABLE", "evidence": "e", "file": "c.json", "lever": "data",
         "path": "F-1", "technique_id": None}
    a = adv.diagnose([r])[0]
    assert not a["adr"] and not a["mechanical"] and "residual" in a["advice"]
