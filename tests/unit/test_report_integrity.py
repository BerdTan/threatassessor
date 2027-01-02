"""FW-J: the integrity check must reject what cannot be true, and must not
call a report it cannot fault "good"."""
import copy
import importlib.util
from pathlib import Path

import pytest

from chatbot.modules.report_integrity import check, unexplained_mitigations

CLEAN = {
    "metadata": {"parsed_nodes": {"A": {}, "B": {}}, "parsed_edges": [{"source": "A", "target": "B"}]},
    "expected_attack_paths": [{"id": "AP-1", "path": ["A", "B"], "techniques": ["T1190"]}],
    "control_recommendations": [{"control": "waf", "techniques": ["T1190"], "mitigations": ["M1050"], "attack_paths": [0]}],
}


def _with(change):
    gt = copy.deepcopy(CLEAN)
    change(gt)
    return check(gt)


def test_clean_report_is_not_called_good():
    result = check(CLEAN)
    assert result["verdict"] == "no fault found"
    assert "whether threats are missing (no answer key for this diagram)" in result["not_checked"]


def test_missing_catalogue_is_not_read_as_invented_ids(monkeypatch):
    class Empty:
        techniques = []
    monkeypatch.setattr("chatbot.modules.report_integrity.get_mitre_helper", lambda: Empty())
    result = check(CLEAN)
    assert result["verdict"] == "not checked"
    assert any("did not load" in n for n in result["not_checked"])


def test_one_missing_catalogue_does_not_hide_the_other(monkeypatch):
    class Empty:
        techniques = {}
    monkeypatch.setattr("chatbot.modules.report_integrity.get_atlas_helper", lambda: Empty())
    r = _with(lambda g: g["expected_attack_paths"][0]["techniques"].extend(["AML.T0051", "T9999"]))
    assert r["verdict"] == "reject"
    assert "T9999" in r["reject"][0] and "AML" not in r["reject"][0]


def test_invented_id_under_mitre_techniques_is_rejected():
    r = _with(lambda g: g["control_recommendations"][0].update(mitre_techniques=["T9999"]))
    assert r["verdict"] == "reject"


def test_invented_technique_is_rejected():
    r = _with(lambda g: g["expected_attack_paths"][0]["techniques"].append("T9999"))
    assert r["verdict"] == "reject"


def test_invented_mitigation_is_rejected():
    r = _with(lambda g: g["control_recommendations"][0].update(mitigations=["M9999"]))
    assert r["verdict"] == "reject"


def test_path_step_without_an_edge_is_rejected():
    r = _with(lambda g: g.update(metadata={"parsed_nodes": {"A": {}, "B": {}, "C": {}},
                                           "parsed_edges": [{"source": "A", "target": "C"}]}))
    assert r["verdict"] == "reject"


def test_reference_to_a_missing_path_is_rejected():
    r = _with(lambda g: g["control_recommendations"][0].update(attack_paths=[5]))
    assert r["verdict"] == "reject"
    assert check(CLEAN, sm={"action_plan": [{"action": "close AP-7"}]})["verdict"] == "reject"


def test_a_path_the_plan_proposes_to_add_is_not_a_missing_one():
    plan = {"action_plan": [{"action": "Add AP-5 (A → B) with an allow-list"},
                            {"action": "enforce mTLS", "rationale": "closes the gap raised as AP-5"}]}
    assert check(CLEAN, sm=plan)["reject"] == []


@pytest.mark.parametrize("action", ["close AP-7", "Add controls for AP-7 (A → B)", "Add AP-7 monitoring"])
def test_only_a_written_out_proposal_excuses_a_missing_path(action):
    assert check(CLEAN, sm={"action_plan": [{"action": action}]})["verdict"] == "reject"


def test_unbacked_controls_are_doubtful():
    r = _with(lambda g: g["control_recommendations"][0].update(mitigations=["M1053"]))
    assert r["verdict"] == "doubtful"


@pytest.mark.parametrize("control, mitigations, verdict", [
    ("waf", ["M1050", "M1027"], "doubtful"),             # one real control claiming one too many
    ("purple banana lamp", ["M1050"], "doubtful"),       # a name TA does not know
    ("least privilege", ["M1015", "M1018", "M1026"], "no fault found"),  # TA's own grouping
    ("patching", ["M1051", "M1027"], "doubtful"),        # patching is not a password policy (Entry 370)
    ("vulnerability scanning", ["M1016", "M1017"], "doubtful"),  # nor is scanning user training
    ("Rate_Limiting", ["M1035"], "no fault found"),      # same name, other spelling
])
def test_a_control_may_claim_only_what_its_name_accounts_for(control, mitigations, verdict):
    r = _with(lambda g: g["control_recommendations"][0].update(control=control, mitigations=mitigations))
    assert r["verdict"] == verdict, r


def test_atlas_mitigations_are_not_judged_by_name():
    assert unexplained_mitigations({"control": "purple banana lamp", "mitigations": ["AML.M0015"]}) == set()


def test_claiming_every_mitigation_earns_no_alignment_score():
    path = Path(__file__).resolve().parents[2] / ".claude/skills/tatb-score/scripts/tatb-score.py"
    spec = importlib.util.spec_from_file_location("tatb_score", path)
    tatb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tatb)
    gt = {"control_recommendations": [
        {"control": "purple banana lamp", "techniques": ["T1190"], "mitigations": ["M1050"]}]}
    assert tatb.score_ttp(gt, None, {"T1190": ["M1050"]}, {})["mitre_pct"] == 0


SHOP = {"metadata": {"parsed_nodes": {"A": {"label": "Web Server"}, "B": {"label": "Orders DB<br/>primary"}},
                     "parsed_edges": [{"source": "A", "target": "B"}]}}
GENERIC = {"action": "Enforce MFA and monitor the pipeline with SIEM", "rationale": "Better coverage"}


@pytest.mark.parametrize("actions, verdict", [
    (["Enforce MFA"] * 4, "doubtful"),
    (["Harden the web server"] + ["Enforce MFA"] * 3, "no fault found"),   # one in four, by label
    (["Encrypt the orders db"] + ["Enforce MFA"] * 4, "doubtful"),         # one in five
])
def test_a_plan_must_be_about_its_own_diagram(actions, verdict):
    r = check({**CLEAN, **SHOP}, sm={"action_plan": [{**GENERIC, "action": a} for a in actions]})
    assert r["verdict"] == verdict, r


def test_a_component_is_matched_as_a_whole_word():
    r = check(CLEAN, sm={"action_plan": [{"action": "add a banner"}]})  # nodes are "A" and "B"
    assert r["verdict"] == "doubtful" and r["facts"]["plan_actions_naming_a_component"] == 0


def test_one_sentence_repeated_with_component_names_swapped_is_doubtful():
    plan = {"action_plan": [{**GENERIC, "action": f"Enforce MFA on {n}"} for n in ("web server", "orders db") * 2]}
    r = check({**CLEAN, **SHOP}, sm=plan)
    assert any("say only 1 different thing" in d for d in r["doubtful"]), r


def test_different_actions_on_the_same_component_are_not_repetition():
    plan = {"action_plan": [{**GENERIC, "action": f"{a} on the web server"}
                            for a in ("Enforce MFA", "Rotate keys", "Add rate limits", "Ship logs")]}
    assert not any("different thing" in d for d in check({**CLEAN, **SHOP}, sm=plan)["doubtful"])


def test_no_plan_is_reported_as_not_checked():
    assert any("plan is about this diagram" in n for n in check(CLEAN)["not_checked"])


def test_a_control_claims_only_what_its_mitigations_cover(monkeypatch):
    from chatbot.modules import report_integrity as ri
    links = {"T1": ["M1041"], "T2": ["M9"], "T3": []}
    monkeypatch.setattr(ri, "mitre_maps", lambda ids: ({t: links[t] for t in ids}, {}))
    monkeypatch.setattr(ri, "catalogued_mitigations", lambda name: {"M1041"} if name == "encryption" else set())
    controls = [{"control": "encryption", "mitigations": [], "techniques": ["T1", "T2", "T3"]},
                {"control": "unknown", "techniques": ["T1"]}]
    ri.back_technique_claims(controls)
    assert controls[0]["mitigations"] == ["M1041"]
    assert controls[0]["techniques"] == ["T1", "T3"] and controls[0]["related_techniques"] == ["T2"]
    assert controls[1]["techniques"] == [] and controls[1]["related_techniques"] == ["T1"]
