"""TAprover slice 1: technique_grounding + tactic_correctness (Entry 249)."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("taprover", ROOT / ".claude/skills/taprover/scripts/taprover.py")
tp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tp)

CAT = {
    "T1190": {"name": "Exploit Public-Facing Application", "tactics": {"initial-access"}, "deprecated": False, "revoked": False},
    "T1078": {"name": "Valid Accounts", "tactics": {"defense-evasion", "persistence", "privilege-escalation", "initial-access"}, "deprecated": False, "revoked": False},
    "T9000": {"name": "Old", "tactics": {"execution"}, "deprecated": True, "revoked": False},
}


def tm(**kw):
    ap = {"path_id": "P1", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application", "tactic": "Initial Access"}
    ap.update(kw)
    return {"spec_version": "0.1", "architecture_id": "a", "attack_paths": [ap]}


ALL = {"enterprise", "ics", "atlas"}
SLICE1 = {"technique_grounding", "tactic_correctness"}


def verdicts(t, **kw):
    kw.setdefault("loaded", ALL)  # hand-built CAT stands in for all three catalogs unless a test says otherwise
    a = tp.prove(t, CAT, **kw)
    return {(c["category"]): c["verdict"] for c in a["claims"] if c["category"] in SLICE1}, a


def test_valid_claim_verified():
    v, a = verdicts(tm())
    assert v == {"technique_grounding": "VERIFIED", "tactic_correctness": "VERIFIED"}
    assert a["overall"] == "VERIFIED"  # coverage also verifies: one path citing one technique


def test_name_mismatch_refuted():
    v, _ = verdicts(tm(technique_name="Valid Accounts"))
    assert v["technique_grounding"] == "REFUTED"


def test_wrong_tactic_refuted():
    v, a = verdicts(tm(tactic="Impact"))
    assert v["tactic_correctness"] == "REFUTED" and a["overall"] == "REFUTED"


def test_non_tactic_string_refuted():
    v, _ = verdicts(tm(tactic="Sneaky Stuff"))
    assert v["tactic_correctness"] == "REFUTED"


def test_tactic_spelling_normalised():
    v, _ = verdicts(tm(tactic="initial_access"))
    assert v["tactic_correctness"] == "VERIFIED"


def test_empty_id_is_no_claim_not_refuted():
    a = tp.prove(tm(technique_id=""), CAT)
    assert all(c["verdict"] == "UNVERIFIABLE" and c["reason"] in ("no_claim", "empty_path") for c in a["claims"])
    assert a["overall"] == "UNVERIFIABLE"


def test_malformed_id_refuted():
    assert verdicts(tm(technique_id="T12"))[0]["technique_grounding"] == "REFUTED"


def test_unknown_id_refuted_by_default_unverifiable_lenient():
    assert verdicts(tm(technique_id="T1999"))[0]["technique_grounding"] == "REFUTED"
    assert verdicts(tm(technique_id="T1999"), lenient=True)[0]["technique_grounding"] == "UNVERIFIABLE"


def test_every_claim_has_reason():
    a = tp.prove(tm(technique_id="T1999", tactic="Impact"), CAT)
    assert all(c.get("reason") for c in a["claims"])


def test_deprecated_refuted():
    assert verdicts(tm(technique_id="T9000", technique_name="Old"))[0]["technique_grounding"] == "REFUTED"


def test_no_tactic_means_no_tactic_claim():
    v, _ = verdicts(tm(tactic=None))
    assert "tactic_correctness" not in v


def test_zero_claims_not_verified():
    a = tp.prove({"spec_version": "0.1", "attack_paths": []}, CAT)
    assert a["overall"] == "UNVERIFIABLE"


def test_ta_export_format_grounding_only():
    ex = {"schema": "ta-export/1.0", "assessment": {"architecture": "x", "attack_paths": [
        {"id": "AP-1", "techniques": ["T1190", "T1078"], "technique_names": ["Exploit Public-Facing Application", "Valid Accounts"]}]}}
    a = tp.prove(ex, CAT)
    g = [c for c in a["claims"] if c["category"] == "technique_grounding"]
    assert len(g) == 2 and all(c["verdict"] == "VERIFIED" for c in g) and not any(c["category"] == "tactic_correctness" for c in a["claims"])


def test_attestation_carries_grouping_fields():
    a = tp.prove(tm(), CAT, stix_sha="s", src_sha="i", run_id="r1")
    for k in ("run_id", "arch", "model_id", "routing_mode", "input_sha256", "evidence_sha256", "schema"):
        assert k in a
    assert a["run_id"] == "r1"


def test_independence_no_pipeline_imports():
    import ast
    tree = ast.parse((ROOT / ".claude/skills/taprover/scripts/taprover.py").read_text())
    mods = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            mods |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            mods.add((n.module or "").split(".")[0])
    assert not mods & {"chatbot", "agentic", "mcp_server", "taclaw"}


def test_real_stix_grounds_known_technique():
    stix = ROOT / tp.DEFAULT_STIX
    if not stix.exists():
        pytest.skip("STIX bundle absent")
    cat = tp.load_catalog(stix)
    assert cat["T1190"]["name"] == "Exploit Public-Facing Application"
    assert "initial-access" in cat["T1190"]["tactics"]


# ── ICS + ATLAS (real catalogs; skipped if the data files are absent) ─────────────────
ICS_PATH, ATLAS_PATH = ROOT / tp.DEFAULT_ICS, ROOT / tp.DEFAULT_ATLAS


@pytest.fixture(scope="module")
def full_cat():
    if not (ICS_PATH.exists() and (ATLAS_PATH / "techniques.yaml").exists() and (ROOT / tp.DEFAULT_STIX).exists()):
        pytest.skip("ICS/ATLAS/Enterprise data absent")
    cat = tp.load_catalog(ROOT / tp.DEFAULT_STIX)
    cat.update(tp.load_ics(ICS_PATH))
    cat.update(tp.load_atlas(ATLAS_PATH))
    return cat


def one(cat, **kw):
    a = tp.prove(tm(**kw), cat)
    return {c["category"]: c for c in a["claims"]}


def test_catalog_domains_disjoint_and_sized(full_cat):
    doms = {d: sum(e["domain"] == d for e in full_cat.values()) for d in ("enterprise", "ics", "atlas")}
    assert doms["enterprise"] >= 800 and doms["ics"] >= 100 and doms["atlas"] >= 150


def test_atlas_known_technique_verified(full_cat):
    r = one(full_cat, technique_id="AML.T0043", technique_name="Craft Adversarial Data", tactic="AI Attack Staging")
    assert r["technique_grounding"]["verdict"] == "VERIFIED" and r["tactic_correctness"]["verdict"] == "VERIFIED"


def test_atlas_old_ml_tactic_name_accepted(full_cat):
    assert one(full_cat, technique_id="AML.T0043", technique_name=None, tactic="ML Attack Staging")["tactic_correctness"]["verdict"] == "VERIFIED"


def test_atlas_subtechnique_inherits_parent_tactic(full_cat):
    assert full_cat["AML.T0000.000"]["tactics"] == full_cat["AML.T0000"]["tactics"] != set()


def test_atlas_invented_id_refuted(full_cat):
    assert one(full_cat, technique_id="AML.T9999", technique_name=None, tactic=None)["technique_grounding"]["verdict"] == "REFUTED"


def test_atlas_wrong_tactic_refuted(full_cat):
    assert one(full_cat, technique_id="AML.T0043", technique_name=None, tactic="Reconnaissance")["tactic_correctness"]["verdict"] == "REFUTED"


def _live_ics(full_cat):
    return next((k, e) for k, e in full_cat.items() if e["domain"] == "ics" and not e["revoked"] and not e["deprecated"] and e["tactics"])


def test_ics_live_technique_verified(full_cat):
    k, e = _live_ics(full_cat)
    r = one(full_cat, technique_id=k, technique_name=e["name"], tactic=sorted(e["tactics"])[0])
    assert r["technique_grounding"]["verdict"] == "VERIFIED" and r["tactic_correctness"]["verdict"] == "VERIFIED"


def test_ics_revoked_id_refuted_with_replacement(full_cat):
    # ATT&CK v20.1 revoked legacy ICS T0855 in favour of a T1xxx ID; the evidence must name the successor
    if not full_cat.get("T0855", {}).get("revoked"):
        pytest.skip("T0855 not revoked in this bundle version")
    r = one(full_cat, technique_id="T0855", technique_name=None, tactic=None)["technique_grounding"]
    assert r["verdict"] == "REFUTED" and r["reason"] == "deprecated" and "replaced by" in r["evidence"]


def test_ics_only_id_not_refuted_when_ics_unloaded():
    ent_only = {k: v for k, v in CAT.items()}
    a = tp.prove(tm(technique_id="T1692.001", technique_name=None, tactic=None), ent_only, loaded={"enterprise"})
    assert a["claims"][0]["verdict"] == "UNVERIFIABLE" and a["claims"][0]["reason"] == "catalog_not_loaded"


def test_ics_tactic_not_valid_for_enterprise_technique(full_cat):
    # 'impair-process-control' is an ICS tactic; claiming it on an Enterprise technique is wrong
    assert one(full_cat, technique_id="T1190", technique_name=None, tactic="Impair Process Control")["tactic_correctness"]["verdict"] == "REFUTED"


def test_ics_invented_id_refuted(full_cat):
    assert one(full_cat, technique_id="T0899", technique_name=None, tactic=None)["technique_grounding"]["verdict"] == "REFUTED"


def test_unloaded_domain_unverifiable_not_refuted():
    # catalog without ICS/ATLAS: those IDs cannot be proven, and must not be called false
    a = tp.prove(tm(technique_id="AML.T0043", technique_name=None, tactic=None), CAT)
    assert a["claims"][0]["reason"] == "catalog_not_loaded" and a["overall"] == "UNVERIFIABLE"


def test_drift_labels_only_baseline_accepted_refutations():
    old = {"T1562": {"name": "Impair Defenses", "tactics": {"defense-evasion"}, "deprecated": False, "revoked": False}}
    new = {"T1562": {"name": "Impair Defenses", "tactics": {"defense-impairment"}, "deprecated": False, "revoked": False}}
    t = {"spec_version": "0.1", "architecture_id": "a", "attack_paths": [
        {"path_id": "P1", "technique_id": "T1562", "technique_name": "Impair Defenses", "tactic": "Defense Evasion"},
        {"path_id": "P2", "technique_id": "T1562", "technique_name": "Wrong Name", "tactic": "Defense Evasion"}]}
    latest = tp.prove(t, new, loaded=ALL)
    att = tp.mark_drift(latest, tp.prove(t, old, loaded=ALL))
    assert att["counts"]["DRIFT"] >= 1 and att["counts"]["REFUTED"] >= 1  # name_mismatch is real, tactic move is drift
    assert att["overall"] == "REFUTED"


# ---- slice 2: logic checks -------------------------------------------------
ATLAS_CAT = dict(CAT, **{"AML.T0051": {"name": "LLM Prompt Injection", "tactics": {"initial-access"}, "deprecated": False, "revoked": False, "domain": "atlas"}})
MIT = {"M1030": {"name": "Network Segmentation", "deprecated": False, "revoked": False},
       "M9999": {"name": "Old Mitigation", "deprecated": True, "revoked": False}}


def export(techs, summary=None, agentic=False, mitre=None):
    ex = {"schema": "ta-export/1.0", "architecture": {"name": "x", "type": "ai_system" if agentic else "cloud"},
          "assessment": {"attack_paths": [{"id": "AP-1", "techniques": techs}], "mitre_techniques": summary if summary is not None else techs}}
    if mitre:
        ex["otm"] = {"mitigations": [{"mitre_mitigations": mitre}]}
    return ex


def by_cat(a, cat):
    return [c for c in a["claims"] if c["category"] == cat]


def test_agentic_without_atlas_refuted():
    a = tp.prove(export(["T1190"], agentic=True), ATLAS_CAT)
    r = by_cat(a, "agentic_trigger_parity")[0]
    assert r["verdict"] == "REFUTED" and r["reason"] == "agentic_no_atlas" and a["overall"] == "REFUTED"


def test_agentic_with_atlas_in_summary_only_verified():
    a = tp.prove(export(["T1190"], summary=["T1190", "AML.T0051"], agentic=True), ATLAS_CAT)
    assert by_cat(a, "agentic_trigger_parity")[0]["verdict"] == "VERIFIED"
    assert any(c["path"] == "ARCH" and c["technique_id"] == "AML.T0051" for c in a["claims"])  # summary-level ATLAS is proven too


def test_non_agentic_has_no_parity_check():
    assert not by_cat(tp.prove(export(["T1190"]), ATLAS_CAT), "agentic_trigger_parity")


def test_agentic_atlas_catalog_missing_is_unverifiable_not_refuted():
    a = tp.prove(export(["T1190"], summary=["T1190", "AML.T0051"], agentic=True), CAT, loaded={"enterprise", "ics"})
    assert by_cat(a, "agentic_trigger_parity")[0]["verdict"] == "UNVERIFIABLE"


def test_threatmodel_agentic_flag_triggers_parity():
    t = tm()
    t["architecture_summary"] = {"is_agentic": True}
    assert by_cat(tp.prove(t, CAT), "agentic_trigger_parity")[0]["reason"] == "agentic_no_atlas"
    t2 = tm(); t2["governance"] = {"agentic": {"agent_autonomy_level": "supervised"}}
    assert by_cat(tp.prove(t2, CAT), "agentic_trigger_parity")


def test_coverage_path_technique_missing_from_summary_refuted():
    a = tp.prove(export(["T1190", "T1078"], summary=["T1190"]), CAT)
    assert by_cat(a, "coverage")[0]["reason"] == "not_in_summary"


def test_coverage_empty_path_unverifiable():
    a = tp.prove(export([], summary=["T1190"]), CAT)
    assert by_cat(a, "coverage")[0]["verdict"] == "UNVERIFIABLE"


def test_mitigation_unknown_and_deprecated_refuted_known_verified():
    base = dict(tm(), mitigations=[
        {"control_id": "M1030", "addresses_technique": ["T1190"]},
        {"control_id": "M9999", "addresses_technique": ["T1190"]},
        {"control_id": "M1234", "addresses_technique": ["T1190"]}])
    a = tp.prove(base, CAT, mitigations=MIT)
    reasons = [c["reason"] for c in by_cat(a, "mitigation_validity")]
    assert reasons == ["ok", "deprecated", "unknown_mitigation"]


def test_mitigation_addressing_technique_not_in_model_refuted():
    t = dict(tm(), mitigations=[{"control_id": "M1030", "addresses_technique": ["T1078"]}])
    assert by_cat(tp.prove(t, CAT, mitigations=MIT), "mitigation_validity")[0]["reason"] == "addresses_unknown_technique"


def test_mitigation_external_framework_unverifiable_and_gap_noted():
    t = dict(tm(), mitigations=[{"control_id": "NIST PR.AC-1", "addresses_technique": []}])
    a = tp.prove(t, CAT, mitigations=MIT)
    assert by_cat(a, "mitigation_validity")[0]["reason"] == "external_framework"
    assert not by_cat(a, "mitigation_coverage")  # nothing addressed -> no coverage claim to test


def test_mitigation_path_coverage_gap_unverifiable():
    t = dict(tm(), mitigations=[{"control_id": "M1030", "addresses_technique": ["T1190"]}])
    t["attack_paths"].append({"path_id": "P2", "technique_id": "T1078", "technique_name": "Valid Accounts", "tactic": "Persistence"})
    assert by_cat(tp.prove(t, CAT, mitigations=MIT), "mitigation_coverage")[0]["reason"] == "path_unmitigated"


def test_no_mitigations_key_emits_nothing():
    assert not by_cat(tp.prove(tm(), CAT, mitigations=MIT), "mitigation_validity")


def test_export_mitre_mitigations_checked():
    a = tp.prove(export(["T1190"], mitre=["M1030", "M1234"]), CAT, mitigations=MIT)
    assert [c["reason"] for c in by_cat(a, "mitigation_validity")] == ["ok", "unknown_mitigation"]


def test_aggregate_pass_at_k_vs_pass_pow_k():
    ok = {"arch": "a", "overall": "VERIFIED"}
    drift = {"arch": "a", "overall": "DRIFT"}
    bad = {"arch": "a", "overall": "REFUTED"}
    g = tp.aggregate([ok, bad, ok, {"arch": "b", "overall": "UNVERIFIABLE"}, drift])["archs"]
    assert g["a"] == {"k": 4, "passes": 3, "pass_at_k": True, "pass_pow_k": False}
    assert g["b"]["pass_pow_k"] is True  # UNVERIFIABLE is not a failure: no REFUTED claim
    r = tp.aggregate([ok, bad, {"arch": "b", "overall": "VERIFIED"}])
    assert r["pass_at_k_rate"] == 1.0 and r["pass_pow_k_rate"] == 0.5


# ── cvss_validity (TP-1) ─────────────────────────────────────────────────────

V98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 Critical


@pytest.mark.parametrize("vec,score", [
    (V98, 9.8), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0), ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
])
def test_cvss31_base_matches_first_reference_values(vec, score):
    assert tp.cvss31_base(vec) == score


def _cvss(severity, vector, fw=None, rationale=None):
    t = tm()
    t["findings"] = [{"finding_id": "F-1", "severity": severity, "severity_vector": vector, "severity_rationale": rationale}]
    a = tp.prove(t, CAT, loaded=ALL, frameworks=fw)
    return [c for c in a["claims"] if c["category"] == "cvss_validity"][0]


def test_cvss_tier_match_verified():
    assert _cvss("Critical", V98)["verdict"] == "VERIFIED"


def test_cvss_one_tier_apart_is_unverifiable_not_refuted():
    r = _cvss("High", V98)
    assert (r["verdict"], r["reason"]) == ("UNVERIFIABLE", "tier_adjusted")


def test_cvss_rated_far_below_vector_is_residual_risk_not_refuted():
    r = _cvss("Medium", V98)  # mitigation can lower severity at any distance; the rationale says so
    assert (r["verdict"], r["reason"]) == ("UNVERIFIABLE", "tier_adjusted")


def test_cvss_rated_two_tiers_above_vector_refuted():
    r = _cvss("Critical", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")  # 6.5 Medium
    assert (r["verdict"], r["reason"]) == ("REFUTED", "tier_mismatch")


def test_cvss_malformed_vector_refuted():
    assert _cvss("High", "CVSS:3.1/AV:N/AC:L")["reason"] == "malformed_vector"


def test_cvss_aivss_and_missing_vectors_are_not_refuted():
    assert _cvss("High", "AIVSS:1.0/X")["reason"] == "external_framework"
    assert _cvss("High", None)["reason"] == "no_claim"
    assert _cvss("High", "CVSS:3.0/AV:N")["reason"] == "unsupported_version"


def test_cvss_informational_accepts_zero_or_low():
    assert _cvss("Informational", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")["verdict"] == "VERIFIED"


# ── control_existence (TP-1) ─────────────────────────────────────────────────

FW = {
    "nist": {"subcategories": {"PR.AA-05": {"status": "current"}, "PR.AC-04": {"status": "withdrawn", "note": "Moved to PR.AA-05"}},
             "categories": {"PR.AA": "current", "PR.AC": "withdrawn"}},
    "cis": {"safeguards": ["6.3", "5.1"], "controls": ["5", "6"]},
}


def _ctl(cid, fw=FW):
    t = tm()
    t["mitigations"] = [{"control_id": cid, "addresses_technique": ["T1190"]}]
    a = tp.prove(t, CAT, loaded=ALL, frameworks=fw)
    return [c for c in a["claims"] if c["category"] == "control_existence"]


def test_nist_current_verified():
    assert _ctl("NIST CSF PR.AA-05")[0]["verdict"] == "VERIFIED"


def test_nist_csf11_id_is_padded_and_reported_withdrawn_not_refuted():
    r = _ctl("NIST CSF PR.AC-4")[0]
    assert (r["verdict"], r["reason"]) == ("UNVERIFIABLE", "withdrawn_in_2_0")
    assert "PR.AA-05" in r["evidence"]


def test_nist_invented_id_refuted():
    assert _ctl("NIST CSF PR.ZZ-99")[0]["reason"] == "unknown_control"


def test_nist_category_level_checked():
    assert _ctl("NIST CSF PR.AA")[0]["verdict"] == "VERIFIED"


def test_cis_safeguard_and_control():
    assert _ctl("CIS Control 6.3")[0]["verdict"] == "VERIFIED"
    assert _ctl("CIS Control 6.9")[0]["verdict"] == "REFUTED"
    assert _ctl("CIS Control 5")[0]["verdict"] == "VERIFIED"


def test_framework_catalog_missing_is_unverifiable_not_refuted():
    assert _ctl("NIST CSF PR.AA-05", fw=None)[0]["reason"] == "catalog_not_loaded"


def test_other_frameworks_not_claimed_here():
    assert _ctl("CIS Kubernetes Benchmark 5.1") == []


def test_framework_control_not_double_reported_as_mitigation_validity():
    t = tm()
    t["mitigations"] = [{"control_id": "NIST CSF PR.AA-05", "addresses_technique": ["T1190"]}]
    a = tp.prove(t, CAT, loaded=ALL, frameworks=FW)
    assert not [c for c in a["claims"] if c["category"] == "mitigation_validity" and c["technique_id"] == "NIST CSF PR.AA-05"]


def test_cvss4_without_the_lookup_table_is_unverifiable_not_refuted():
    r = _cvss("High", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert (r["verdict"], r["reason"]) == ("UNVERIFIABLE", "catalog_not_loaded")


# ── CVSS v4.0 (port of FIRST's calculator; validated against 106,670 reference vectors, 0 mismatches) ──

REAL_FW = tp.load_frameworks(ROOT / "policies/frameworks")
LK4 = REAL_FW["cvss4"]["lookup"]
V4_10 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"


def test_cvss4_lookup_table_is_complete():
    assert len(LK4) == 270 and all(0 <= v <= 10 for v in LK4.values())


@pytest.mark.parametrize("vec,score", [
    (V4_10, 10.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:L/SC:N/SI:H/SA:L", 9.2),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:N/VI:H/VA:L/SC:N/SI:N/SA:L", 5.7),  # exact tie: float noise must not round it to 5.6
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/CR:H/IR:H/AR:H", 7.3),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:N/AU:N/R:A/V:D/RE:L/U:Clear", 7.3),
])
def test_cvss40_matches_reference_scores(vec, score):
    assert tp.cvss40_score(vec, LK4) == score


@pytest.mark.parametrize("vec", [
    "CVSS:4.0/AV:N/AC:L",                                                              # base metrics missing
    "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",                 # invalid value
    V4_10 + "/AV:N",                                                                   # duplicate metric
    V4_10 + "/ZZ:H",                                                                   # unknown metric
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                                    # wrong version
])
def test_cvss40_malformed_is_none(vec):
    assert tp.cvss40_score(vec, LK4) is None


def test_cvss4_finding_is_scored_and_compared_like_3_1():
    assert _cvss("Critical", V4_10, REAL_FW)["verdict"] == "VERIFIED"
    r = _cvss("High", V4_10, REAL_FW)
    assert (r["verdict"], r["reason"]) == ("UNVERIFIABLE", "tier_adjusted")
    assert _cvss("Low", "CVSS:4.0/AV:N", REAL_FW)["reason"] == "malformed_vector"


def test_cvss4_rated_two_tiers_above_the_vector_is_refuted():
    low = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert tp.cvss40_score(low, LK4) < 4
    assert _cvss("High", low, REAL_FW)["reason"] == "tier_mismatch"


def test_stated_residual_or_adjusted_makes_the_gap_checkable():
    r = _cvss("Medium", V98, rationale="Residual risk after WAF and rate limiting")
    assert (r["verdict"], r["reason"]) == ("VERIFIED", "adjustment_stated")
    r = _cvss("Medium", V98, rationale="The service is exposed")
    assert (r["verdict"], r["reason"]) == ("UNVERIFIABLE", "tier_adjusted")


def test_stating_adjusted_does_not_excuse_a_rating_two_tiers_above_the_vector():
    r = _cvss("Critical", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", rationale="adjusted for impact")  # 6.5 Medium
    assert (r["verdict"], r["reason"]) == ("REFUTED", "tier_mismatch")


FW_ART = {**FW, "csa_art": {"categories": {"4.2": "Checker-Out-of-the-Loop"}, "subsections": ["4.2.1", "4.4.8"]}}


def test_csa_art_subsection_exists_category_is_not_a_control_and_unknown_is_refuted():
    ok, cat, bad = (_ctl(c, fw=FW_ART)[0] for c in ("CSA ART 4.4.8", "CSA ART 4.2", "CSA ART 2.1"))
    assert ok["verdict"] == "VERIFIED"
    assert (cat["verdict"], cat["reason"]) == ("UNVERIFIABLE", "csa_art_category") and "Checker-Out-of-the-Loop" in cat["evidence"]
    assert (bad["verdict"], bad["reason"]) == ("REFUTED", "unknown_control")
    assert _ctl("CSA ART 4.4.8", fw=None)[0]["reason"] == "catalog_not_loaded"


def test_sp800_53_current_withdrawn_unknown_and_revision_rules():
    fw = tp.load_frameworks(tp.DEFAULT_FRAMEWORKS)
    def v(cid):
        r = tp.check_controls({"mitigations": [{"control_id": cid}]}, fw)
        return [(x["verdict"], x["reason"]) for x in r]
    assert v("NIST SP 800-53 AC-6") == [("VERIFIED", "ok")]
    assert v("NIST SP 800-53 AC-2(1)") == [("VERIFIED", "ok")]
    assert v("NIST SP 800-53 AC-02") == [("VERIFIED", "ok")]
    assert v("NIST SP 800-53 XX-9") == [("REFUTED", "unknown_control")]
    assert v("NIST SP 800-53 SA-14") == [("UNVERIFIABLE", "withdrawn_in_rev5")]  # no revision named: not false
    assert v("NIST SP 800-53 Rev 5 SA-14") == [("REFUTED", "withdrawn")]
    assert v("NIST SP 800-53 Rev 4 AC-6") == [("UNVERIFIABLE", "sp800_53_rev4")]
    assert v("NIST SP 800-53 Rev 5") == [] and v("NIST 800-53") == []  # not an ID: no claim


def test_csa_ccm_in_subset_verified_absent_is_unverifiable_not_false():
    fw = tp.load_frameworks(tp.DEFAULT_FRAMEWORKS)
    def v(cid):
        return [(x["verdict"], x["reason"]) for x in tp.check_controls({"mitigations": [{"control_id": cid}]}, fw)]
    assert v("CSA LOG-04") == [("VERIFIED", "ok")]
    assert v("CSA CCM LOG-04") == [("VERIFIED", "ok")]
    assert v("CSA LOG-99") == [("UNVERIFIABLE", "ccm_not_in_subset")]  # subset catalog: absence is not falsity
    assert v("CSA ART 4.1.6") == [("VERIFIED", "ok")]  # ART IDs are not CCM IDs
