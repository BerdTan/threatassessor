"""Faults the first FW-J answer keys exposed (Entry 340)."""

from chatbot.modules.atlas_helper import get_atlas_helper
from chatbot.modules.narrative_enricher import enrich_ground_truth
from chatbot.modules.threat_model_builder import _top_rapids_categories
from chatbot.modules.threat_report import _injection_check, _unpathed_components


def _gt():
    nodes = {
        "Internet": ("Internet Users", "circle"),
        "App1": ("App Server 1", "rectangle"),
        "App2": ("App Server 2", "rectangle"),
        "RDS": ("RDS Database", "cylinder"),
        "PaymentService": ("Payment Service", "rectangle"),
    }
    return {
        "metadata": {"parsed_nodes": {k: {"label": l, "shape": s} for k, (l, s) in nodes.items()}},
        "rapids_assessment": {"phishing": {"risk": 10}, "dos": {"risk": 90}},
        "expected_attack_paths": [
            {"id": "AP-1", "entry": "Internet", "target": "RDS", "path": ["Internet", "App1", "RDS"]}
        ],
    }


def _asset(target):
    gt = _gt()
    gt["expected_attack_paths"][0]["target"] = target
    enrich_ground_truth(gt)
    return gt["expected_attack_paths"][0]["risk_scenario"]["targeted_asset"]


def test_target_label_comes_from_the_node_and_is_never_low():
    assert "Data store" in _asset("RDS")
    assert "Sensitive asset" in _asset("PaymentService")
    assert "not stated" in _asset("App1")
    assert not any("Low-sensitivity" in _asset(n) for n in ("RDS", "App1", "PaymentService"))


def test_category_order_reads_the_engine_key():
    assert _top_rapids_categories(_gt()["rapids_assessment"], 1) == ["dos"]


def test_components_outside_every_path_are_listed():
    text = "\n".join(_unpathed_components(_gt()))
    assert "`App2`" in text and "`PaymentService`" in text and "`App1`" not in text


def test_injection_is_named_on_a_database_hop_only():
    gt = _gt()
    assert "injection" in _injection_check(gt["expected_attack_paths"][0], gt)
    assert _injection_check({"path": ["Internet", "App1"]}, gt) == ""


def test_retrieval_poisoning_is_mapped_for_vector_stores():
    assert "AML.T0070" in str(get_atlas_helper().get_techniques_by_component("vector_db"))
