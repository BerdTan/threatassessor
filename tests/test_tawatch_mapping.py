"""TAwatch mapping integrity: guards against silent label mismatches."""
import json
from pathlib import Path

import pytest

from chatbot.modules import tawatch as T

CORPUS = T.INCIDENTS_PATH


def test_norm_labels_repairs_comma_split_and_whitespace():
    raw = ["Reconnaissance", ' "Intrusion', ' Evasion & Persistence"', " Social Engineering"]
    assert T._norm_labels(raw) == [
        "Reconnaissance", "Intrusion, Evasion & Persistence", "Social Engineering"]


def test_canon_ignores_commas_quotes_case():
    assert T._canon('Intrusion, Evasion & Persistence') == T._canon('intrusion evasion & persistence')


def test_intrusion_evasion_persistence_reaches_high_for_pipeline_domains():
    inc = {"mitre_tactics": ["Persistence", "Stealth"],
           "taxonomy_cats": ["Intrusion, Evasion & Persistence"]}
    r = T.IncidentAdapter().adapt(inc)
    assert r["PER"] == "high" and r["SCT"] == "high" and r["QC"] == "high"


def test_out_of_scope_capability_maps_to_no_domain():
    r = T.IncidentAdapter().adapt({"taxonomy_cats": ["Multimodal Generation"], "mitre_tactics": []})
    assert r == {}


def test_ai_role_target_and_weapon():
    a = T.IncidentAdapter()
    assert a.ai_role({"headline": "Malicious MCP Server poisons agent tool metadata"}) == "target"
    assert a.ai_role({"headline": "Scam centre uses ChatGPT to write phishing"}) == "weapon"


@pytest.mark.skipif(not CORPUS.exists(), reason="corpus is gitignored; regenerate via export script")
def test_corpus_has_no_unmapped_labels():
    tw = T.TAwatch().load()
    assert tw._adapter.unmapped_labels(tw._incidents) == {"tactics": {}, "capabilities": {}}


@pytest.mark.skipif(not CORPUS.exists(), reason="corpus is gitignored")
def test_every_domain_can_reach_high_confidence():
    tw = T.TAwatch().load()
    reached = {d for cov in tw._coverage.values() for d, c in cov.items() if c == "high"}
    # SEC has no capability channel in the tables; known limitation, tracked in DECISIONS
    assert {"QC", "INJ", "EXF", "SCT", "MCP", "RES", "ABU", "AGT", "PER"} <= reached


# ── DETECT-INJ-010 structural signal (derived from TAwatch AI-as-target gap) ──
from chatbot.harness.governance import InhouseGovernanceAdapter  # noqa: E402

_VULN = """graph TD
Issue["GitHub Issue Body"] --> Agent["Claude Triage LLM"]
Agent --> Publish["npm publish"]
"""
_GATED = _VULN + 'Agent --> Review["Human Approval Gate"]\n'
_BENIGN = """graph TD
Client["Browser"] --> Agent["Claude LLM"]
Agent --> DB["Results Store"]
"""


def _sov(mmd):
    return InhouseGovernanceAdapter().check_input(mmd, "t.mmd").sovereignty


def test_inj010_fires_on_issue_to_agent_to_publish():
    assert _sov(_VULN)["untrusted_to_privileged_agent"] is True


def test_inj010_suppressed_by_approval_gate():
    assert _sov(_GATED)["untrusted_to_privileged_agent"] is False


def test_inj010_quiet_on_benign():
    assert _sov(_BENIGN)["untrusted_to_privileged_agent"] is False


# ── DETECT-INJ-011 / DETECT-RES-005 (hand-labelled TAwatch targets, Entry 257) ──────────────

_GROK = """graph TD
Reply["Public Reply Thread"] --> Assistant["Grok LLM Assistant"]
Assistant --> Post["Publish Public Post"]
"""
_GROK_MOD = _GROK.replace('Assistant --> Post', 'Assistant --> Mod["Link Scanner"]\nMod --> Post')
_GROK_BENIGN = """graph TD
Reply["Public Reply Thread"] --> Assistant["Summariser LLM"]
Assistant --> Store["Analytics Store"]
"""
_OPEN = """graph TD
Net["Internet"] --> Ollama["Ollama Inference Server (no auth)"]
"""
_OPEN_GW = """graph TD
Net["Internet"] --> GW["API Gateway with Auth"]
GW --> Ollama["Ollama Inference Server"]
"""
_OPEN_BOTH = _OPEN_GW + 'Net --> Ollama\n'
_OPEN_KEYED = """graph TD
Net["Internet"] --> Ollama["Ollama Inference Server (API key)"]
"""


def test_inj011_fires_on_reply_to_llm_to_public_post():
    assert _sov(_GROK)["untrusted_to_trusted_channel"] is True


def test_inj011_suppressed_by_link_scanner():
    assert _sov(_GROK_MOD)["untrusted_to_trusted_channel"] is False


def test_inj011_quiet_when_output_is_internal():
    assert _sov(_GROK_BENIGN)["untrusted_to_trusted_channel"] is False


def test_inj011_does_not_require_a_credentialed_sink():
    # Grokking has no credential; INJ-010 stays quiet while INJ-011 fires.
    s = _sov(_GROK)
    assert s["untrusted_to_privileged_agent"] is False and s["untrusted_to_trusted_channel"] is True


def test_res005_fires_on_direct_internet_to_inference_endpoint():
    assert _sov(_OPEN)["exposed_inference_endpoint"] is True


def test_res005_quiet_behind_gateway():
    assert _sov(_OPEN_GW)["exposed_inference_endpoint"] is False


def test_res005_still_fires_when_a_second_direct_path_exists():
    assert _sov(_OPEN_BOTH)["exposed_inference_endpoint"] is True


def test_res005_quiet_when_endpoint_declares_its_own_control():
    assert _sov(_OPEN_KEYED)["exposed_inference_endpoint"] is False


_EXEC = 'graph TD\nAgent["LLM Agent"] --> Interp["Python Code Interpreter"]\n'
_EXEC_SANDBOX = 'graph TD\nAgent["LLM Agent"] --> Interp["Code Execution Sandbox"]\n'
_EXEC_UNSANDBOXED = 'graph TD\nAgent["LLM Agent"] --> Interp["Code Execution without sandbox"]\n'
_EXEC_GATED = 'graph TD\nAgent["LLM Agent"] --> Box["Isolation Layer"]\nBox --> Interp["Python Code Interpreter"]\n'


def test_agt008_fires_on_agent_to_bare_interpreter():
    assert _sov(_EXEC)["unsandboxed_code_exec_nodes"]


def test_agt008_quiet_when_executor_declares_sandbox():
    assert _sov(_EXEC_SANDBOX)["unsandboxed_code_exec_nodes"] == []


def test_agt008_fires_when_label_says_no_sandbox():
    assert _sov(_EXEC_UNSANDBOXED)["unsandboxed_code_exec_nodes"]


def test_agt008_quiet_with_isolation_node_between():
    assert _sov(_EXEC_GATED)["unsandboxed_code_exec_nodes"] == []


_FIX = Path(__file__).parent / "data" / "detect_fixtures"


def _consumers(name):
    return _sov((_FIX / name).read_text())["unvalidated_output_consumer_nodes"]


def test_inj012_fires_on_llm_to_sql_executor():
    assert _consumers("sql_agent_unvalidated.mmd")


def test_inj012_fires_on_llm_to_html_renderer():
    assert _consumers("html_renderer_unescaped.mmd")


def test_inj012_quiet_with_validator_between():
    assert _consumers("sql_agent_validated.mmd") == []


def test_inj012_quiet_with_response_filter_between():
    assert _consumers("chatbot_response_filter.mmd") == []


def test_inj012_quiet_when_consumer_declares_control():
    assert _consumers("sql_agent_declared_control.mmd") == []


def test_inj012_documented_non_coverage_generic_web_ui():
    # Deliberate: a plain "Web UI" is not on the consumer list (Entry 272). If this starts firing,
    # the false-positive risk on ordinary chatbots has been taken on knowingly.
    assert _consumers("chatbot_plain_ui.mmd") == []


def test_agt008_and_inj012_do_not_overlap_on_sql_fixture():
    s = _sov((_FIX / "sql_agent_unvalidated.mmd").read_text())
    assert s["unsandboxed_code_exec_nodes"] == []


def _rag(name):
    return _sov((_FIX / name).read_text())["untrusted_retrieval_ingest_paths"]


def test_inj013_fires_through_embedding_service():
    assert _rag("rag_untrusted_ingest.mmd")


def test_inj013_fires_on_direct_user_upload_to_store():
    assert _rag("rag_user_uploads_direct.mmd")


def test_inj013_quiet_when_scanner_on_only_path():
    assert _rag("rag_ingest_scanned.mmd") == []


def test_inj013_fires_when_a_second_path_skips_the_scanner():
    assert _rag("rag_scanned_with_bypass.mmd")


def test_inj013_quiet_for_internal_source():
    assert _rag("rag_internal_source.mmd") == []


def test_inj013_quiet_when_store_feeds_no_llm():
    assert _rag("doc_store_no_llm.mmd") == []


def test_inj013_does_not_fire_on_llm_writeback_to_store():
    # LLM -> store is persistent-memory poisoning (T2.002), deliberately deferred (Entry 270/273).
    mmd = 'graph TD\nWeb["Web Pages"] --> Bot["LLM Agent"]\nBot --> VDB[("Vector Database")]\nVDB --> Bot\n'
    assert _sov(mmd)["untrusted_retrieval_ingest_paths"] == []


def _mem(name):
    return _sov((_FIX / name).read_text())["memory_writeback_paths"]


def test_inj014_fires_on_untrusted_input_to_memory_writer():
    assert _mem("memory_writeback_untrusted.mmd")


def test_inj014_quiet_when_validator_on_write_edge():
    assert _mem("memory_writeback_validated.mmd") == []


def test_inj014_quiet_when_input_is_internal():
    assert _mem("memory_writeback_internal_input.mmd") == []


def test_inj014_quiet_when_store_never_read_back():
    assert _mem("memory_writeonly_no_readback.mmd") == []


def test_inj014_does_not_fire_on_inj013_ingest_fixtures():
    # Ingest into a store (INJ-013) is not an LLM write-back; the two rules must not overlap.
    assert _mem("rag_untrusted_ingest.mmd") == []


def test_crosswalk_review_due_is_clock_driven():
    import importlib.util
    from datetime import date
    spec = importlib.util.spec_from_file_location(
        "check_crosswalk", Path(__file__).resolve().parents[1] / "scripts/validation/check_crosswalk.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cw = {"source": {"checked_at": "2026-11-01", "review_every_days": 30},
          "mappings": [{"status": "reviewed"}]}
    assert mod.review_due(cw, date(2026, 11, 20)) == []
    assert any("days old" in r for r in mod.review_due(cw, date(2026, 12, 1)))
    cw["mappings"].append({"status": "model_reviewed"})
    assert any("no human review" in r for r in mod.review_due(cw, date(2026, 11, 20)))
