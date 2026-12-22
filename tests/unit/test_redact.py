"""LG-4 / LG-5 (Entry 329): secrets are removed from model input and from the export bundle."""
import json

import pytest

from agentic import redact

KEY = "canary0123456789abcdef0123456789ab"


@pytest.fixture(autouse=True)
def _cfg(tmp_path, monkeypatch):
    monkeypatch.delenv("TA_REDACT", raising=False)
    env = tmp_path / ".env"
    env.write_text(f"REAL_API_KEY={KEY}\nSHORT_KEY=abc\nNAME=plainvalue1234567890\n")
    redact.configure(env_files=[env])
    yield
    redact.configure(env_files=None)


def test_value_from_env_is_replaced_and_labelled_by_name_not_value():
    out, labels = redact.redact_text(f"db password {KEY} end")
    assert KEY not in out and "[REDACTED:REAL_API_KEY]" in out and labels == ["REAL_API_KEY"]


def test_tool_call_arguments_and_other_message_fields_are_redacted():
    """Review finding (Entry 332): only content was cleaned; tool_calls and function_call went to the provider as they were."""
    tok = "ghp_" + "A1b2C3d4E5" * 3 + "F6g7H8"
    msgs = [{"role": "assistant", "content": "x", "tool_calls": [{"function": {"name": "f", "arguments": "Bearer " + tok}}], "function_call": {"arguments": tok}}]
    out = json.dumps(redact.redact_messages(msgs))
    assert tok not in out and "tool_calls" in out
    assert tok in json.dumps(msgs)  # the input is not mutated


def test_policy_is_parsed_once_not_once_per_string(monkeypatch):
    """Review finding (Entry 332): the policy file was parsed on every call (about 4 ms each)."""
    redact.redact_text("warm up")
    calls = []
    real = redact.yaml.safe_load
    monkeypatch.setattr(redact.yaml, "safe_load", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    for _ in range(20):
        redact.redact_text("some harmless text")
    assert len(calls) == 0


def test_a_name_defined_twice_redacts_both_values(tmp_path):
    """Found by the Betterleaks bake-off (Entry 332): the earlier LANGSMITH value was shadowed by the later line and never redacted."""
    first, second = "dup-first-AbCdEf0123456789ZyXw", "dup-second-ZyXwVu9876543210AbCd"
    env = tmp_path / ".env"
    env.write_text(f"DUP_API_KEY={first}\nDUP_API_KEY={second}\n")
    redact.configure(env_files=[str(env)])
    try:
        out, labels = redact.redact_text(f"a {first} b {second} c")
    finally:
        redact.configure(env_files=[])
    assert first not in out and second not in out and "DUP_API_KEY" in labels


def test_short_values_and_non_secret_names_are_left_alone():
    s = "abc plainvalue1234567890"
    assert redact.redact_text(s) == (s, [])


def test_json_escaped_variant_is_replaced():
    k2 = "ab/cd" + KEY
    redact.configure(extra_values=[("X_API_KEY", k2)])
    out, _ = redact.redact_text(json.dumps({"v": k2}))
    assert k2 not in out and "ab\\/cd" not in out


def test_key_shape_not_in_env_is_replaced():
    out, labels = redact.redact_text("token sk-or-v1-" + "a" * 40)
    assert "sk-or-v1-" not in out and labels == ["openrouter"]


def test_messages_string_and_parts_are_cleaned_and_input_not_mutated():
    msgs = [{"role": "user", "content": f"key {KEY}"}, {"role": "user", "content": [{"type": "text", "text": f"k {KEY}"}]}]
    out = redact.redact_messages(msgs)
    assert KEY not in json.dumps(out) and KEY in json.dumps(msgs)


def test_object_values_cleaned_keys_kept():
    obj, labels = redact.redact_obj({"a": [f"x {KEY}", 3, None], "b": {"c": KEY}})
    assert KEY not in json.dumps(obj) and set(obj) == {"a", "b"} and obj["a"][1:] == [3, None]


def test_switch_off_passes_text_through(monkeypatch):
    monkeypatch.setenv("TA_REDACT", "0")
    assert redact.redact_text(KEY) == (KEY, [])


def test_fails_closed_when_policy_unreadable(monkeypatch, tmp_path):
    monkeypatch.setattr(redact, "POLICY_PATH", tmp_path / "missing.yaml")
    with pytest.raises(redact.RedactionError):
        redact.redact_text("anything")


def test_model_call_receives_clean_messages(monkeypatch):
    import litellm
    from agentic.llm_client import LLMClient
    seen = {}

    def spy(**kw):
        seen["m"] = json.dumps(kw["messages"])
        raise RuntimeError("stop")

    monkeypatch.setattr(litellm, "completion", spy)
    c = LLMClient.__new__(LLMClient)
    cfg = type("C", (), {"provider": type("P", (), {"value": "openrouter"})(), "api_key": None, "extra_headers": None,
                         "endpoint": None, "region": None})()
    with pytest.raises(Exception):
        c._call_litellm(model="openrouter/x", messages=[{"role": "user", "content": KEY}], config=cfg)
    assert "m" in seen and KEY not in seen["m"]


def test_export_bundle_is_redacted(tmp_path, monkeypatch):
    """A secret typed into a diagram node label reaches the export; with redaction on it must not.

    The test proves its own path: with redaction off the same label MUST appear in the bundle, otherwise the test says
    nothing (the first version planted a field that never reached the export and passed either way; CR-2 found it)."""
    import shutil
    from pathlib import Path
    src = Path("report/03_aws_3tier")
    mmd = Path("tests/data/architectures/03_aws_3tier.mmd")
    if not (src / "ground_truth.json").exists() or not mmd.exists():
        pytest.skip("report/03_aws_3tier or its diagram not present")
    from chatbot.modules.ground_truth_generator import generate_ground_truth
    from chatbot.modules.ta_exporter import build_export
    m = tmp_path / "a.mmd"
    m.write_text(mmd.read_text().replace("[(RDS Database)]", f"[(RDS Database {KEY})]", 1))
    rd = tmp_path / "rd"
    shutil.copytree(src, rd)
    gt = generate_ground_truth(str(m), use_llm=False, enable_ssp=False, architecture_name="03_aws_3tier")
    (rd / "ground_truth.json").write_text(json.dumps(gt, default=str))
    monkeypatch.setenv("TA_REDACT", "0")
    assert KEY in json.dumps(build_export("t", rd), default=str), "control: the label must reach the export when redaction is off"
    monkeypatch.delenv("TA_REDACT")
    assert KEY not in json.dumps(build_export("t", rd), default=str)


# --- review round 2 (Entry 332) ---------------------------------------------------------------------------------

def test_inline_comment_and_quotes_in_env_do_not_hide_the_value(tmp_path):
    env = tmp_path / ".env2"
    env.write_text("FOO_API_KEY=abcdefghijklmnop1234567890 # prod key\nBAR_API_KEY='qrstuvwxyz0987654321abcd'\n")
    redact.configure(env_files=[env])
    out, labels = redact.redact_text("a abcdefghijklmnop1234567890 b qrstuvwxyz0987654321abcd")
    assert "abcdefghijklmnop1234567890" not in out and "qrstuvwxyz0987654321abcd" not in out and sorted(labels) == ["BAR_API_KEY", "FOO_API_KEY"]


def test_rotated_env_value_under_same_name_is_picked_up(monkeypatch):
    monkeypatch.setenv("ZZ_API_KEY", "envvalue-one-1234567890abc")
    assert "[REDACTED:ZZ_API_KEY]" in redact.redact_text("envvalue-one-1234567890abc")[0]
    monkeypatch.setenv("ZZ_API_KEY", "envvalue-two-1234567890abc")
    assert "[REDACTED:ZZ_API_KEY]" in redact.redact_text("envvalue-two-1234567890abc")[0]


def test_unsupported_message_types_fail_closed_and_objects_are_converted():
    with pytest.raises(redact.RedactionError):
        redact.redact_messages("a string")
    with pytest.raises(redact.RedactionError):
        redact.redact_messages([object()])

    class Msg:
        def model_dump(self):
            return {"role": "user", "content": "k " + KEY}
    out = redact.redact_messages(tuple([Msg()]))
    assert KEY not in json.dumps(out)


def test_suspicious_does_not_blow_up_on_long_separator_runs():
    import time
    from agentic.redact import suspicious
    t = time.time()
    suspicious("a-" * 30000)
    suspicious("a_" * 30000)
    assert time.time() - t < 2


def test_placeholder_words_need_a_boundary():
    from agentic.redact import suspicious
    assert suspicious("admin password=trueBluePass99")
    assert not suspicious("password=true")
    assert not suspicious("password=changeme")
