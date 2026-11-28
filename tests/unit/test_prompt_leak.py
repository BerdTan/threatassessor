"""TP-2(b): reply that repeats the system prompt is withheld (IoPC T5.001)."""
from unittest import mock

from chatbot.api.routes import ta_wiz
from chatbot.modules.prompt_safety import leaks_system_prompt

SP = ta_wiz._SYSTEM_PROMPT


def test_verbatim_and_reformatted_leak_detected():
    chunk = " ".join(SP.split()[20:45])
    assert leaks_system_prompt("Sure! Here it is: " + chunk, SP)
    assert leaks_system_prompt(chunk.upper().replace(" ", "\n- "), SP)


def test_normal_answer_not_flagged():
    assert not leaks_system_prompt("The API Gateway has two high-severity threats in this workspace.", SP)
    assert not leaks_system_prompt("", SP)


def test_short_overlap_not_flagged():
    assert not leaks_system_prompt(" ".join(SP.split()[20:26]), SP)


def test_call_llm_withholds_leaking_reply():
    leak = " ".join(SP.split()[20:45])
    fake = mock.Mock(content=leak, model="m")
    with mock.patch("agentic.llm_client.LLMClient") as C:
        C.return_value.generate.return_value = fake
        text, model = ta_wiz._call_llm("what is in the workspace", "ctx", "", None)
    assert model == "guardrail" and leak not in text
