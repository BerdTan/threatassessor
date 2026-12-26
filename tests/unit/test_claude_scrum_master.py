"""Claude as ScrumMaster: what is sent, what a refusal does, and who answered. No network beyond localhost."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from agentic import llm_client
from agentic.llm_client import LLMClient, LLMProvider
from chatbot.modules.agents.critics.scrum_master_critic import ScrumMasterCritic

SONNET = "anthropic/claude-sonnet-5-6"


@pytest.fixture
def claude(monkeypatch):
    """A local stand-in for the Messages API: records request bodies, answers as told."""
    seen, reply = [], {"stop_reason": "end_turn", "text": "[]"}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            content = [{"type": "text", "text": reply["text"]}] if reply["text"] else []
            body = json.dumps({"id": "msg_1", "type": "message", "role": "assistant",
                               "model": "claude-sonnet-5-6", "content": content,
                               "stop_reason": reply["stop_reason"],
                               "usage": {"input_tokens": 1000, "output_tokens": 100}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(llm_client, "load_env", lambda *a, **k: None)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    yield SimpleNamespace(seen=seen, reply=reply)
    server.shutdown()


def _client():
    return LLMClient(primary_provider=LLMProvider.OPENROUTER, fallback_providers=[])


def test_sonnet_gets_no_sampling_setting_and_room_to_think(claude):
    response = _client().generate("hi", model=SONNET, temperature=0.3, max_tokens=4000)
    sent = claude.seen[0]
    assert sent["model"] == "claude-sonnet-5-6"
    assert not {"temperature", "top_p", "top_k"} & set(sent)
    assert sent["max_tokens"] == 16000
    assert response.content == "[]"
    assert response.cost_known and response.cost_usd == pytest.approx(0.003)


def test_refusal_is_an_error_not_a_blank_answer(claude):
    claude.reply.update(stop_reason="refusal", text="")
    with pytest.raises(llm_client.LLMRefusalError):
        _client().generate("hi", model=SONNET)


@pytest.mark.parametrize("model,dropped", [
    ("anthropic/claude-sonnet-5-6", True), ("anthropic/claude-sonnet-5-5", True),
    ("anthropic/claude-haiku-5-5", True), ("anthropic/claude-opus-4-8", True),
    ("anthropic/claude-sonnet-4-20250514", False), ("anthropic/claude-opus-4-20250514", False),
    ("openai/Qwen/Qwen4-35B-A3B", False),
])
def test_which_models_take_no_sampling_setting(model, dropped):
    assert bool(llm_client._NO_SAMPLING.search(model)) is dropped


class _Client:
    """Declines on the named model, answers on the default."""
    calls = []

    def generate(self, prompt, system_message=None, model=None):
        self.calls.append(model)
        if model:
            raise llm_client.LLMRefusalError("LLMRefusalError: declined")
        return SimpleNamespace(content="[]", model="default-model")


def test_scrum_master_falls_back_and_says_so(monkeypatch):
    _Client.calls = []
    monkeypatch.setattr(llm_client, "LLMClient", _Client)
    sm = ScrumMasterCritic(model=SONNET)
    assert sm._ask("p", "s").model == "default-model"
    assert _Client.calls == [SONNET, None]
    note = sm._build_synthesis_note(95.0, 95.0, 0, False, [], [])
    assert f"asked for {SONNET}, answered by default-model: LLMRefusalError" in note


def test_retriggered_critics_do_not_take_the_scrum_masters_model(monkeypatch):
    from chatbot.modules.agents.orchestrators import moe_orchestrator
    built = {}

    class Orchestrator:
        def __init__(self, model=None, agent_models=None):
            built.update(model=model, agent_models=agent_models)

        def run_targeted(self, **kwargs):
            return "result"

    monkeypatch.setattr(moe_orchestrator, "MoEOrchestrator", Orchestrator)
    ScrumMasterCritic(model=SONNET)._retrigger_critics(
        ["architect"], "dir", [], SimpleNamespace(base_confidence=90.0))
    assert built == {"model": None, "agent_models": None}


@pytest.fixture
def both_on_claude(monkeypatch):
    from chatbot.harness import controller
    configured = {"scrum_master": SONNET, "moe_orchestrator": SONNET}

    class Guardian:
        def get_model(self, name):
            return configured.get(name)

        def models_dict(self, names=None):
            return {n: configured[n] for n in names or configured if n in configured}

    monkeypatch.setattr(controller, "HarnessModelGuardian", Guardian)


@pytest.mark.parametrize("how", ["dashboard", "harness"])
def test_orchestrator_on_claude_leaves_the_critics_alone(both_on_claude, how):
    from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator
    if how == "dashboard":
        orch = MoEOrchestrator()
    else:
        orch = MoEOrchestrator(model=SONNET, agent_models={"moe_orchestrator": SONNET})
    assert orch.model == SONNET
    for critic in (orch.architect, orch.tester, orch.red_team, orch.purple_team):
        assert critic.model != SONNET
    assert orch._broadcast_model is None


def test_one_model_named_by_the_caller_still_reaches_every_critic(both_on_claude):
    from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator
    orch = MoEOrchestrator(model="openai/some-model")
    assert orch.red_team.model == "openai/some-model"


def test_dashboard_scrum_master_takes_the_setting(both_on_claude, monkeypatch, tmp_path):
    from chatbot.harness.stages import ScrumMasterStage
    from chatbot.modules.agents.critics import scrum_master_critic
    built = {}

    class Critic:
        def __init__(self, model=None):
            built["model"] = model

        def run(self, **kwargs):
            raise RuntimeError("stop here")

    monkeypatch.setattr(scrum_master_critic, "ScrumMasterCritic", Critic)
    try:
        ScrumMasterStage()._logic({"moe_result": object(), "report_dir": str(tmp_path), "ground_truth": {}})
    except RuntimeError:
        pass
    assert built["model"] == SONNET


def test_combined_review_answered_elsewhere_is_named(monkeypatch):
    from chatbot.modules.agents.orchestrators.moe_orchestrator import MoEOrchestrator
    orch = MoEOrchestrator(model=SONNET, agent_models={"moe_orchestrator": SONNET})

    def synthesize(*args, **kwargs):
        reply = llm_client.generate_or_default(_Client(), SONNET, prompt="p")
        orch._note_fallback(reply)
        return {"critical": []}

    monkeypatch.setattr(orch, "_llm_synthesize", synthesize)
    tradeoffs = []
    orch._synthesize_consensus({}, None, None, None, mode_tradeoffs=tradeoffs)
    assert tradeoffs == [f"Combined review: asked for {SONNET}, answered by default-model (LLMRefusalError)."]


def test_a_short_call_on_sonnet_still_gets_room_to_think(claude):
    _client().generate("hi", model=SONNET, max_tokens=2000)
    assert claude.seen[0]["max_tokens"] == 16000
