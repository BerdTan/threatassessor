"""The file a diagram is analysed from must not decide which controls it gets."""
import shutil
from pathlib import Path

from chatbot.modules.agents.analysts.threat_analyst import ThreatAnalyst

ARCHS = Path(__file__).resolve().parents[1] / "data" / "architectures"


def _controls(path, name=None):
    context = {"architecture_path": str(path), **({"architecture_name": name} if name else {})}
    data = ThreatAnalyst().execute(context).data
    return sorted(str(c.get("control")) for c in data["control_recommendations"])


def _diagram(tmp_path, text):
    path = tmp_path / "before.mmd"
    path.write_text(text)
    return path


def test_saved_copy_gets_the_same_controls(tmp_path):
    for name in ("03_aws_3tier", "14_container_orchestration"):
        copy = tmp_path / "before.mmd"
        shutil.copy(ARCHS / f"{name}.mmd", copy)
        assert _controls(copy, name) == _controls(ARCHS / f"{name}.mmd"), name


def test_cloud_group_label_is_read(tmp_path):
    path = _diagram(tmp_path, "flowchart TB\n  subgraph AWS_Cloud[AWS Cloud]\n    A[App] --> B[(Store)]\n  end\n")
    assert ThreatAnalyst()._is_cloud_architecture(str(path), {"architecture": "before"})


def test_cloud_words_are_whole_words(tmp_path):
    path = _diagram(tmp_path, "flowchart TB\n  %% moved off aws\n  A[Claims Desk] --> B[Leaks Register]\n")
    assert not ThreatAnalyst()._is_cloud_architecture(str(path), {"architecture": "before"})


def test_name_clue_is_the_architecture_name_not_the_file(tmp_path):
    path = _diagram(tmp_path, "flowchart TB\n  A[App] --> B[(Store)]\n")
    assert ThreatAnalyst()._is_cloud_architecture(str(path), {"architecture": "shop_aws"})
    assert ThreatAnalyst()._is_ai_architecture(str(path), {"architecture": "helpdesk_llm"})
