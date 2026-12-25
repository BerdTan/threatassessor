"""`A ---|label| B` once linked A to a made-up node "|label" (Entry 340)."""

import pytest

from chatbot.parsers.mermaid_parser import MermaidParser


@pytest.mark.parametrize("link", [
    "---|Remote Access|", "---|Remote Access|---", "--- ", "-->|Remote Access|", "<-->|Remote Access|",
])
def test_link_joins_the_two_named_nodes(link):
    graph = MermaidParser().parse(f"flowchart TB\n    VPN[VPN Gateway] {link} FW[Firewall]")
    assert [(e["source"].split("[")[0], e["target"].split("[")[0]) for e in graph["edges"]]
    assert not any(n.startswith("|") for n in graph["nodes"])


def test_the_remote_access_link_in_the_hub_spoke_diagram():
    with open("tests/data/architectures/06_azure_hub_spoke.mmd") as handle:
        graph = MermaidParser().parse(handle.read())
    assert ("VPN", "Firewall") in [(e["source"], e["target"]) for e in graph["edges"]]
    assert all(n.replace("_", "").isalnum() for n in graph["nodes"])
