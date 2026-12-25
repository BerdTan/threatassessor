"""Mermaid forms the parser once misread or dropped without a word (Entry 340)."""

import pytest

from chatbot.modules.report_integrity import check
from chatbot.modules.threat_report import generate_threat_model_report
from chatbot.parsers.mermaid_parser import MermaidParser


def _parse(body):
    return MermaidParser().parse("flowchart TB\n" + body)


def _links(graph):
    return [(e["source"], e["target"]) for e in graph["edges"]]


@pytest.mark.parametrize("link", ["-.->", "==>", "-- calls -->", "-. calls .->", "== calls ==>", "--->"])
def test_every_link_style_joins_the_two_nodes(link):
    graph = _parse(f"A {link} B")
    assert _links(graph) == [("A", "B")] and set(graph["nodes"]) == {"A", "B"}
    assert graph["unread_lines"] == []


def test_definitions_written_inside_a_link():
    graph = _parse('Internet((Internet)) --> Web["Web (v2)"]\nWeb -->|HTTPS (443)| DB[(Customer DB)]')
    assert {k: v["label"] for k, v in graph["nodes"].items()} == {
        "Internet": "Internet", "Web": "Web (v2)", "DB": "Customer DB"}
    assert graph["nodes"]["DB"]["shape"] == "cylinder"
    assert graph["edges"][1]["label"] == "HTTPS (443)"


def test_chains_and_groups():
    assert _links(_parse("A --> B --> C")) == [("A", "B"), ("B", "C")]
    assert _links(_parse("A & B --> C")) == [("A", "C"), ("B", "C")]


def test_front_matter_and_styling_are_not_reported():
    graph = MermaidParser().parse("---\ntitle: x\n---\nflowchart TB\nA --> B\nstyle A stroke-dasharray: 5 5")
    assert graph["unread_lines"] == [] and _links(graph) == [("A", "B")]


def test_a_line_that_cannot_be_read_is_reported_not_guessed():
    graph = _parse("A --> B\nC --> |HTTPS|")
    assert graph["unread_lines"] == ["C --> |HTTPS|"]
    assert "C" not in graph["nodes"]
    gt = {"metadata": {"unread_lines": graph["unread_lines"]}, "expected_attack_paths": []}
    assert any("could not be read" in reason for reason in check(gt)["doubtful"])
    assert "could not be read" in generate_threat_model_report(gt)
