"""Losses found by the third review of the parser: each once returned no component and no warning."""

from pathlib import Path

import pytest

from chatbot.adapters import mermaid as mermaid_adapter
from chatbot.adapters.crawler import RepoCrawler
from chatbot.parsers.mermaid_parser import MermaidParser


def _parse(body):
    return MermaidParser().parse(body)


@pytest.mark.parametrize("body", [
    "flowchart TB\naccDescr {\nthe flow }\nA --> B",
    "flowchart TB\naccDescr { one line } \nA --> B",
    "flowchart TB\naccDescr {\ntext\n} A --> B",
    "---\nflowchart TB\nA --> B",
    "---\ntitle: x\n---\nflowchart TB\nA --> B",
    "flowchart TB\naccDescr: maps {env to prod\nA --> B",
    "flowchart TB\naccDescr {\nnever closed\nA --> B",
    "flowchart TB\naccTitle: Payments(v2)\nA --> B",
])
def test_prose_never_swallows_or_invents_components(body):
    assert sorted(_parse(body)["nodes"]) == ["A", "B"]


def test_an_accdescr_block_that_never_closes_is_reported():
    assert _parse("flowchart TB\naccDescr {\nA --> B")["unread_lines"]


def test_a_definition_on_the_header_line_is_reported():
    graph = _parse("graph TD; DB[(Customer DB)]\nA --> B")
    assert graph["unread_lines"] == ["graph TD; DB[(Customer DB)]"]


def test_the_asymmetric_shape_is_a_component():
    graph = _parse("flowchart TB\nA>Audit queue]\nA --> B")
    assert graph["nodes"]["A"]["label"] == "Audit queue" and graph["unread_lines"] == []


@pytest.mark.parametrize("body", ["sequenceDiagram\nAlice->>Bob: hi", "flowchart TB\nstyle A fill:#f00"])
def test_text_that_yields_no_component_is_reported(body):
    assert _parse(body)["unread_lines"]


@pytest.mark.parametrize("body", ["", "flowchart TB", "flowchart TB\n%% nothing yet"])
def test_an_empty_diagram_is_not_reported(body):
    assert _parse(body)["unread_lines"] == []


def test_unread_lines_survive_the_rebuild_that_upload_and_crawl_do():
    graph = mermaid_adapter.MermaidAdapter().extract("flowchart TB\nA --> B\nC --> |x|", "a.mmd")
    assert _parse(graph.to_mmd())["unread_lines"] == ["C --> |x|"]


def test_a_queue_keeps_its_name_through_the_rebuild():
    graph = _parse('flowchart LR\n    q>"Events (Queue)"]')
    assert graph["nodes"]["q"]["label"] == "Events (Queue)"


def test_a_merged_crawl_keeps_unread_lines_from_every_file():
    extract = mermaid_adapter.MermaidAdapter().extract
    merged = RepoCrawler().merge_graphs([
        extract("flowchart TB\nA --> B", "a.mmd"),
        extract("flowchart TB\nC --> |x|", "b.mmd"),
    ])
    assert "C --> |x|" in _parse(merged.to_mmd())["unread_lines"]


def test_a_failed_parse_does_not_look_like_a_read(monkeypatch):
    def boom(path):
        raise OSError("disk")

    monkeypatch.setattr("chatbot.modules.ground_truth_generator.parse_mermaid_file", boom)
    graph = mermaid_adapter.MermaidAdapter().extract("flowchart TB\nA --> B", "a.mmd")
    assert graph.nodes == [] and graph.fidelity == 0.0 and graph.unread_lines
