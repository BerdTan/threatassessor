"""Inputs the code review broke the parser with (Entry 340)."""

import time

import pytest

from chatbot.parsers.mermaid_parser import MermaidParser


def _parse(body):
    return MermaidParser().parse("flowchart TB\n" + body)


def _links(graph):
    return [(e["source"], e["target"]) for e in graph["edges"]]


@pytest.mark.parametrize("body", [
    "A -- " + " " * 100_000 + "x", "a" * 100_000, "A -- " * 400, "A -. " * 400,
    "A == " * 400, "a(" * 5000, "a[" * 5000, "a((" * 3000, "a{" * 5000, "-" * 10_000, "|" * 10_000, "-- |" * 2500,
], ids=range(12))
def test_no_line_stalls_the_parser(body):
    started = time.perf_counter()
    _parse(body)
    assert time.perf_counter() - started < 1.0


def test_an_overlong_line_is_reported():
    assert "characters" in _parse("A --> B" + " " * 20_000 + "C")["unread_lines"][0]


def test_a_long_label_is_kept_whole_for_the_injection_checks():
    label = "A" * 1500
    assert _parse(f"X[{label}] --> Y")["nodes"]["X"]["label"] == label


def test_a_pipe_inside_a_label_is_part_of_the_label():
    graph = _parse('A["API | v1"] --> B["DB | main"]')
    assert _links(graph) == [("A", "B")]
    assert graph["nodes"]["B"]["label"] == "DB | main"


@pytest.mark.parametrize("link", ["-- HTTPS(443) -->", "-. calls(v2) .->", "== uses x[0] ==>"])
def test_link_text_never_becomes_a_component(link):
    graph = _parse(f"A {link} B")
    assert set(graph["nodes"]) == {"A", "B"} and _links(graph) == [("A", "B")]
    assert graph["edges"][0]["label"] in link


@pytest.mark.parametrize("end", ["x", "o"])
def test_cross_and_circle_ends_keep_the_middle_node(end):
    assert _links(_parse(f"A --{end} B --> C")) == [("A", "B"), ("B", "C")]


def test_repeating_a_shape_keeps_the_subgraph():
    graph = _parse("subgraph Private\nDB[(Database)]\nend\nApp --> DB[(Database)]")
    assert graph["nodes"]["DB"]["subgraph"] == "Private"
    assert graph["subgraphs"]["Private"]["nodes"] == ["DB"]


@pytest.mark.parametrize("name", ["graphql", "flowchartSvc", "subgraphDB"])
def test_a_name_that_starts_like_a_keyword_is_still_read(name):
    assert _links(_parse(f"{name}[Service] --> db")) == [(name, "db")]
