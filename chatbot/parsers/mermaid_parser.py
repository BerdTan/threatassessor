"""
Mermaid Parser - Deterministic graph extraction from Mermaid flowchart syntax.

This parser is the foundation of Phase 3A. It must work 100% of the time
without LLM dependency.

Supported syntax:
- flowchart TB/TD/LR/RL
- Nodes: [label], (label), ((label)), [(label)], {{label}}
- Edges: -->, ---, <-->, ---|label|-->
- Subgraphs: subgraph Name ... end

Key Design Principles:
1. Deterministic (no LLM, no randomness)
2. Robust (handles edge cases, special characters)
3. Validated (test with 20 diverse .mmd files)
"""

import re
from typing import Dict, List, Tuple, Optional


_ID = r'\w+(?:[-.]\w+)*'
_NODE_ID = re.compile(_ID)
# Longest openings first, so ((x)) is not read as (x). A trailing "_" marks a quoted variant.
_SHAPES = [
    ('circle', r'\(\(\(?(.+?)\)?\)\)'),
    ('cylinder', r'\[\((.+?)\)\]'),
    ('stadium', r'\(\[(.+?)\]\)'),
    ('subroutine', r'\[\[(.+?)\]\]'),
    ('hexagon', r'\{\{(.+?)\}\}'),
    ('rectangle_', r'\["(.+?)"\]'),
    ('rectangle', r'\[([^\]]+)\]'),
    ('rounded_', r'\("(.+?)"\)'),
    ('rounded', r'\(([^)]+)\)'),
    ('diamond', r'\{([^}]+)\}'),
]
_SHAPE_NAMES = [name for name, _ in _SHAPES]
_NODE = re.compile(
    rf'(?P<id>{_ID})(?:' + '|'.join(p.replace('(.+?)', f'(?P<{n}>.+?)', 1)
                                       .replace('([^\\]]+)', f'(?P<{n}>[^\\]]+)')
                                       .replace('([^)]+)', f'(?P<{n}>[^)]+)')
                                       .replace('([^}]+)', f'(?P<{n}>[^}}]+)')
                                  for n, p in _SHAPES) + ')'
)
_LINK = re.compile(
    r'(?P<op>'
    r'<?--(?![->.])\s*(?P<t1>[^|]+?)\s*-{2,}[->]'        # -- text -->
    r'|<?-\.(?![->])\s*(?P<t2>[^|]+?)\s*\.+->?'           # -. text .->
    r'|<?==(?![=>])\s*(?P<t3>[^|]+?)\s*={2,}[=>]'         # == text ==>
    r'|<?-\.+->?|<?={2,}>?|<?-{2,}>|-{3,}|--[xo](?=\s)'
    r')(?:\s*\|(?P<pipe>\d+)\|(?:---)?)?'
)
_LINK_LIKE = re.compile(r'--|==|-\.')
_NOT_STRUCTURE = {'style', 'classDef', 'class', 'click', 'linkStyle', 'direction', 'title', 'accTitle', 'accDescr'}


class MermaidParser:
    """Parse Mermaid flowchart syntax into graph representation."""

    def __init__(self):
        self.nodes = {}  # {node_id: {label, shape, subgraph}}
        self.edges = []  # [{source, target, label}]
        self.subgraphs = {}  # {name: [node_ids]}
        self.direction = None  # TB, LR, etc.
        self.unread_lines = []  # lines that look like links but could not be read

    def parse(self, mermaid_text: str) -> Dict:
        """
        Parse Mermaid flowchart into graph representation.

        Args:
            mermaid_text: Mermaid flowchart syntax

        Returns:
            {
                "nodes": {node_id: {label, shape, subgraph}},
                "edges": [{source, target, label}],
                "subgraphs": {name: [node_ids]},
                "direction": "TB"|"LR"|etc,
                "stats": {node_count, edge_count, subgraph_count}
            }
        """
        self.nodes = {}
        self.edges = []
        self.subgraphs = {}
        self.direction = None
        self.unread_lines = []

        lines = mermaid_text.strip().split('\n')
        current_subgraph = None

        for line in lines:
            line = line.strip()

            # Skip empty lines and comments
            if not line or line.startswith('%%'):
                continue

            # A bare "---" opens or closes Mermaid front matter
            if line == '---':
                continue

            # Parse flowchart direction
            if line.startswith('flowchart') or line.startswith('graph'):
                self.direction = self._parse_direction(line)
                continue

            # Parse subgraph start
            if line.startswith('subgraph'):
                current_subgraph = self._parse_subgraph_start(line)
                continue

            # Parse subgraph end
            if line == 'end':
                current_subgraph = None
                continue

            # Styling and interaction lines carry no structure
            if line.split()[0] in _NOT_STRUCTURE:
                continue

            self._parse_statement(line.rstrip(';'), current_subgraph)

        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "subgraphs": self.subgraphs,
            "direction": self.direction,
            "unread_lines": self.unread_lines,
            "stats": {
                "node_count": len(self.nodes),
                "edge_count": len(self.edges),
                "subgraph_count": len(self.subgraphs),
            }
        }

    def _parse_direction(self, line: str) -> str:
        """Extract flowchart direction (TB, LR, etc.)"""
        parts = line.split()
        if len(parts) >= 2:
            return parts[1].upper()
        return "TB"  # Default

    def _parse_subgraph_start(self, line: str) -> str:
        """Extract subgraph name."""
        # Format: subgraph Name or subgraph Name[Display Label]
        match = re.match(r'subgraph\s+(\w+)(?:\[(.*?)\])?', line)
        if match:
            subgraph_id = match.group(1)
            display_name = match.group(2) if match.group(2) else subgraph_id
            self.subgraphs[subgraph_id] = {
                "display_name": display_name,
                "nodes": []
            }
            return subgraph_id
        return None

    def _define_node(self, node_id: str, label: str, shape: str, current_subgraph: Optional[str]):
        """Record a node written with a shape; this overrides a bare mention seen earlier."""
        self.nodes[node_id] = {"label": label, "shape": shape, "subgraph": current_subgraph}
        if current_subgraph and current_subgraph in self.subgraphs:
            self.subgraphs[current_subgraph]["nodes"].append(node_id)

    def _parse_statement(self, line: str, current_subgraph: Optional[str] = None):
        """
        Read one line: node definitions, links, or both.

        Handles definitions written inside a link (A[x] --> B[(y)]), chains
        (A --> B --> C), groups (A --> B & C), solid, dotted and thick links,
        and both label styles (-->|text| and -- text -->). A line that looks
        like a link but cannot be read in full is kept in unread_lines and
        contributes no links, rather than inventing components.
        """
        # Set pipe labels aside so their text is never read as a node
        labels: List[str] = []

        def _stash(match):
            labels.append(match.group(1))
            return f"|{len(labels) - 1}|"

        text = re.sub(r'\|([^|]*)\|', _stash, line)

        def _take_node(match):
            shape = next(name for name in _SHAPE_NAMES if match.group(name) is not None)
            self._define_node(match.group('id'), match.group(shape), shape.rstrip('_'), current_subgraph)
            return match.group('id')

        text, defined = _NODE.subn(_take_node, text)
        links = list(_LINK.finditer(text))
        if not links:
            if not defined and _LINK_LIKE.search(text):
                self.unread_lines.append(line)
            return

        groups, start = [], 0
        for link in links + [None]:
            segment = text[start:link.start() if link else len(text)]
            ids = [re.sub(r':::\w+', '', part).strip() for part in segment.split('&')]
            if not all(_NODE_ID.fullmatch(i) for i in ids):
                self.unread_lines.append(line)
                return
            groups.append(ids)
            start = link.end() if link else start

        for link, sources, targets in zip(links, groups, groups[1:]):
            label = link.group('t1') or link.group('t2') or link.group('t3')
            if link.group('pipe') is not None:
                label = labels[int(link.group('pipe'))]
            for source in sources:
                for target in targets:
                    self._add_edge(source, target, label=label,
                                   bidirectional=link.group('op').startswith('<'),
                                   current_subgraph=current_subgraph)

    def _add_edge(self, source: str, target: str, label: Optional[str], bidirectional: bool, current_subgraph: Optional[str]):
        """Add edge to graph."""
        # Create nodes if they don't exist (edge-only definition)
        if source not in self.nodes:
            self.nodes[source] = {
                "label": source,  # Use ID as label
                "shape": "rectangle",
                "subgraph": current_subgraph
            }
            if current_subgraph and current_subgraph in self.subgraphs:
                self.subgraphs[current_subgraph]["nodes"].append(source)

        if target not in self.nodes:
            self.nodes[target] = {
                "label": target,  # Use ID as label
                "shape": "rectangle",
                "subgraph": current_subgraph
            }
            if current_subgraph and current_subgraph in self.subgraphs:
                self.subgraphs[current_subgraph]["nodes"].append(target)

        # Add edge
        edge = {
            "source": source,
            "target": target,
            "label": label,
            "bidirectional": bidirectional
        }
        self.edges.append(edge)

        # Add reverse edge if bidirectional
        if bidirectional:
            reverse_edge = {
                "source": target,
                "target": source,
                "label": label,
                "bidirectional": True
            }
            self.edges.append(reverse_edge)

    def get_adjacency_list(self) -> Dict[str, List[str]]:
        """
        Build adjacency list for graph traversal algorithms (BFS, DFS).

        Returns:
            {node_id: [neighbor_node_ids]}
        """
        adjacency = {node_id: [] for node_id in self.nodes.keys()}

        for edge in self.edges:
            source = edge["source"]
            target = edge["target"]

            if target not in adjacency[source]:
                adjacency[source].append(target)

        return adjacency


def parse_mermaid_file(file_path: str) -> Dict:
    """
    Parse Mermaid file and return graph representation.

    Args:
        file_path: Path to .mmd file

    Returns:
        Graph dict from MermaidParser.parse()
    """
    with open(file_path, 'r') as f:
        mermaid_text = f.read()

    parser = MermaidParser()
    return parser.parse(mermaid_text)


if __name__ == "__main__":
    # Test with simple example
    sample = """
flowchart TB
    Internet((Internet))
    ALB[Application Load Balancer]
    App[Application Server]
    DB[(Database)]

    Internet --> ALB
    ALB --> App
    App --> DB
"""

    parser = MermaidParser()
    result = parser.parse(sample)

    print("Nodes:", len(result["nodes"]))
    print("Edges:", len(result["edges"]))
    print("Direction:", result["direction"])

    for node_id, node_data in result["nodes"].items():
        print(f"  {node_id}: {node_data['label']} ({node_data['shape']})")

    for edge in result["edges"]:
        label_str = f" [{edge['label']}]" if edge['label'] else ""
        print(f"  {edge['source']} --> {edge['target']}{label_str}")
