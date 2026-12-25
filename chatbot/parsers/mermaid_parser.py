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


# Every repeat below is bounded and lines are capped: diagrams arrive from users, and
# unbounded patterns here once took 14 s on one 2,000-character line.
_MAX_LINE = 10_000
_ID = r'\w{1,100}(?:[-.]\w{1,100}){0,8}'
_NODE_ID = re.compile(_ID)
# Longest openings first, so ((x)) is not read as (x). A trailing "_" marks a quoted variant.
_SHAPES = [
    ('circle', r'\(\(\(?', r'.{1,2000}?', r'\)?\)\)'),
    ('cylinder', r'\[\(', r'.{1,2000}?', r'\)\]'),
    ('stadium', r'\(\[', r'.{1,2000}?', r'\]\)'),
    ('subroutine', r'\[\[', r'.{1,2000}?', r'\]\]'),
    ('hexagon', r'\{\{', r'.{1,2000}?', r'\}\}'),
    ('rectangle_', r'\["', r'.{1,2000}?', r'"\]'),
    ('rectangle', r'\[', r'[^\]]{1,2000}', r'\]'),
    ('rounded_', r'\("', r'.{1,2000}?', r'"\)'),
    ('rounded', r'\(', r'[^)]{1,2000}', r'\)'),
    ('diamond', r'\{', r'[^}]{1,2000}', r'\}'),
    ('asymmetric_', r'>"', r'.{1,2000}?', r'"\]'),
    ('asymmetric', r'>', r'[^\]]{1,2000}', r'\]'),
]
_SHAPE_NAMES = [name for name, *_ in _SHAPES]
_NODE_TOKEN = (
    rf'(?<!\w)(?P<id>{_ID})(?:'
    + '|'.join(f'{opening}(?P<{name}>{body}){closing}' for name, opening, body, closing in _SHAPES)
    + ')'
)
_LINK_TOKEN = (
    r'(?P<op>'
    r'<?--(?![->.])(?![xo][\s|])(?P<t1>.{1,200}?)-{2,20}[->]'   # -- text -->
    r'|<?-\.(?![->])(?P<t2>.{1,200}?)\.{1,10}->?'              # -. text .->
    r'|<?==(?![=>])(?P<t3>.{1,200}?)={2,20}[=>]'                # == text ==>
    r'|<?-\.{1,10}->?|<?={2,20}>?|<?-{2,20}>|-{3,20}|--[xo](?=\s|\|)'
    r')(?:\s{0,10}\|(?P<pipe>[^|]{0,300})\|(?:---)?)?'
)
# Read left to right, so text inside a node label or a link label is never read as anything else
_TOKEN = re.compile(f'{_NODE_TOKEN}|{_LINK_TOKEN}')
_HEADER = re.compile(r'(?:flowchart(?:-elk)?|graph)(?=\s|;|$)')
_LINK_LIKE = re.compile(r'--|==|-\.')
# A shape or @{...} that was opened on a line but not read as a node
_UNREAD_SHAPE = re.compile(r'\w[\[({]|@\{')
_KEYWORD_AS_NODE = re.compile(r'\w+\s{0,10}(?:--|==|-\.|<-|:::|&)')
_ACC_BLOCK = re.compile(r'accDescr\s{0,10}\{')
_ACC_LINE = re.compile(r'acc(?:Title|Descr)\s{0,10}:')
# Written by ArchitectureGraph.to_mmd() so lines an adapter could not read survive the round trip
UNREAD_MARK = '%% ta-unread:'
_NOTHING_READ = 'no component could be read from this diagram'
_NOT_STRUCTURE = {'style', 'classDef', 'class', 'click', 'linkStyle', 'direction', 'title', 'accTitle', 'accDescr'}


class MermaidParser:
    """Parse Mermaid flowchart syntax into graph representation."""

    def __init__(self):
        self.nodes = {}  # {node_id: {label, shape, subgraph}}
        self.edges = []  # [{source, target, label}]
        self.subgraphs = {}  # {name: [node_ids]}
        self.direction = None  # TB, LR, etc.
        self.unread_lines = []  # lines that look like links but could not be read
        self._defined = set()  # nodes written with a shape, not just mentioned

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
        self._defined = set()

        lines = mermaid_text.strip().split('\n')
        current_subgraph = None
        lines = [line.strip() for line in lines]
        # Front matter and accDescr blocks are prose. Skip one only if it really closes;
        # otherwise the rest of the diagram would vanish without a word.
        if lines[0] == '---' and '---' in lines[1:]:
            lines = lines[lines.index('---', 1) + 1:]
        last_brace = max((i for i, line in enumerate(lines) if '}' in line), default=-1)
        in_block = False

        for index, line in enumerate(lines):
            if in_block:
                if '}' not in line:
                    continue
                # As in Mermaid, the first closing brace ends the block; read what follows it
                in_block, line = False, line.partition('}')[2].strip()

            # Skip empty lines and comments
            if line.startswith(UNREAD_MARK):
                self.unread_lines.append(line[len(UNREAD_MARK):].strip())
                continue
            if not line or line.startswith('%%') or line == '---' or _ACC_LINE.match(line):
                continue

            block = _ACC_BLOCK.match(line)
            if block:
                rest = line[block.end():]
                if '}' in rest:
                    line = rest.partition('}')[2].strip()
                    if not line:
                        continue
                elif last_brace > index:
                    in_block = True
                    continue
                else:
                    self.unread_lines.append(line)
                    continue

            # Parse flowchart direction
            if _HEADER.match(line):
                self.direction = self._parse_direction(line.split(';')[0])
                # Statements after the header are not parsed; say so rather than drop them
                after = line.partition(';')[2].strip()
                if after and not after.startswith('%%'):
                    self.unread_lines.append(line)
                continue

            # Parse subgraph start
            if line.split()[0] == 'subgraph':
                current_subgraph = self._parse_subgraph_start(line)
                continue

            # Parse subgraph end
            if line == 'end':
                current_subgraph = None
                continue

            # Styling and interaction lines carry no structure. A component may share the
            # keyword's name (title --> B), so skip only when no link follows the word.
            if line.split()[0] in _NOT_STRUCTURE and not _KEYWORD_AS_NODE.match(line):
                continue

            self._parse_statement(line.rstrip(';'), current_subgraph)

        # Backstop for losses no rule above foresaw: text in, no components out
        if not self.nodes and any(
                line and not line.startswith('%%') and not _HEADER.match(line) for line in lines):
            self.unread_lines.append(_NOTHING_READ)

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
        """
        Record a node written with a shape; this overrides a bare mention seen earlier.

        Writing the shape again elsewhere must not move the node out of its subgraph.
        """
        known = self.nodes.get(node_id, {}).get("subgraph")
        subgraph = known if known and (node_id in self._defined or not current_subgraph) else current_subgraph
        self._defined.add(node_id)
        if known and known != subgraph and node_id in self.subgraphs.get(known, {}).get("nodes", []):
            self.subgraphs[known]["nodes"].remove(node_id)
        self.nodes[node_id] = {"label": label, "shape": shape, "subgraph": subgraph}
        members = self.subgraphs.get(subgraph, {}).get("nodes")
        if members is not None and node_id not in members:
            members.append(node_id)

    def _parse_statement(self, line: str, current_subgraph: Optional[str] = None):
        """
        Read one line: node definitions, links, or both.

        Handles definitions written inside a link (A[x] --> B[(y)]), chains
        (A --> B --> C), groups (A --> B & C), solid, dotted and thick links,
        and both label styles (-->|text| and -- text -->). A line that looks
        like a link but cannot be read in full, or is too long to read safely,
        is kept in unread_lines and contributes no links.
        """
        if len(line) > _MAX_LINE:
            self.unread_lines.append(f"{line[:120]}... ({len(line)} characters)")
            return

        links, segments, current, end = [], [], "", 0
        for token in _TOKEN.finditer(line):
            current += line[end:token.start()]
            end = token.end()
            if token.group('id'):
                shape = next(name for name in _SHAPE_NAMES if token.group(name) is not None)
                self._define_node(token.group('id'), token.group(shape), shape.rstrip('_'), current_subgraph)
                current += token.group('id')
            else:
                links.append(token)
                segments.append(current)
                current = ""
        segments.append(current + line[end:])

        if not links:
            if _LINK_LIKE.search(segments[0]) or _UNREAD_SHAPE.search(segments[0]):
                self.unread_lines.append(line)
            return

        groups = []
        for segment in segments:
            ids = [re.sub(r':::[\w-]+', '', part).strip() for part in segment.split('&')]
            if not all(_NODE_ID.fullmatch(i) for i in ids):
                self.unread_lines.append(line)
                return
            groups.append(ids)

        for link, sources, targets in zip(links, groups, groups[1:]):
            text = link.group('t1') or link.group('t2') or link.group('t3')
            label = link.group('pipe') if link.group('pipe') is not None else text and text.strip()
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
