"""
Ground Truth Generator - Architecture Security Validator

Generates validated ground truth labels for architecture diagrams using:
1. Deterministic parser (no LLM dependency, crowdsource-ready)
2. Control detection engine (keyword-based security control identification)
3. Attack path detection (graph-based path finding)
4. RAPIDS risk assessment (6 threat categories)
5. Optional LLM enhancement (attack narratives, missing controls)

This module is the foundation for validating our threat modeling engine
against real architectures and demonstrating robustness vs blind LLM usage.

Usage:
    # Parser-only (deterministic, no API key)
    truth = generate_ground_truth("architecture.mmd", use_llm=False)

    # LLM-enhanced (when API available)
    truth = generate_ground_truth("architecture.mmd", use_llm=True)
"""

import re
import json
import os
import logging
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from chatbot.parsers.mermaid_parser import parse_mermaid_file, MermaidParser
from chatbot.modules.mitre import MitreHelper, get_mitre_helper
from chatbot.modules.control_detection import (
    detect_controls_in_architecture,
    identify_missing_controls,
    calculate_control_coverage,
    map_controls_to_mitigations,
    has_authentication,
)
from chatbot.modules.scoring import (
    score_technique,
    score_mitigation,
    calculate_composite_score
)
from chatbot.modules.threat_driven_controls import extract_control_names
from chatbot.modules.rapids_driven_controls import generate_rapids_driven_controls
from chatbot.modules.self_validation import (
    run_self_validation,
    apply_confidence_adjustments
)
from chatbot.config import get_settings
from chatbot.modules.prompt_safety import sanitise_content

logger = logging.getLogger(__name__)


# ============================================================================
# ARCHITECTURE TYPE DETECTION
# ============================================================================

_AI_LABEL_RE = re.compile(
    r"\b(?:llm|vector|embedding|prompt|openai|claude|gpt|agentic|ai[ -]agent|language model|copilot)")


def detect_architecture_type(nodes: List[Dict], edges: List[Dict], subgraphs: List[Dict]) -> str:
    """
    Detect architecture type from components.

    Returns: "web_app", "cloud", "ai_system", "iot", "generic"
    """
    node_labels_lower = " ".join([n.get("label", "").lower() for n in nodes])

    # AI/LLM system indicators
    # A bare "agent" is NOT an AI signal: "Hybrid Join Agent", "CI Agent", "ImplantAgent" are not AI systems (Entry 263).
    if _AI_LABEL_RE.search(node_labels_lower):
        return "ai_system"

    # Web application indicators
    web_keywords = ["web server", "load balancer", "waf", "alb", "nginx", "apache"]
    if any(kw in node_labels_lower for kw in web_keywords):
        return "web_app"

    # Cloud indicators
    cloud_keywords = ["vpc", "subnet", "s3", "lambda", "azure", "gcp", "aws"]
    if any(kw in node_labels_lower for kw in cloud_keywords):
        return "cloud"

    # IoT indicators
    iot_keywords = ["sensor", "device", "gateway", "mqtt", "iot"]
    if any(kw in node_labels_lower for kw in iot_keywords):
        return "iot"

    return "generic"


# ============================================================================
# ATTACK PATH DETECTION (Graph Analysis + Keywords)
# ============================================================================

def calculate_node_degrees(edges: List[Dict]) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Calculate in-degree and out-degree for all nodes."""
    in_degree = {}
    out_degree = {}

    for edge in edges:
        source = edge.get("source")
        target = edge.get("target")

        if source:
            out_degree[source] = out_degree.get(source, 0) + 1
            in_degree.setdefault(source, 0)

        if target:
            in_degree[target] = in_degree.get(target, 0) + 1
            out_degree.setdefault(target, 0)

    return in_degree, out_degree


def find_entry_points(nodes: Dict[str, Dict], edges: List[Dict] = None) -> List[str]:
    """
    Find entry points using graph analysis + keywords.

    Entry points are:
    1. External sources (Internet, Public) - HIGH confidence
    2. Zero in-degree nodes (graph sources) - MEDIUM confidence
    3. User/workstation nodes (lateral entry) - MEDIUM confidence
    """
    entry_points = []

    # High-confidence keywords (external entry)
    high_keywords = ["internet", "external", "public", "attacker"]

    # Medium-confidence keywords (lateral entry / compromised)
    medium_keywords = ["user", "workstation", "laptop", "endpoint", "desktop", "client", "mobile"]

    # Also check for web servers as potential entry (internal pivot)
    # Note: plain "api" excluded — matches LLM API Gateway, API integrations (internal nodes)
    pivot_keywords = ["web server", "webserver", "web app", "webapp", "web ui",
                      "api gateway", "api server", "api endpoint", "portal"]

    # Keywords that indicate a data/backend node that should NOT be an entry point
    # even if the label contains a medium/pivot keyword
    backend_exclusions = ["database", " db", "db ", "store", "storage", "llm", "gateway",
                          "integration", "integrat", "audit", "session", "embedding",
                          "vector", "document", "bucket", "queue", "cache", "log"]

    # Calculate graph structure if edges provided
    in_degree = {}
    if edges:
        in_degree, _ = calculate_node_degrees(edges)

    for node_id, node_data in nodes.items():
        label_lower = node_data.get("label", node_id).lower()

        # Skip nodes that are clearly backend/data nodes
        is_backend = any(kw in label_lower for kw in backend_exclusions)
        # An agent that nothing feeds starts the calls; "LLM" in its name says what drives it,
        # not that it is a model behind something else (Entry 365)
        if edges and in_degree.get(node_id, 0) == 0 and "agent" in label_lower:
            is_backend = any(kw in label_lower for kw in backend_exclusions if kw != "llm")

        # High-confidence: External entry points (not gated by backend exclusion)
        if any(kw in label_lower for kw in high_keywords):
            entry_points.append(node_id)
            logger.debug(f"Entry point (external): {node_id}")

        # A VPN that nothing feeds is a way in, "Gateway" in its name or not (Entry 364)
        elif "vpn" in label_lower and edges and in_degree.get(node_id, 0) == 0:
            entry_points.append(node_id)
            logger.debug(f"Entry point (remote access): {node_id}")

        # Medium-confidence: User/endpoint — only if not a backend data node
        elif not is_backend and any(kw in label_lower for kw in medium_keywords):
            entry_points.append(node_id)
            logger.debug(f"Entry point (lateral): {node_id}")

        # Medium-confidence: Web servers (public-facing) — not backend
        elif not is_backend and any(kw in label_lower for kw in pivot_keywords):
            entry_points.append(node_id)
            logger.debug(f"Entry point (pivot): {node_id}")

        # Graph-based: Zero in-degree (external source) — not backend
        elif not is_backend and edges and in_degree.get(node_id, 0) == 0:
            entry_points.append(node_id)
            logger.debug(f"Entry point (graph-source): {node_id}")

    return entry_points


def find_sensitive_targets(nodes: Dict[str, Dict], edges: List[Dict] = None) -> List[str]:
    """
    Find sensitive targets using graph analysis + keywords.

    Targets are prioritized:
    1. Data stores (Database, Secrets) - HIGH priority
    2. Execution environments (Code, Admin) - HIGH priority
    3. File storage (FileServer, Cache, S3) - MEDIUM priority
    4. Zero out-degree nodes (sinks) - LOW priority
    """
    targets = []

    # High-priority keywords (critical assets)
    high_priority = [
        "database", "db", "secret", "key", "credential",
        "admin", "root", "token", "pii", "payment",
        "code execution", "code exec", "exec", "command",
        # AI/agentic system high-value targets
        "codeexecution", "code_execution", "sandbox",
        "session store", "sessionstore",
        "audit log", "auditlog",
        "vector db", "vectordb",
        "llm gateway", "llm api",
        "user db", "userdb",
    ]

    # Medium-priority keywords (valuable assets)
    medium_priority = [
        "file server", "fileserver", "file", "storage", "s3", "bucket",
        "cache", "backup", "data", "document", "vector",
        "api key", "config", "tool",
        # AI/agentic system medium-value targets
        "embedding", "document store", "documentstore",
        "web search", "websearch",
        "api integrat", "external api",
        "prompt", "llm",
    ]

    # Calculate graph structure if edges provided
    out_degree = {}
    if edges:
        _, out_degree = calculate_node_degrees(edges)

    for node_id, node_data in nodes.items():
        label_lower = node_data.get("label", node_id).lower()

        # High-priority: Critical data stores and execution
        if any(kw in label_lower for kw in high_priority):
            targets.append(node_id)
            logger.debug(f"Target (high-priority): {node_id}")

        # Medium-priority: File storage and caches
        elif any(kw in label_lower for kw in medium_priority):
            targets.append(node_id)
            logger.debug(f"Target (medium-priority): {node_id}")

        # Graph-based: Zero out-degree (terminal nodes / sinks)
        elif edges and out_degree.get(node_id, 0) == 0:
            # Only add if not already identified and looks like a meaningful target
            if node_id not in targets:
                # Filter out obvious non-targets (load balancers, proxies, gateways)
                if not any(kw in label_lower for kw in ["load balancer", "proxy", "gateway", "router", "firewall"]):
                    targets.append(node_id)
                    logger.debug(f"Target (graph-sink): {node_id}")

    return targets


def find_attack_paths_bfs(
    parser: MermaidParser,
    entry_points: List[str],
    targets: List[str],
    max_paths: int = 10,  # Increased from 5 to 10
    max_path_length: int = 8  # Limit path length to avoid cycles
) -> List[Dict]:
    """
    Find attack paths using BFS from entry points to sensitive targets.

    Finds multiple paths per entry-target pair (up to 2 paths each).

    Returns list of attack path dicts with:
        - id: AP-{n}
        - entry: Entry point node ID
        - target: Target node ID
        - path: List of node IDs from entry to target
        - hop_count: Number of hops
    """
    adjacency = parser.get_adjacency_list()
    attack_paths = []
    path_id = 1

    for entry in entry_points:
        if entry not in adjacency:
            # Check if entry has outgoing edges
            has_outgoing = any(entry == edge.get("source") for edge in parser.edges)
            if not has_outgoing:
                logger.debug(f"Skipping entry {entry} - no outgoing edges")
                continue

        for target in targets:
            if entry == target:
                continue

            # Find up to 2 paths per entry-target pair
            paths_found = 0
            max_per_pair = 2

            # BFS to find shortest paths (multiple)
            queue = [(entry, [entry])]
            visited_paths = set()

            while queue and paths_found < max_per_pair and len(attack_paths) < max_paths:
                current, path = queue.pop(0)

                # Skip if path too long (avoid cycles)
                if len(path) > max_path_length:
                    continue

                if current == target:
                    # Found path to target
                    path_tuple = tuple(path)
                    if path_tuple not in visited_paths:
                        visited_paths.add(path_tuple)
                        attack_paths.append({
                            "id": f"AP-{path_id}",
                            "entry": entry,
                            "target": target,
                            "path": path,
                            "hop_count": len(path) - 1
                        })
                        path_id += 1
                        paths_found += 1
                    continue

                # Explore neighbors
                for neighbor in adjacency.get(current, []):
                    if neighbor not in path:  # Avoid cycles within path
                        queue.append((neighbor, path + [neighbor]))

            if len(attack_paths) >= max_paths:
                break

        if len(attack_paths) >= max_paths:
            break

    return attack_paths


def _shortest_route(adjacency, starts, goals, avoid):
    """Shortest path from any start to any goal that stays off the avoided nodes, or None."""
    queue = [[s] for s in starts if s not in avoid]
    seen = {p[0] for p in queue}
    for path in queue:  # grows while we walk it
        if path[-1] in goals:
            return path
        for node in adjacency.get(path[-1], []):
            if node not in seen and node not in avoid:
                seen.add(node)
                queue.append(path + [node])
    return None


def cover_every_link(paths, adjacency, entry_points, targets):
    """Extra paths so that every link on a route from an entry point to a target is
    on at least one path (Entry 362). Ranking keeps one path per entry, target and
    length, which drops one of two app servers behind the same balancer."""
    used = {hop for p in paths for hop in zip(p["path"], p["path"][1:])}
    added = []
    for source in sorted(adjacency):
        for dest in adjacency[source]:
            if (source, dest) in used or source == dest:
                continue
            head = _shortest_route(adjacency, entry_points, {source}, {dest})
            tail = head and _shortest_route(adjacency, [dest], set(targets), set(head))
            if not tail:
                continue  # not on a route an attacker could take to a target
            path = head + tail
            used.update(zip(path, path[1:]))
            added.append({"entry": path[0], "target": path[-1], "path": path, "hop_count": len(path) - 1})
    return added


def calculate_path_criticality(
    attack_path: Dict,
    nodes: Dict[str, Dict],
    controls_present: List[str],
    all_edges: List[Dict]
) -> float:
    """
    Calculate criticality score for an attack path (0.0-1.0, higher = more critical).

    Factors:
    - Target sensitivity (database > file server > general)
    - Path length (shorter = more critical, easier to exploit)
    - Controls on path (fewer = more critical, less defended)
    - Entry point externality (internet > internal)
    """
    path = attack_path["path"]
    entry = attack_path["entry"]
    target = attack_path["target"]

    # Factor 1: Target sensitivity (0.0-1.0)
    target_label = nodes[target].get("label", "").lower()
    if any(kw in target_label for kw in ["database", "db", "secret", "credential"]):
        target_score = 1.0  # Critical
    elif any(kw in target_label for kw in ["admin", "root", "key", "token"]):
        target_score = 0.9  # High
    elif any(kw in target_label for kw in ["code execution", "exec", "command"]):
        target_score = 0.85  # High
    elif any(kw in target_label for kw in ["file", "storage", "cache"]):
        target_score = 0.6  # Medium
    else:
        target_score = 0.4  # Low

    # Factor 2: Path length (inverse - shorter is more critical)
    hop_count = attack_path["hop_count"]
    if hop_count == 1:
        path_length_score = 1.0  # Direct access
    elif hop_count == 2:
        path_length_score = 0.85
    elif hop_count <= 4:
        path_length_score = 0.7
    elif hop_count <= 6:
        path_length_score = 0.5
    else:
        path_length_score = 0.3  # Long path, less likely

    # Factor 3: Controls on path (fewer controls = more critical)
    controls_on_path = 0
    for node_id in path:
        node_label = nodes[node_id].get("label", "").lower()
        # Check if any control keyword appears in this node
        for control in controls_present:
            if control.replace("_", " ") in node_label:
                controls_on_path += 1
                break

    if controls_on_path == 0:
        control_score = 1.0  # No defenses
    elif controls_on_path == 1:
        control_score = 0.7  # Minimal defense
    elif controls_on_path == 2:
        control_score = 0.4  # Moderate defense
    else:
        control_score = 0.2  # Well-defended path

    # Factor 4: Entry point externality (external > internal)
    entry_label = nodes[entry].get("label", "").lower()
    if any(kw in entry_label for kw in ["internet", "public", "external"]):
        entry_score = 1.0  # External entry
    elif any(kw in entry_label for kw in ["user", "client", "workstation"]):
        entry_score = 0.8  # User entry (phishing, social eng)
    else:
        entry_score = 0.5  # Internal pivot

    # Weighted composite score (weights from live config)
    _w = get_settings().engine
    criticality = (
        target_score    * _w.weight_target  +
        path_length_score * _w.weight_length +
        control_score   * _w.weight_control +
        entry_score     * _w.weight_entry
    )

    # Hub-node boost: +0.05 if any traversal node has out_degree ≥ 3.
    # A compromised fan-out hub (AgentOrchestrator, ToolRegistry, API Gateway with
    # many downstream services) raises blast radius even on otherwise low-criticality paths.
    if all_edges:
        _, out_degree = calculate_node_degrees(all_edges)
        for node_id in path[1:-1]:
            if out_degree.get(node_id, 0) >= 3:
                criticality = min(1.0, criticality + 0.05)
                break

    return round(criticality, 3)


def criticality_tier(score):
    cfg = get_settings().engine
    return ("CRITICAL" if score >= cfg.criticality_critical else
            "HIGH" if score >= cfg.criticality_high else
            "MEDIUM" if score >= cfg.criticality_medium else
            "LOW")


def rank_and_deduplicate_paths(
    attack_paths: List[Dict],
    nodes: Dict[str, Dict],
    controls_present: List[str],
    edges: List[Dict],
    top_n: int = 5
) -> List[Dict]:
    """
    Rank attack paths by criticality and deduplicate similar patterns.

    Returns top-N most critical unique paths.
    """
    if not attack_paths:
        return []

    # Calculate criticality scores
    for ap in attack_paths:
        ap["criticality"] = calculate_path_criticality(ap, nodes, controls_present, edges)
        ap["criticality_tier"] = criticality_tier(ap["criticality"])

    # Sort by criticality descending; tie-break on entry+target for determinism across runs
    sorted_paths = sorted(attack_paths, key=lambda x: (-x["criticality"], x["entry"], x["target"]))

    # Deduplicate by pattern (same entry→target with similar hop count)
    unique_paths = []
    seen_patterns = set()
    seen_targets = set()

    for ap in sorted_paths:
        # Pattern: entry + target + hop_count_bucket
        hop_bucket = (ap["hop_count"] // 2) * 2  # Bucket: 0-1, 2-3, 4-5, etc
        pattern = (ap["entry"], ap["target"], hop_bucket)

        if pattern not in seen_patterns:
            seen_patterns.add(pattern)
            seen_targets.add(ap["target"])
            unique_paths.append(ap)

        if len(unique_paths) >= top_n:
            break

    # Diversity pass: add one representative path per uncovered target.
    # Ensures deep leaf nodes (LLMGateway, OpenAI, SessionStore, etc.) are represented
    # even when their criticality score is lower than the first top_n paths.
    # Cap at top_n * 3 to stay reasonable while covering all unique targets.
    max_total = top_n * 3
    for ap in sorted_paths:
        if len(unique_paths) >= max_total:
            break
        if ap["target"] not in seen_targets:
            seen_targets.add(ap["target"])
            unique_paths.append(ap)

    # Reassign sequential IDs so AP-1..N always match array positions 0..N-1
    for i, ap in enumerate(unique_paths, 1):
        ap["id"] = f"AP-{i}"

    logger.info(f"Ranked paths: {len(attack_paths)} total → {len(unique_paths)} unique top-{top_n}")

    return unique_paths


def calculate_exploitability_threshold(controls_present: List[str]) -> int:
    """
    Determine app vulnerability threshold for T1190 based on defensive posture.

    Conservative assumption: If not actively defended, assume CVE present.

    Args:
        controls_present: List of control names (case-insensitive)

    Returns:
        int: Risk threshold (50-70). T1190 applies if app_vuln_risk >= threshold.
            - 50: Well-maintained (patching + vuln scanning) - zero-day risk only
            - 60: WAF present - mitigates some known CVEs
            - 70: Neither - assume known CVEs present (conservative)
    """
    controls_lower = [c.lower() for c in controls_present]

    has_patching = "patching" in controls_lower
    has_vuln_scanning = "vulnerability scanning" in controls_lower
    has_waf = "waf" in controls_lower

    if has_patching and has_vuln_scanning:
        return 50  # Well-maintained (zero-day risk only)
    elif has_waf:
        return 60  # WAF mitigates some known CVEs
    else:
        return 70  # Assume known CVEs present (conservative)


def map_path_to_techniques(
    path: List[str],
    nodes: Dict[str, Dict],
    controls_present: List[str],
    rapids: Optional[Dict] = None
) -> List[str]:
    """
    Map attack path to MITRE techniques based on entry, traversal, target, and context.

    Phase 3B Enhancement: Context-aware technique mapping
    - T1190 only when internet-facing AND exploitable (not just internet-facing)
    - T1566/T1078 for user/insider entries (not T1190)
    - Exploitability based on defensive posture (patching, WAF, etc.)

    Args:
        path: List of node IDs in attack path
        nodes: Node dictionary from architecture
        controls_present: List of control names
        rapids: Optional RAPIDS assessment (for app_vuln_risk)

    Returns:
        List of MITRE technique IDs (up to 5)
    """
    techniques = []

    if not path:
        return techniques

    # Entry point techniques (Phase 3B: Context-aware)
    entry_label = nodes[path[0]].get("label", "").lower()

    # User/Insider/Employee entries → Phishing + Valid Accounts (NOT T1190)
    if any(kw in entry_label for kw in [
        "user", "admin", "employee", "client", "mobile",
        "citizen", "staff", "gov", "tenant", "customer", "browser",
    ]):
        techniques.append("T1566")  # Phishing
        techniques.append("T1078")  # Valid Accounts

    # Internet entries → Only if exploitable (Phase 3B: NEW)
    elif any(kw in entry_label for kw in ["internet", "public", "external"]):
        if rapids:
            threshold = calculate_exploitability_threshold(controls_present)
            app_vuln_risk = rapids.get("application_vulns", {}).get("risk", 0)

            if app_vuln_risk >= threshold:
                techniques.append("T1190")  # Exploit Public-Facing Application
                logger.info(f"T1190 assigned: app_vuln_risk={app_vuln_risk} >= threshold={threshold}")
            else:
                logger.info(f"T1190 NOT assigned: app_vuln_risk={app_vuln_risk} < threshold={threshold} (well-defended)")
        else:
            # Fallback: No RAPIDS data, use old logic
            techniques.append("T1190")
            logger.warning("T1190 assigned without RAPIDS check (fallback mode)")

    # Traversal techniques (Phase 3B: Removed auto-T1190 for web/api - handled at entry only)
    for node_id in path[1:-1]:
        label = nodes[node_id].get("label", "").lower()

        # T1190 is now only assigned at entry point (see above)
        # Removed: "web" or "api" → T1190 (caused false positives for MobileApp → API Gateway)

        if "server" in label or "application" in label:
            techniques.append("T1059")  # Command and Scripting Interpreter
        if "network" in label or "router" in label:
            techniques.append("T1090")  # Proxy

    # Target techniques
    if len(path) > 1:
        target_label = nodes[path[-1]].get("label", "").lower()
        if "database" in target_label or "db" in target_label:
            techniques.append("T1213")  # Data from Information Repositories
        if "secret" in target_label or "key" in target_label or "credential" in target_label:
            techniques.append("T1552")  # Unsecured Credentials

    # Control-based technique mapping (Phase 3B: Removed T1190 duplicate, kept T1078)
    controls_lower = [c.lower() for c in controls_present]
    if "mfa" not in controls_lower:
        techniques.append("T1078")  # Valid Accounts (credential theft risk)

    # AD / on-prem identity technique mapping (label-driven)
    for node_id in path:
        label = nodes[node_id].get("label", "").lower()
        if any(kw in label for kw in ["krbtgt", "kerberos", "kdc"]):
            techniques.append("T1558")      # Steal or Forge Kerberos Tickets
            techniques.append("T1558.003")  # Kerberoasting
            techniques.append("T1558.001")  # Golden Ticket
            techniques.append("T1550.003")  # Pass-the-Ticket
        if "domain controller" in label or "ntds" in label:
            techniques.append("T1003.006")  # DCSync
            techniques.append("T1003.003")  # NTDS
            techniques.append("T1550.002")  # Pass-the-Hash
        if any(kw in label for kw in ["issuing ca", "root ca", "ad cs", "enrollment service", "certificate template"]):
            techniques.append("T1649")      # Steal or Forge Authentication Certificates
        if "laps" in label:
            techniques.append("T1003")      # OS Credential Dumping
        if "adminsdh" in label or "adminsd" in label:
            techniques.append("T1484")      # Domain Policy Modification / ACL abuse
        if "read-only dc" in label or "rodc" in label:
            techniques.append("T1207")      # Rogue Domain Controller
        if "service provider" in label or "saml" in label:
            techniques.append("T1606")      # Forge Web Credentials (SAML)
            techniques.append("T1606.001")  # Web Cookies
        if any(kw in label for kw in ["token vault", "token endpoint", "authorization server", "jwks"]):
            techniques.append("T1528")      # Steal Application Access Token
            techniques.append("T1550.001")  # Application Access Token (replay)
        if "federation trust" in label or "security token service" in label:
            techniques.append("T1199")      # Trusted Relationship
        if "session database" in label or "session store" in label:
            techniques.append("T1539")      # Steal Web Session Cookie

    # Deduplicate while preserving order
    seen = set()
    unique_techniques = []
    for t in techniques:
        if t not in seen:
            seen.add(t)
            unique_techniques.append(t)

    return unique_techniques[:12]  # Extended cap for AD/identity-rich architectures


# ============================================================================
# RAPIDS RISK ASSESSMENT (Architecture-Type-Aware)
# ============================================================================

# Base risk scores by architecture type (context-aware baselines)
ARCHITECTURE_BASE_RISKS = {
    "web_app": {
        "ransomware": 50,           # Lower - less common target
        "application_vulns": 80,    # Higher - primary attack vector
        "phishing": 60,             # Standard
        "insider_threat": 50,       # Lower - less privileged access
        "dos": 70,                  # Higher - public-facing
        "supply_chain": 60          # Standard
    },
    "cloud": {
        "ransomware": 65,           # Higher - data at scale
        "application_vulns": 70,    # Standard
        "phishing": 65,             # Standard
        "insider_threat": 60,       # Standard
        "dos": 60,                  # Cloud has some built-in protection
        "supply_chain": 70          # Higher - many dependencies
    },
    "ai_system": {
        "ransomware": 40,           # Lower - not primary concern
        "application_vulns": 90,    # CRITICAL - prompt injection, model abuse
        "phishing": 70,             # Higher - social engineering LLM
        "insider_threat": 80,       # CRITICAL - data poisoning, model theft
        "dos": 85,                  # CRITICAL - API abuse, resource exhaustion
        "supply_chain": 75          # Higher - model/data provenance
    },
    "iot": {
        "ransomware": 75,           # Higher - hard to recover
        "application_vulns": 80,    # Higher - embedded firmware
        "phishing": 40,             # Lower - limited user interaction
        "insider_threat": 55,       # Standard
        "dos": 85,                  # CRITICAL - resource-constrained
        "supply_chain": 80          # CRITICAL - hardware/firmware supply chain
    },
    "generic": {
        "ransomware": 60,
        "application_vulns": 65,
        "phishing": 60,
        "insider_threat": 60,
        "dos": 65,
        "supply_chain": 60
    }
}


def get_base_risk(category: str, architecture_type: str) -> int:
    """Get context-aware base risk score."""
    return ARCHITECTURE_BASE_RISKS.get(architecture_type, ARCHITECTURE_BASE_RISKS["generic"]).get(category, 60)


def adjust_rapids_for_exposure(rapids: Dict, exposure: str) -> Dict:
    """
    Adjust RAPIDS assessment based on entry point exposure.

    Phase 3B-2: Dual-scenario support for ambiguous entries.

    Args:
        rapids: Base RAPIDS assessment
        exposure: "external", "internal", or "ambiguous"

    Returns:
        Adjusted RAPIDS dict
    """
    adjusted = rapids.copy()

    if exposure == "internal":
        # Application vulns still exist (e.g., prompt injection), but less exposed
        if "application_vulns" in adjusted:
            original_risk = adjusted["application_vulns"]["risk"]
            adjusted["application_vulns"]["risk"] = max(original_risk - 20, 50)
            adjusted["application_vulns"]["rationale"] += " | Internal: Reduced exposure (-20)"

        # Phishing risk higher for internal users (targeted attacks)
        if "phishing" in adjusted:
            original_risk = adjusted["phishing"]["risk"]
            adjusted["phishing"]["risk"] = min(original_risk + 10, 90)
            adjusted["phishing"]["rationale"] += " | Internal: Targeted phishing (+10)"

        # DoS risk lower (not internet-facing)
        if "dos" in adjusted:
            original_risk = adjusted["dos"]["risk"]
            adjusted["dos"]["risk"] = max(original_risk - 15, 40)
            adjusted["dos"]["rationale"] += " | Internal: Not public-facing (-15)"

    return adjusted


def assess_rapids_risks(
    architecture_type: str,
    controls_present: List[str],
    attack_paths: List[Dict],
    nodes: Dict[str, Dict],
    exposure: str = "external"
) -> Dict:
    """
    Calculate RAPIDS risk scores with architecture-type-aware baselines.

    Phase 3B-2: Added exposure parameter for dual-scenario assessment.

    Args:
        architecture_type: web_app/cloud/ai_system/iot/generic
        controls_present: List of controls already in architecture
        attack_paths: List of attack paths (for context)
        nodes: Node dictionary (for context)
        exposure: "external" (default), "internal", or "ambiguous"

    Returns dict with 6 categories, each containing:
        - risk: 0-100 (higher = worse)
        - defensibility: 0-100 (higher = better protected)
        - rationale: Explanation
    """
    controls_set = set(controls_present)
    node_labels = " ".join([n.get("label", "").lower() for n in nodes.values()])

    # Ransomware risk (context-aware baseline)
    has_backup = "backup" in controls_set
    has_edr = "edr" in controls_set
    has_segmentation = "network segmentation" in controls_set

    ransomware_risk = get_base_risk("ransomware", architecture_type)
    ransomware_def = 20
    if not has_backup:
        ransomware_risk += 20
    else:
        ransomware_def += 30
    if has_edr:
        ransomware_def += 30
    if has_segmentation:
        ransomware_def += 20

    ransomware_rationale = f"Backup: {'✓' if has_backup else '✗'}, EDR: {'✓' if has_edr else '✗'}, Segmentation: {'✓' if has_segmentation else '✗'}"

    # Application vulnerabilities (AI-specific: prompt injection, model abuse)
    has_waf = "waf" in controls_set
    has_input_validation = "input validation" in controls_set
    has_rate_limiting = "rate limiting" in controls_set
    has_prompt_filtering = "prompt filtering" in controls_set
    has_output_filtering = "output filtering" in controls_set

    app_vuln_risk = get_base_risk("application_vulns", architecture_type)
    app_vuln_def = 10
    # AI-specific controls for application vulnerabilities
    if architecture_type == "ai_system":
        if has_prompt_filtering:
            app_vuln_def += 40
            app_vuln_risk -= 25
        if has_output_filtering:
            app_vuln_def += 20
            app_vuln_risk -= 15
        if has_input_validation:
            app_vuln_def += 15
        if has_rate_limiting:
            app_vuln_def += 15
        app_vuln_rationale = f"Prompt filter: {'✓' if has_prompt_filtering else '✗'}, Output filter: {'✓' if has_output_filtering else '✗'}, Input validation: {'✓' if has_input_validation else '✗'}, Rate limiting: {'✓' if has_rate_limiting else '✗'}"
    else:
        # Standard web/cloud controls
        if has_waf:
            app_vuln_def += 40
            app_vuln_risk -= 20
        if has_input_validation:
            app_vuln_def += 20
        if has_rate_limiting:
            app_vuln_def += 20
        app_vuln_rationale = f"WAF: {'✓' if has_waf else '✗'}, Input validation: {'✓' if has_input_validation else '✗'}, Rate limiting: {'✓' if has_rate_limiting else '✗'}"

    # Phishing risk (context-aware)
    has_mfa = "mfa" in controls_set
    has_email_gateway = "email" in node_labels

    phishing_risk = get_base_risk("phishing", architecture_type)
    phishing_def = 10
    if has_mfa:
        phishing_def += 50
        phishing_risk -= 30
    if has_email_gateway:
        phishing_def += 20

    phishing_rationale = f"MFA: {'✓' if has_mfa else '✗'}, Email gateway: {'✓' if has_email_gateway else '✗'}"

    # Insider threat (AI-specific: data poisoning, model theft)
    has_audit_log = "audit log" in controls_set or "logging" in controls_set
    has_least_privilege = "least privilege" in controls_set or "iam" in controls_set
    has_model_access_control = "model access control" in controls_set

    insider_risk = get_base_risk("insider_threat", architecture_type)
    insider_def = 20

    # AI-specific adjustments
    if architecture_type == "ai_system" and has_model_access_control:
        insider_def += 35
        insider_risk -= 20
    if has_audit_log:
        insider_def += 30
    if has_least_privilege:
        insider_def += 30
        insider_risk -= 20

    insider_rationale = f"Audit logging: {'✓' if has_audit_log else '✗'}, Least privilege: {'✓' if has_least_privilege else '✗'}"
    if architecture_type == "ai_system":
        insider_rationale += f", Model access control: {'✓' if has_model_access_control else '✗'}"

    # DoS risk (AI-specific: API abuse, resource exhaustion)
    has_load_balancer = "load balancer" in controls_set
    has_ddos_protection = "ddos protection" in controls_set

    dos_risk = get_base_risk("dos", architecture_type)
    dos_def = 10
    if has_load_balancer:
        dos_def += 30
        dos_risk -= 20
    if has_ddos_protection:
        dos_def += 40
        dos_risk -= 20

    dos_rationale = f"Load balancer: {'✓' if has_load_balancer else '✗'}, DDoS protection: {'✓' if has_ddos_protection else '✗'}"

    # Supply chain risk (AI-specific: model/data provenance)
    supply_chain_risk = get_base_risk("supply_chain", architecture_type)
    supply_chain_def = 30

    if architecture_type == "ai_system":
        supply_chain_rationale = "AI-specific: Model provenance, training data integrity, third-party APIs. Requires validation of LLM providers and data sources."
    else:
        supply_chain_rationale = "Requires manual assessment of dependencies and third-party integrations"

    return {
        "ransomware": {
            "risk": min(ransomware_risk, 100),
            "defensibility": min(ransomware_def, 100),
            "rationale": ransomware_rationale
        },
        "application_vulns": {
            "risk": min(app_vuln_risk, 100),
            "defensibility": min(app_vuln_def, 100),
            "rationale": app_vuln_rationale
        },
        "phishing": {
            "risk": min(phishing_risk, 100),
            "defensibility": min(phishing_def, 100),
            "rationale": phishing_rationale
        },
        "insider_threat": {
            "risk": min(insider_risk, 100),
            "defensibility": min(insider_def, 100),
            "rationale": insider_rationale
        },
        "dos": {
            "risk": min(dos_risk, 100),
            "defensibility": min(dos_def, 100),
            "rationale": dos_rationale
        },
        "supply_chain": {
            "risk": supply_chain_risk,
            "defensibility": supply_chain_def,
            "rationale": supply_chain_rationale
        }
    }


# ============================================================================
# OVERALL RISK SCORING (Defense-in-Depth)
# ============================================================================

# Control tier categorization for defense-in-depth scoring
CONTROL_TIERS = {
    "critical": [
        "waf", "mfa", "edr", "network segmentation", "backup",
        "ddos protection", "ids/ips", "prompt filtering", "sandbox"
    ],
    "high": [
        "firewall", "encryption at rest", "encryption in transit",
        "siem", "least privilege", "iam", "input validation",
        "api gateway", "secrets management"
    ],
    "medium": [
        "logging", "audit log", "load balancer", "rate limiting",
        "vpn", "reverse proxy", "output filtering", "antivirus"
    ],
    "low": [
        "monitoring", "cache", "message queue", "database replication",
        "cdn", "service mesh"
    ]
}


def calculate_defense_in_depth_score(controls_present: List[str]) -> float:
    """
    Calculate defense-in-depth score based on control tier diversity.

    Returns:
        0.0 = no controls
        0.3 = single tier
        0.6 = two tiers
        0.9 = three+ tiers with critical controls
        1.0 = exceptional (all tiers, multiple critical)
    """
    if not controls_present:
        return 0.0

    tiers_present = set()
    critical_count = 0
    high_count = 0

    for control in controls_present:
        for tier, tier_controls in CONTROL_TIERS.items():
            if control in tier_controls:
                tiers_present.add(tier)
                if tier == "critical":
                    critical_count += 1
                elif tier == "high":
                    high_count += 1
                break

    # Base score from tier diversity (0.2 per tier, max 0.8)
    tier_score = len(tiers_present) * 0.2

    # Bonus for critical controls (0.1 each, max +0.3)
    critical_bonus = min(critical_count * 0.1, 0.3)

    # Small bonus for multiple high-tier controls
    high_bonus = min(high_count * 0.02, 0.1)

    total = min(tier_score + critical_bonus + high_bonus, 1.0)

    logger.debug(f"Defense-in-depth: {total:.2f} (tiers: {len(tiers_present)}, critical: {critical_count}, high: {high_count})")

    return total


def calculate_overall_risk_score(
    rapids_assessment: Dict,
    attack_path_count: int,
    control_coverage: float,
    controls_present: List[str]
) -> int:
    """
    Calculate overall risk score (0-100, higher = worse).

    Factors:
    - RAPIDS average risk (baseline)
    - Defense-in-depth score (major risk reduction)
    - Attack path count (moderate risk increase)
    - Control coverage (minor risk adjustment)
    """
    # Weighted RAPIDS average (baseline threat level).
    # Per-category multipliers come from engine.rapids_category_weights —
    # default 1.0 each (equal weight). Adjust via Config tab or by applying
    # ScrumMaster engine hints to emphasise under-scored threat types.
    _weights = get_settings().engine.rapids_category_weights
    _weight_map = {
        "ransomware":       _weights.ransomware,
        "application_vulns": _weights.application_vulns,
        "phishing":         _weights.phishing,
        "insider_threat":   _weights.insider_threat,
        "dos":              _weights.dos,
        "supply_chain":     _weights.supply_chain,
    }
    weighted_sum = 0.0
    total_weight = 0.0
    for key, cat in rapids_assessment.items():
        if not key.startswith("_") and isinstance(cat, dict) and "risk" in cat:
            w = _weight_map.get(key, 1.0)
            weighted_sum += cat["risk"] * w
            total_weight += w
    avg_rapids_risk = (weighted_sum / total_weight) if total_weight > 0 else 60

    # Defense-in-depth modifier (MAJOR impact)
    did_score = calculate_defense_in_depth_score(controls_present)
    _ec = get_settings().engine
    did_reduction = did_score * _ec.did_reduction_factor

    # Attack path contribution (reduced weight - good defenses mitigate paths)
    path_risk_modifier = min(attack_path_count * _ec.path_risk_per_path, _ec.path_risk_cap)

    # Control coverage (minor adjustment)
    coverage_risk_modifier = (1.0 - control_coverage) * 20  # Reduced from 30→20

    overall_risk = avg_rapids_risk + path_risk_modifier + coverage_risk_modifier - did_reduction

    # Clamp to [5, 100] - minimum 5 (always some residual risk)
    return max(5, min(int(overall_risk), 100))


def calculate_overall_defensibility(
    rapids_assessment: Dict,
    control_coverage: float,
    controls_present: List[str]
) -> int:
    """
    Calculate overall defensibility score (0-100, higher = better).

    Phase 3B-2: Filter out metadata keys.
    """
    # Average RAPIDS defensibility (filter metadata keys)
    rapids_def = [cat["defensibility"] for key, cat in rapids_assessment.items() if not key.startswith("_") and isinstance(cat, dict) and "defensibility" in cat]
    avg_rapids_def = sum(rapids_def) / len(rapids_def) if rapids_def else 40

    # Defense-in-depth bonus (MAJOR impact)
    did_score = calculate_defense_in_depth_score(controls_present)
    did_bonus = did_score * get_settings().engine.did_bonus_factor

    # Control coverage contribution
    coverage_bonus = control_coverage * 15  # Reduced from 30→15 (less important than quality)

    overall_def = avg_rapids_def + did_bonus + coverage_bonus

    return min(int(overall_def), 100)


def refine_control_priorities(
    control_recommendations: List[Dict],
    attack_paths: List[Dict]
) -> List[Dict]:
    """
    Refine control priorities based on attack path coverage and hygiene classification.

    Phase 3B++: Enhanced priority logic considering:
    1. Attack path coverage (controls affecting more paths get higher priority)
    2. Hygiene classification (patching/scanning are HIGH but not CRITICAL)
    3. DIR category (prevention > detection > response)

    Priority Logic:
    - CRITICAL:
      * Direct prevention at entry/target (existing logic from layered_defense)
      * Direct prevention covering >= 66% of attack paths
      * Any control covering 100% of paths (even detection)
    - HIGH:
      * Hygiene controls (patching, scanning) even if covering all paths
      * Detection/Response covering >= 50% of paths
      * Direct prevention covering < 66% of paths
    - MEDIUM:
      * Everything else

    Args:
        control_recommendations: List of control recommendation dicts
        attack_paths: List of attack path dicts

    Returns:
        Updated control recommendations with refined priorities
    """
    # Hygiene controls (reduce vulnerability surface, not active blocking)
    HYGIENE_CONTROLS = {
        "patching", "vulnerability scanning", "code signing",
        "sbom", "container scanning", "secrets management",
        "penetration testing", "security audit", "compliance checks",
        "dependency scanning", "static analysis", "dynamic analysis",
        "security training", "user training"
    }

    total_paths = len(attack_paths)
    if total_paths == 0:
        # No paths to analyze, keep existing priorities
        return control_recommendations

    refined = []
    for rec in control_recommendations:
        control_name = rec.get("control", "").lower()
        dir_category = rec.get("dir_category", "prevention")
        current_priority = rec.get("priority", "medium")
        control_attack_paths = rec.get("attack_paths", [])
        num_paths = len(control_attack_paths)

        # Calculate path coverage
        path_coverage = num_paths / total_paths if total_paths > 0 else 0

        # Check if hygiene control
        is_hygiene = control_name in HYGIENE_CONTROLS

        # Determine refined priority
        new_priority = current_priority  # Default: keep existing

        if is_hygiene:
            # Hygiene controls: Always HIGH (important baseline, but not immediately effective)
            new_priority = "high"
            reason = "hygiene control (reduces vulnerability surface)"

        elif dir_category == "prevention":
            # Direct prevention controls
            if path_coverage >= 0.66:
                # Covers >= 66% of paths → CRITICAL
                new_priority = "critical"
                reason = f"prevention covering {num_paths}/{total_paths} paths ({int(path_coverage*100)}%)"
            elif current_priority == "critical":
                # Keep CRITICAL if already set (entry/target hop logic from layered_defense)
                new_priority = "critical"
                reason = "prevention at critical hop (entry/target)"
            else:
                # Prevention but low coverage → HIGH
                new_priority = "high"
                reason = f"prevention covering {num_paths}/{total_paths} paths ({int(path_coverage*100)}%)"

        elif path_coverage >= 1.0:
            # Non-prevention but covers ALL paths → CRITICAL
            new_priority = "critical"
            reason = f"{dir_category} covering all {total_paths} paths"

        elif path_coverage >= 0.5:
            # Detection/Response covering >= 50% → HIGH
            new_priority = "high"
            reason = f"{dir_category} covering {num_paths}/{total_paths} paths ({int(path_coverage*100)}%)"

        else:
            # Low coverage → keep current or downgrade to MEDIUM
            if current_priority not in ["critical", "high"]:
                new_priority = "medium"
                reason = f"{dir_category} covering {num_paths}/{total_paths} paths ({int(path_coverage*100)}%)"
            else:
                # Keep HIGH if already set
                new_priority = "high"
                reason = f"{dir_category} with moderate coverage"

        # Update recommendation
        rec["priority"] = new_priority

        # Add priority refinement metadata for transparency
        if "priority_refinement" not in rec:
            rec["priority_refinement"] = {
                "original": current_priority,
                "refined": new_priority,
                "reason": reason,
                "path_coverage": round(path_coverage, 2),
                "is_hygiene": is_hygiene
            }

        refined.append(rec)

    # Log priority changes
    priority_changes = [
        (r["control"], r["priority_refinement"]["original"], r["priority_refinement"]["refined"])
        for r in refined
        if r.get("priority_refinement", {}).get("original") != r.get("priority_refinement", {}).get("refined")
    ]

    if priority_changes:
        logger.info(f"Priority refinement: {len(priority_changes)} controls adjusted")
        for control, old, new in priority_changes[:5]:  # Show first 5
            logger.info(f"  {control}: {old} → {new}")

    return refined


# ============================================================================
# JEV PHASE 2 — ❻ TECHNIQUE APPLICABILITY FILTER
# ============================================================================

_JEV_APPLICABILITY_THRESHOLD = 0.25  # only drop clearly inapplicable techniques
_JEV_QUESTION_CAP = 15               # max techniques per Jev call


def _jev_filter_ap_techniques(ap: dict, nodes: dict, arch_type: str) -> None:
    """Jev Phase 2 ❻: noul filter — removes techniques scoring below threshold.
    Needs JEV_TECHNIQUE_FILTER=1 as well as Jev itself: scores near the threshold
    differ between runs (Entry 372). Fails silently; techniques are then unchanged.
    """
    if os.environ.get("JEV_TECHNIQUE_FILTER", "").strip().lower() not in ("1", "true", "on", "yes"):
        return
    try:
        from chatbot.modules.jev_client import get_jev_client
        _jev = get_jev_client()
        if not _jev.is_enabled():
            return

        techs = list(ap.get("techniques", []))
        if not techs:
            return

        path = ap.get("path", [])
        entry_label = nodes[path[0]].get("label", path[0]) if path else "entry"
        target_label = nodes[path[-1]].get("label", path[-1]) if path else "target"
        path_labels = " → ".join(nodes[n].get("label", n) for n in path[:8])

        state = {
            "arch_type": arch_type,
            "path": path_labels,
            "entry": entry_label,
            "target": target_label,
            "node_count": len(nodes),
        }
        sample = techs[:_JEV_QUESTION_CAP]
        questions = {
            t: {
                "type": "noul",
                "instructions": (
                    f"Is technique {t} genuinely applicable to an attack path from "
                    f"'{entry_label}' to '{target_label}' in a {arch_type} architecture?"
                ),
            }
            for t in sample
        }

        answers = _jev.ask(state=state, questions=questions)
        if not answers:
            return

        dropped = {
            t for t in sample
            if answers.get(t, {}).get("noul", 1.0) < _JEV_APPLICABILITY_THRESHOLD
        }
        if not dropped:
            return

        per_node = ap.get("per_node_techniques", {})
        for node_id, node_techs in per_node.items():
            per_node[node_id] = [t for t in node_techs if t not in dropped]

        from chatbot.modules.per_node_ttp_mapper import get_all_techniques_from_path
        ap["techniques"] = get_all_techniques_from_path(per_node)

        ctx = ap.get("technique_context", {})
        ctx["jev_filtered_count"] = len(dropped)
        ctx["jev_filtered"] = sorted(dropped)
        ap["technique_context"] = ctx

    except Exception:
        pass  # fail-open


# ============================================================================
# MAIN GENERATION FUNCTION
# ============================================================================

def generate_ground_truth(
    mmd_file_path: str,
    use_llm: bool = False,
    llm_model: Optional[str] = None,
    ssp_profile: str = "low_risk_cloud",
    enable_ssp: bool = True,
    architecture_name: Optional[str] = None,
) -> Dict:
    """
    Generate ground truth labels from architecture diagram.

    Args:
        mmd_file_path: Path to .mmd architecture file
        use_llm: Whether to use LLM for enhancement (default: False)
        llm_model: Optional LLM model override (default: uses agentic.llm default)
        ssp_profile: User-declared target SSP profile for control enrichment.
            One of: low_risk_cloud, low_risk_onprem, medium_risk_cloud,
            high_risk_cloud_cii, generative_ai, digital_services_others,
            digital_services_high_impact, sandbox. This is a planning instrument —
            it shows what controls are required *if* the system targets that profile.
        enable_ssp: When False, SSP enrichment is skipped entirely.

    Returns:
        Ground truth dict with schema:
        {
            "architecture": "filename.mmd",
            "description": "...",
            "controls_present": [...],
            "controls_missing": [...],
            "expected_attack_paths": [...],
            "expected_risk_score": 0-100,
            "expected_defensibility": 0-100,
            "rapids_assessment": {...},
            "rationale": "...",
            "metadata": {
                "generated_by": "parser" | "parser+llm",
                "architecture_type": "web_app" | "cloud" | "ai_system" | ...,
                "node_count": N,
                "edge_count": M
            }
        }
    """
    logger.info(f"Generating ground truth for {mmd_file_path} (LLM: {use_llm})")

    # Initialize MITRE helper for exhaustive mitigation analysis
    mitre = get_mitre_helper()

    # Parse architecture
    parsed = parse_mermaid_file(mmd_file_path)
    if parsed.get("unread_lines"):
        logger.warning(f"{len(parsed['unread_lines'])} diagram line(s) could not be read: "
                       f"{parsed['unread_lines'][:3]}")
    parser = MermaidParser()
    with open(mmd_file_path, 'r') as f:
        parser.parse(f.read())

    # Convert to list format
    nodes_list = [
        {"id": node_id, "label": node_data.get("label", node_id)}
        for node_id, node_data in parsed["nodes"].items()
    ]
    edges_list = [
        {"source": edge["source"], "target": edge["target"], "label": edge.get("label") or ""}
        for edge in parsed["edges"]
    ]
    subgraphs_list = [
        {"id": sg_id, "label": sg_data.get("display_name", sg_id)}
        for sg_id, sg_data in parsed.get("subgraphs", {}).items()
    ]

    # Detect architecture type
    arch_type = detect_architecture_type(nodes_list, edges_list, subgraphs_list)
    logger.info(f"Detected architecture type: {arch_type}")

    # Detect controls
    control_result = detect_controls_in_architecture(nodes_list, edges_list, subgraphs_list)
    controls_present = control_result["controls_present"]
    logger.info(f"Detected {len(controls_present)} controls: {controls_present}")

    # Identify missing controls
    controls_missing = identify_missing_controls(arch_type, controls_present)
    controls_missing_names = [c["control"] for c in controls_missing]

    # Calculate control coverage
    coverage = calculate_control_coverage(controls_present, arch_type)
    logger.info(f"Control coverage: {coverage:.1%}")

    # Find attack paths (pass edges for graph analysis)
    entry_points = find_entry_points(parsed["nodes"], parsed["edges"])
    targets = find_sensitive_targets(parsed["nodes"], parsed["edges"])
    logger.info(f"Detected {len(entry_points)} entry points: {entry_points}")
    logger.info(f"Detected {len(targets)} targets: {targets}")
    _cfg_engine = get_settings().engine
    # Sort targets: sink nodes (out-degree=0) first so BFS discovers deep leaf targets
    # before the path cap is hit. Prevents hub nodes (e.g. AgentOrchestrator) from
    # consuming all max_paths slots before deeper targets (LLMGateway, SessionStore) are reached.
    if parsed["edges"]:
        _, out_deg = calculate_node_degrees(parsed["edges"])
        targets = sorted(targets, key=lambda t: (out_deg.get(t, 0), t))
    attack_paths_raw = find_attack_paths_bfs(parser, entry_points, targets,
                                             max_paths=_cfg_engine.max_paths * 2)
    logger.info(f"Found {len(attack_paths_raw)} raw attack paths")

    # Rank and deduplicate paths (keep top-N most critical)
    attack_paths = rank_and_deduplicate_paths(
        attack_paths_raw,
        parsed["nodes"],
        controls_present,
        parsed["edges"],
        top_n=_cfg_engine.top_n
    )
    logger.info(f"After ranking: {len(attack_paths)} critical paths")

    for ap in cover_every_link(attack_paths, parser.get_adjacency_list(), entry_points, targets):
        ap["criticality"] = calculate_path_criticality(ap, parsed["nodes"], controls_present, parsed["edges"])
        ap["criticality_tier"] = criticality_tier(ap["criticality"])
        ap["id"] = f"AP-{len(attack_paths) + 1}"
        attack_paths.append(ap)
    logger.info(f"After covering every link: {len(attack_paths)} paths")

    # Phase 3B: RAPIDS assessment FIRST (needed for context-aware technique mapping)
    # Temporarily enrich with basic rationale for RAPIDS
    for ap in attack_paths:
        tier = ap["criticality_tier"]
        path_str = " → ".join([parsed["nodes"][n].get("label", n) for n in ap["path"]])
        ap["rationale"] = f"[{tier}] {path_str}: {ap['hop_count']} hop{'s' if ap['hop_count'] != 1 else ''}, criticality score {ap['criticality']:.2f}"

    # Phase 3B-2: Check if entry is ambiguous (dual-scenario assessment)
    from chatbot.modules.layered_defense import classify_entry_exposure

    # Use first entry point from find_entry_points() (already correctly identified)
    primary_entry_id = entry_points[0] if entry_points else None
    entry_label = parsed["nodes"][primary_entry_id].get("label", "Unknown") if primary_entry_id else "Unknown"
    exposure = classify_entry_exposure(entry_label)

    logger.info(f"Entry point: {entry_label} (Exposure: {exposure})")

    if exposure == "ambiguous":
        logger.info("⚠️  Ambiguous entry detected - assuming external (conservative, recommend assessing both scenarios)")

    # Generate RAPIDS assessment (use external for ambiguous - conservative)
    rapids_assessment = assess_rapids_risks(
        arch_type,
        controls_present,
        attack_paths,
        parsed["nodes"],
        exposure="external" if exposure == "ambiguous" else exposure
    )

    # Store exposure metadata
    rapids_assessment["_metadata"] = {
        "exposure": exposure,
        "entry_label": entry_label,
        "is_ambiguous": exposure == "ambiguous"
    }

    # Phase 3B: NOW enrich attack paths with per-node techniques (using RAPIDS)
    logger.info("Phase 3B: Mapping per-node techniques with RAPIDS context...")
    from chatbot.modules.per_node_ttp_mapper import (
        map_path_to_per_node_techniques,
        get_all_techniques_from_path
    )

    for ap in attack_paths:
        # Get per-node technique mapping
        per_node_techniques = map_path_to_per_node_techniques(
            ap["path"],
            parsed["nodes"],
            controls_present,
            rapids_assessment,  # Pass RAPIDS for context-aware T1190
            edges=parsed.get("edges", []),  # Absence-of-security detection
        )

        # Extract context sidecar before storing per_node_techniques
        technique_context = per_node_techniques.pop("__context__", {})

        # Store topology-derived techniques (applicability) + exploitability annotations
        ap["per_node_techniques"] = per_node_techniques
        ap["techniques"] = get_all_techniques_from_path(per_node_techniques)
        ap["technique_context"] = technique_context  # dimension + RAPIDS signal per technique

        # Jev Phase 2 ❻: applicability noul filter (fails silently)
        _jev_filter_ap_techniques(ap, parsed["nodes"], arch_type)

    # Phase 2 — ATLAS technique injection for agentic/AI architectures.
    # atlas_helper.get_techniques_by_component() maps AI node types → AML.T* IDs.
    # Runs after per-node Enterprise ATT&CK mapping so ATLAS augments rather than replaces.
    if arch_type == "ai_system":
        try:
            from chatbot.modules.atlas_helper import get_atlas_helper as _get_atlas
            _atlas = _get_atlas()
            # Map node label keywords → atlas component types
            _LABEL_TO_COMP = {
                "llm": "llm_api", "openai": "llm_api", "claude": "llm_api",
                "gpt": "llm_api", "local llm": "llm_api",
                "vector": "vector_db", "embedding": "embedding_service",
                "agent orchestrat": "agent_orchestrator", "orchestrat": "agent_orchestrator",
                "prompt": "prompt_manager",
                "tool registry": "tool_registry", "tool_registry": "tool_registry",
                "code execut": "code_execution",
            }
            for ap in attack_paths:
                _atlas_techs: list[str] = []
                for node_id in ap.get("path", []):
                    node = parsed["nodes"].get(node_id) or next(
                        (n for n in parsed["nodes"].values() if n.get("id") == node_id), None
                    )
                    if not node:
                        continue
                    label_lower = node.get("label", "").lower()
                    for keyword, comp_type in _LABEL_TO_COMP.items():
                        if keyword in label_lower:
                            _atlas_techs.extend(_atlas.get_techniques_by_component(comp_type))
                            break
                # Deduplicate and append to path techniques (preserve Enterprise ATT&CK IDs)
                _existing = set(ap.get("techniques", []))
                _new_atlas = [t for t in dict.fromkeys(_atlas_techs) if t not in _existing]
                if _new_atlas:
                    ap["techniques"] = ap.get("techniques", []) + _new_atlas
                    ap.setdefault("atlas_techniques", []).extend(_new_atlas)
                    logger.info(f"ATLAS: {ap.get('id', '?')} +{len(_new_atlas)} techniques: {_new_atlas[:4]}")
        except Exception as _e:
            logger.debug("ATLAS injection skipped (fail-open): %s", _e)

    # Phase 3B: Threat actor matching via GroupCampaignMatcher (STIX TTP overlap, no LLM)
    logger.info("Phase 3B: Matching threat actors via STIX TTP overlap...")
    _top_actors: list = []
    try:
        from chatbot.modules.group_campaign_matcher import get_matcher as _get_gcm
        _gcm = _get_gcm()
        _arch_ttps: set = set()
        for ap in attack_paths:
            _arch_ttps.update(ap.get("techniques", []))
        _top_actors = [a.to_dict() for a in _gcm.match(_arch_ttps, top_n=3)]
        for ap in attack_paths:
            _path_ttps = set(ap.get("techniques", []))
            ap["matched_actors"] = [a.to_dict() for a in _gcm.match(_path_ttps, top_n=3)]
        logger.info(f"Threat actors matched: {[a['name'] for a in _top_actors]}")
    except Exception:
        logger.debug("Threat actor matching skipped (fail-open)")

    # StoryCaster: co-generate edge micro-stories and journey macro-stories
    from chatbot.modules.story_caster import cast_stories, cast_journey_story, build_ap_rationale_from_story

    edge_stories = cast_stories(
        nodes=parsed["nodes"],
        edges=parsed["edges"],
        subgraphs=parsed.get("subgraphs", {}),
        controls_present=controls_present,
        architecture_type=arch_type,
        use_llm=use_llm,
        llm_model=llm_model,
    )

    journey_stories = []
    for i, ap in enumerate(attack_paths):
        js = cast_journey_story(
            ap=ap,
            nodes=parsed["nodes"],
            edges=parsed["edges"],
            story_id=f"JS-{i+1}",
        )
        journey_stories.append(js)
        # Replace topology-only rationale with story-derived narrative
        ap["rationale"] = build_ap_rationale_from_story(ap, js)

    # Overall scores (with defense-in-depth consideration)
    risk_score = calculate_overall_risk_score(rapids_assessment, len(attack_paths), coverage, controls_present)
    defensibility_score = calculate_overall_defensibility(rapids_assessment, coverage, controls_present)

    # Generate rationale
    if len(controls_present) == 0:
        posture = "No security controls detected - highly vulnerable"
    elif coverage < 0.3:
        posture = "Minimal security controls - significant gaps"
    elif coverage < 0.6:
        posture = "Some security controls - moderate protection"
    elif coverage < 0.8:
        posture = "Good security controls - defense-in-depth"
    else:
        posture = "Strong security posture - comprehensive controls"

    rationale = f"{posture}. {len(attack_paths)} attack paths identified. Control coverage: {coverage:.0%}."

    # Prepare partial ground truth for threat-driven recommendations
    partial_ground_truth = {
        "expected_attack_paths": attack_paths,
        "rapids_assessment": rapids_assessment,
    }

    # RAPIDS-DRIVEN CONTROL RECOMMENDATIONS (Primary: RAPIDS threats, Secondary: MITRE validation)
    # This generates controls based on RAPIDS threat assessment, validated by attack paths
    # RAPIDS = PRIMARY driver (what threats exist?), Attack Paths = EVIDENCE (how are they exploitable?)
    # No hard limit - let RAPIDS recommend all critical controls across 6 threat categories
    control_recommendations = generate_rapids_driven_controls(
        partial_ground_truth,
        set(controls_present),
        parsed["nodes"],
        arch_type,
        max_recommendations=15  # Reasonable upper bound (~2-3 per RAPIDS category)
    )
    controls_missing_names = extract_control_names(control_recommendations)
    logger.info(f"Threat-driven recommendations: {controls_missing_names}")

    # Phase 3B: Augment with exhaustive MITRE mitigation analysis to fill gaps
    logger.info("\nPhase 3B: Running exhaustive mitigation analysis for technique coverage...")
    from chatbot.modules.exhaustive_mitigation_mapper import augment_with_exhaustive_mitigations

    # Get all techniques from attack paths
    all_techniques = set()
    for ap in attack_paths:
        all_techniques.update(ap.get('techniques', []))

    control_recommendations = augment_with_exhaustive_mitigations(
        control_recommendations=control_recommendations,
        all_techniques=sorted(all_techniques),
        controls_present=controls_present,
        rapids_assessment=rapids_assessment,
        mitre=mitre,
        max_total_recommendations=None,  # No hard limit - add all controls needed for 100% coverage
        attack_paths=attack_paths
    )
    controls_missing_names = extract_control_names(control_recommendations)
    logger.info(f"Final recommendations (with gap filling): {controls_missing_names}")

    # Build initial ground truth
    ground_truth = {
        "architecture": architecture_name or Path(mmd_file_path).name,
        "user_stories": {
            "edges":    edge_stories,
            "journeys": journey_stories,
        },
        "description": f"{arch_type.replace('_', ' ').title()} architecture",
        "controls_present": controls_present,
        "authentication_present": has_authentication(nodes_list, edges_list),
        "controls_missing": controls_missing_names,
        "control_recommendations": control_recommendations,  # Full details with confidence
        "expected_attack_paths": attack_paths,
        "threat_actors": _top_actors,
        "expected_risk_score": risk_score,
        "expected_defensibility": defensibility_score,
        "rapids_assessment": rapids_assessment,
        "rationale": rationale,
        "metadata": {
            "generated_by": "parser+llm" if use_llm else "parser",
            "architecture_type": arch_type,
            "node_count": len(parsed["nodes"]),
            "edge_count": len(parsed["edges"]),
            "control_coverage": round(coverage, 2),
            "parsed_nodes": parsed["nodes"],
            "parsed_edges": parsed["edges"],
            "unread_lines": parsed.get("unread_lines", []),
            "ssp_profile": ssp_profile if enable_ssp else None,
            "run_ts": __import__("datetime").datetime.utcnow().isoformat() + "Z",
            "run_id": f"{architecture_name or 'run'}_{__import__('datetime').datetime.utcnow().strftime('%Y%m%dT%H%M%S')}",
            "pattern_sources": (
                ["RAPIDS"]
                + (["AI/ML (ARC+ATLAS)"] if arch_type == "ai_system" else [])
                + (["Cloud (CAVEAT)"] if arch_type == "cloud" else [])
            ),
        }
    }

    # SELF-VALIDATION: Check technique relevance, RAPIDS alignment, control mappings
    # This adjusts confidence scores based on validation results
    logger.info("\n")
    validation_report = run_self_validation(ground_truth, parsed["nodes"], arch_type)

    # Apply confidence adjustments from validation
    adjusted_recommendations = apply_confidence_adjustments(
        control_recommendations,
        validation_report
    )

    # Phase 3B++: Refine priorities based on attack path coverage and hygiene classification
    adjusted_recommendations = refine_control_priorities(
        adjusted_recommendations,
        attack_paths
    )

    # SSP Enrichment: add policy-grounded context to each recommendation (additive, default-on)
    if enable_ssp:
        from chatbot.modules.ssp_control_mapper import get_ssp_mapper
        adjusted_recommendations = get_ssp_mapper().enrich_recommendations(
            adjusted_recommendations,
            target_profile=ssp_profile,
        )

    ground_truth["control_recommendations"] = adjusted_recommendations
    ground_truth["validation_report"] = validation_report

    # TATB alias — promote technique-relevance validation to a top-level key so
    # downstream consumers (TATB Scorecard, tests, external tools) don't need
    # to navigate the nested validation_report structure.
    ground_truth["technique_validation"] = (
        (validation_report or {}).get("validations", {}).get("technique_relevance", [])
    )

    # Update controls_missing with potentially re-prioritized list
    controls_missing_names = extract_control_names(adjusted_recommendations)
    ground_truth["controls_missing"] = controls_missing_names

    # RESIDUAL RISK ASSESSMENT: Calculate BEFORE and AFTER
    logger.info("\n")
    from chatbot.modules.residual_risk import calculate_residual_risks, map_present_controls_to_rapids

    # BEFORE: Current state with only present controls
    logger.info("Calculating BEFORE residual risk (current state with present controls)...")
    present_control_mappings = map_present_controls_to_rapids(
        controls_present,
        rapids_assessment,
        attack_paths
    )
    residual_risks_before = calculate_residual_risks(
        rapids_assessment,
        present_control_mappings
    )

    # AFTER: Target state with all recommended controls implemented
    logger.info("Calculating AFTER residual risk (after implementing recommendations)...")
    residual_risks_after = calculate_residual_risks(
        rapids_assessment,
        adjusted_recommendations
    )

    # Store both in ground truth
    ground_truth["residual_risks_before"] = residual_risks_before
    ground_truth["residual_risks_after"] = residual_risks_after
    # Keep "residual_risks" as alias for AFTER (backward compatibility)
    ground_truth["residual_risks"] = residual_risks_after
    logger.info("")

    # LLM enhancement (if requested and available)
    if use_llm:
        try:
            ground_truth = enhance_with_llm(ground_truth, mmd_file_path, llm_model)
        except Exception as e:
            logger.warning(f"LLM enhancement failed: {e}, using parser-only result")

    return ground_truth


def enhance_with_llm(
    parser_truth: Dict,
    mmd_file_path: str,
    llm_model: Optional[str] = None
) -> Dict:
    """
    Enhance parser-generated ground truth with LLM analysis.

    LLM adds:
    - Better attack path rationales
    - More specific missing control recommendations
    - Improved overall description and rationale
    """
    from agentic.llm_client import generate_response_with_system

    with open(mmd_file_path, 'r') as f:
        mermaid_content = sanitise_content(f.read())

    system_prompt = "You are a cybersecurity architect specializing in threat modeling and MITRE ATT&CK framework."

    user_prompt = f"""
Enhance this architecture security assessment with specific rationales and recommendations.

Architecture Diagram:
```mermaid
{mermaid_content}
```

Parser-Generated Assessment:
{json.dumps(parser_truth, indent=2)}

Task: Enhance the following fields with concise, specific explanations (2-3 sentences max each):

1. For each attack path, provide a specific "rationale" explaining the vulnerability
2. For "description", provide a 1-sentence architecture summary
3. For overall "rationale", provide a 2-sentence security posture summary

Output ONLY valid JSON matching the original schema with enhanced fields.
"""

    try:
        if llm_model:
            response = generate_response_with_system(user_prompt, system_prompt, model=llm_model, max_tokens=2000)
        else:
            response = generate_response_with_system(user_prompt, system_prompt, max_tokens=2000)

        # Extract JSON from response
        response_text = response.strip()
        if "```json" in response_text:
            response_text = response_text.split("```json")[1].split("```")[0].strip()
        elif "```" in response_text:
            response_text = response_text.split("```")[1].split("```")[0].strip()

        enhanced = json.loads(response_text)
        enhanced["metadata"]["generated_by"] = "parser+llm"

        logger.info("LLM enhancement successful")
        return enhanced

    except Exception as e:
        logger.error(f"LLM enhancement failed: {e}")
        return parser_truth


def save_ground_truth(ground_truth: Dict, output_path: Optional[str] = None) -> str:
    """
    Save ground truth to JSON file.

    Args:
        ground_truth: Ground truth dict
        output_path: Optional custom output path (default: tests/data/ground_truth/<name>.json)

    Returns:
        Path to saved file
    """
    if output_path:
        save_path = Path(output_path)
    else:
        mmd_name = Path(ground_truth["architecture"]).stem
        save_path = Path("tests/data/ground_truth") / f"{mmd_name}.json"

    save_path.parent.mkdir(parents=True, exist_ok=True)

    with open(save_path, 'w') as f:
        json.dump(ground_truth, f, indent=2)

    logger.info(f"Ground truth saved to {save_path}")
    return str(save_path)


if __name__ == "__main__":
    # Quick test
    import sys

    if len(sys.argv) < 2:
        print("Usage: python3 -m chatbot.modules.ground_truth_generator <mmd_file> [--llm]")
        sys.exit(1)

    mmd_file = sys.argv[1]
    use_llm = "--llm" in sys.argv

    logging.basicConfig(level=logging.INFO)

    truth = generate_ground_truth(mmd_file, use_llm=use_llm)
    output_path = save_ground_truth(truth)

    print(f"\n✅ Ground truth generated: {output_path}")
    print(f"\nSummary:")
    print(f"  Controls: {len(truth['controls_present'])} present, {len(truth['controls_missing'])} missing")
    print(f"  Attack Paths: {len(truth['expected_attack_paths'])}")
    print(f"  Risk Score: {truth['expected_risk_score']}/100")
    print(f"  Defensibility: {truth['expected_defensibility']}/100")
