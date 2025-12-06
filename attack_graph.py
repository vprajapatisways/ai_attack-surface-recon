"""
attack_graph.py

Utility functions for working with the defensive attack graph:
- shortest path between hosts
- collecting high-risk vulnerabilities
- exporting for visualization (pyvis)
- listing paths to outcome nodes
- summarizing host-level risk
- exporting graph structure to a JSON-friendly dict
"""

import networkx as nx
from typing import List, Optional, Dict, Any


def shortest_path_between_hosts(G: nx.DiGraph, start_ip: str, target_ip: str) -> Optional[List[str]]:
    start = f"host:{start_ip}"
    target = f"host:{target_ip}"
    try:
        return nx.shortest_path(G, source=start, target=target)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return None


def collect_high_risk_vulns(G: nx.DiGraph, top_n: int = 10) -> List[Dict[str, Any]]:
    """
    Rank vulnerability nodes by a simple score:
      score = severity_base + node_degree
    Severity base weights: critical=10, high=5, medium=1, else 0.
    """
    vulns: List[Dict[str, Any]] = []
    for n, data in G.nodes(data=True):
        if data.get("type") != "vuln":
            continue
        sev = data.get("severity", "unknown")
        degree = G.degree(n)
        base = {"critical": 10, "high": 5, "medium": 1}.get(str(sev).lower(), 0)
        score = base + degree
        vulns.append(
            {
                "node": n,
                "cve": data.get("cve"),
                "ip": data.get("ip"),
                "port": data.get("port"),
                "severity": sev,
                "score": score,
            }
        )
    return sorted(vulns, key=lambda x: x["score"], reverse=True)[:top_n]


def host_risk_summary(G: nx.DiGraph, top_n: int = 20) -> List[Dict[str, Any]]:
    """
    Aggregate vulnerability scores per host using the same scoring heuristic
    as collect_high_risk_vulns().
    """
    vulns = collect_high_risk_vulns(G, top_n=10_000)  # effectively all
    host_scores: Dict[str, Dict[str, Any]] = {}

    for v in vulns:
        ip = v.get("ip")
        if not ip:
            continue
        sev = str(v.get("severity") or "unknown").lower()
        base = {"critical": 10, "high": 5, "medium": 1}.get(sev, 0)
        score = base
        if ip not in host_scores:
            host_scores[ip] = {
                "ip": ip,
                "total_score": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "vuln_count": 0,
            }
        host_scores[ip]["total_score"] += score
        host_scores[ip]["vuln_count"] += 1
        if sev in ("critical", "high", "medium", "low"):
            host_scores[ip][sev] += 1

    hosts_list = list(host_scores.values())
    hosts_list.sort(key=lambda x: x["total_score"], reverse=True)
    return hosts_list[:top_n]


def export_graph_for_visualization(G: nx.DiGraph, out_html: str = "attack_graph.html"):
    """
    Export the graph as an interactive HTML (pyvis).
    Hosts, services, vulns, and outcomes are styled differently.
    """
    from pyvis.network import Network

    net = Network(height="750px", width="100%", directed=True, bgcolor="#111111")
    net.barnes_hut()

    for n, data in G.nodes(data=True):
        ntype = data.get("type")
        label = data.get("ip") if ntype == "host" else n
        title_lines = [f"{k}: {v}" for k, v in data.items() if k != "type"]
        title = "<br>".join(title_lines)

        color = "#97C2FC"
        shape = "dot"
        if ntype == "vuln":
            color = "#FFA07A"
        elif ntype == "host":
            color = "#A0FFA0"
            shape = "box"
        elif ntype == "outcome":
            color = "#FFD700"
            shape = "triangle"

        net.add_node(n, label=label, title=title, color=color, shape=shape)

    for u, v in G.edges():
        net.add_edge(u, v)

    net.show(out_html)


def list_paths_to_outcomes(G: nx.DiGraph, max_paths: int = 20) -> List[List[str]]:
    """
    All simple paths from any host node to any outcome node (capped by max_paths).
    Useful to understand possible defensive impact chains.
    """
    outcome_nodes = [n for n, d in G.nodes(data=True) if d.get("type") == "outcome"]
    host_nodes = [n for n, d in G.nodes(data=True) if d.get("type") == "host"]
    paths: List[List[str]] = []
    for h in host_nodes:
        for o in outcome_nodes:
            for p in nx.all_simple_paths(G, h, o):
                paths.append(p)
                if len(paths) >= max_paths:
                    return paths
    return paths


def graph_to_dict(G: nx.DiGraph) -> Dict[str, Any]:
    """
    Convert the graph into a JSON-serializable dict with:
      { "nodes": [...], "edges": [...] }
    """
    nodes = []
    for n, d in G.nodes(data=True):
        node_data = {"id": n}
        node_data.update(d)
        nodes.append(node_data)

    edges = []
    for u, v in G.edges():
        edges.append({"source": u, "target": v})

    return {"nodes": nodes, "edges": edges}
