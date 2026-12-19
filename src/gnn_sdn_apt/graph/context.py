"""Temporal context, feature preprocessing and neighbourhood aggregation.

These helpers are shared by training, inference and the benchmark so that every
model (Random Forest, GCN, GAT) sees *exactly the same information*:

* ``add_temporal_context`` merges the last ``k`` windows into each snapshot.
  Hosts seen only in an earlier window stay in the graph (``stale = 1``) and
  their edges carry an ``age_windows`` attribute. A low-and-slow APT hop that
  happened one window ago is therefore still visible.
* ``signed_log1p`` tames the heavy-tailed byte/packet counters.
* ``neighbourhood_features`` gives the classical baseline the *same* graph
  information as the GNN (hand-engineered aggregates) so the comparison is fair.
"""
from __future__ import annotations

from typing import Any

import numpy as np

STALE_FEATURE = "stale"
AGE_FEATURE = "age_windows"


def signed_log1p(values: np.ndarray) -> np.ndarray:
    """sign(x) * log(1 + |x|): compresses counters spanning many orders of magnitude."""
    array = np.asarray(values, dtype=float)
    return np.sign(array) * np.log1p(np.abs(array))


def preprocess(values: np.ndarray, mode: str | None) -> np.ndarray:
    """Apply a named preprocessing step (``None``/``"none"`` keeps legacy behaviour)."""
    if mode in (None, "none"):
        return np.asarray(values, dtype=float)
    if mode == "signed_log1p":
        return signed_log1p(values)
    raise ValueError(f"Unknown preprocessing mode: {mode}")


def add_temporal_context(
    graphs: list[dict[str, Any]],
    index: int,
    k: int,
) -> dict[str, Any]:
    """Return snapshot ``index`` enriched with the previous ``k`` windows.

    Labels are kept only for hosts observed in the *current* window, so the
    supervision signal is identical with and without context.
    """
    current = graphs[index]
    if k <= 0:
        return current

    current_window = current.get("window_id")
    nodes: dict[str, dict[str, Any]] = {}
    for node in current.get("nodes", []):
        nodes[node["id"]] = {**node, "features": list(node["features"]) + [0.0]}
    edges: dict[tuple[str, str, int], list[float]] = {}
    for edge in current.get("edges", []):
        edges[(edge["source"], edge["target"], 0)] = list(edge["features"]) + [0.0]

    # Walk backwards through earlier windows that are within k windows.
    for back in range(index - 1, -1, -1):
        previous = graphs[back]
        if current_window is None or previous.get("window_id") is None:
            age = index - back
        else:
            age = int(current_window) - int(previous["window_id"])
        if age < 1:
            continue
        if age > k:
            break
        for node in previous.get("nodes", []):
            if node["id"] not in nodes:
                nodes[node["id"]] = {
                    "id": node["id"],
                    "features": list(node["features"]) + [1.0],
                    "label": -1,
                    "label_count": 0,
                }
        for edge in previous.get("edges", []):
            key = (edge["source"], edge["target"], age)
            if key not in edges:
                edges[key] = list(edge["features"]) + [float(age)]

    names = list(current.get("node_feature_names", []))
    edge_names = list(current.get("edge_feature_names", []))
    return {
        **{key: value for key, value in current.items() if key not in ("nodes", "edges")},
        "node_feature_names": names + [STALE_FEATURE],
        "edge_feature_names": edge_names + [AGE_FEATURE],
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": [
            {"source": s, "target": t, "features": feats, "label": -1, "observations": 1}
            for (s, t, _age), feats in sorted(edges.items())
        ],
    }


def contextualize(graphs: list[dict[str, Any]], k: int) -> list[dict[str, Any]]:
    """Apply :func:`add_temporal_context` to a chronologically sorted list."""
    return [add_temporal_context(graphs, i, k) for i in range(len(graphs))]


def neighbourhood_features(graph: dict[str, Any]) -> tuple[list[str], np.ndarray]:
    """Hand-engineered graph aggregates for the Random Forest.

    For every node: own features, mean/max over out-neighbours and in-neighbours,
    mean over the undirected 2-hop neighbourhood, and in/out degree. This is the
    strongest "graph-aware but not neural" baseline we can build cheaply.
    """
    nodes = graph.get("nodes", [])
    names = list(graph.get("node_feature_names", []))
    count = len(nodes)
    if count == 0:
        return [], np.zeros((0, 0))
    x = np.asarray([node["features"] for node in nodes], dtype=float)
    position = {node["id"]: i for i, node in enumerate(nodes)}
    adjacency = np.zeros((count, count), dtype=float)
    for edge in graph.get("edges", []):
        s, t = position.get(edge["source"]), position.get(edge["target"])
        if s is not None and t is not None and s != t:
            adjacency[s, t] = 1.0

    def mean_over(matrix: np.ndarray) -> np.ndarray:
        degree = matrix.sum(axis=1, keepdims=True)
        return np.divide(matrix @ x, degree, out=np.zeros_like(x), where=degree > 0)

    def max_over(matrix: np.ndarray) -> np.ndarray:
        result = np.zeros_like(x)
        for i in range(count):
            members = np.flatnonzero(matrix[i])
            if members.size:
                result[i] = x[members].max(axis=0)
        return result

    out_adj, in_adj = adjacency, adjacency.T
    undirected = ((adjacency + adjacency.T) > 0).astype(float)
    two_hop = ((undirected @ undirected) > 0).astype(float)
    np.fill_diagonal(two_hop, 0.0)

    blocks = [
        x, mean_over(out_adj), mean_over(in_adj), max_over(out_adj), max_over(in_adj),
        mean_over(two_hop),
        out_adj.sum(axis=1, keepdims=True), in_adj.sum(axis=1, keepdims=True),
    ]
    prefixes = ["self", "out_mean", "in_mean", "out_max", "in_max", "hop2_mean"]
    feature_names = [f"{p}:{n}" for p in prefixes for n in names] + ["graph_out_degree", "graph_in_degree"]
    return feature_names, np.concatenate(blocks, axis=1)
