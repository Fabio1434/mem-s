"""Temporal context, preprocessing and neighbourhood aggregates."""
import numpy as np

from gnn_sdn_apt.graph.context import (
    AGE_FEATURE, STALE_FEATURE, add_temporal_context, contextualize,
    neighbourhood_features, signed_log1p,
)


def _graph(window, nodes, edges):
    return {
        "timestamp": float(window * 10), "window_id": window,
        "node_feature_names": ["a", "b"], "edge_feature_names": ["w"],
        "nodes": [{"id": n, "features": [float(f), 1.0], "label": lab, "label_count": 1}
                  for n, f, lab in nodes],
        "edges": [{"source": s, "target": t, "features": [1.0], "label": -1, "observations": 1}
                  for s, t in edges],
    }


def test_context_keeps_previous_window_hosts_and_edges_but_not_their_labels():
    graphs = [
        _graph(0, [("A", 5, 1), ("B", 1, 0)], [("A", "B")]),
        _graph(1, [("B", 2, 1), ("C", 3, 0)], [("B", "C")]),
    ]
    merged = add_temporal_context(graphs, 1, k=1)
    nodes = {n["id"]: n for n in merged["nodes"]}
    assert set(nodes) == {"A", "B", "C"}
    assert merged["node_feature_names"][-1] == STALE_FEATURE
    assert merged["edge_feature_names"][-1] == AGE_FEATURE
    assert nodes["A"]["features"][-1] == 1.0 and nodes["A"]["label"] == -1  # stale: no supervision
    assert nodes["B"]["features"][-1] == 0.0 and nodes["B"]["label"] == 1   # current window wins
    ages = {(e["source"], e["target"]): e["features"][-1] for e in merged["edges"]}
    assert ages == {("A", "B"): 1.0, ("B", "C"): 0.0}


def test_context_ignores_windows_older_than_k_and_k_zero_is_identity():
    graphs = [_graph(0, [("A", 1, 0)], []), _graph(5, [("B", 1, 0)], [])]
    assert add_temporal_context(graphs, 1, k=0) is graphs[1]
    assert {n["id"] for n in add_temporal_context(graphs, 1, k=2)["nodes"]} == {"B"}
    assert len(contextualize(graphs, 1)) == 2


def test_signed_log1p_is_monotone_odd_and_finite():
    values = np.array([-1e6, -1.0, 0.0, 1.0, 1e9])
    out = signed_log1p(values)
    assert np.all(np.isfinite(out)) and np.all(np.diff(out) > 0)
    assert out[2] == 0.0 and np.isclose(out[0], -signed_log1p(np.array([1e6]))[0])


def test_neighbourhood_features_shape_and_directionality():
    graph = _graph(0, [("A", 1, 0), ("B", 2, 0), ("C", 4, 0)], [("A", "B"), ("B", "C")])
    names, matrix = neighbourhood_features(graph)
    assert matrix.shape == (3, len(names))
    row = {n["id"]: matrix[i] for i, n in enumerate(graph["nodes"])}
    out_mean = names.index("out_mean:a")
    in_mean = names.index("in_mean:a")
    assert row["A"][out_mean] == 2.0 and row["A"][in_mean] == 0.0   # A -> B only
    assert row["C"][in_mean] == 2.0 and row["C"][out_mean] == 0.0   # B -> C only
    assert row["B"][names.index("graph_out_degree")] == 1.0
