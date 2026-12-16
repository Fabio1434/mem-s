"""Inference adapters for the classical baseline and optional GNN models."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np

from .models.baseline import load_baseline, load_baseline_threshold
from .schema import EDGE_FEATURE_NAMES, NODE_FEATURE_NAMES


def score_baseline_nodes(
    graph: dict[str, Any],
    model_path: str | Path,
) -> list[dict[str, Any]]:
    """Score source hosts in one graph snapshot with a fitted baseline model."""
    estimator, expected_features = load_baseline(model_path)
    if expected_features != NODE_FEATURE_NAMES:
        raise ValueError("Model feature schema differs from the current graph schema")

    # Supervision is assigned to source hosts; do not classify destination-only nodes.
    nodes = [
        node for node in graph.get("nodes", [])
        if node.get("features") and float(node["features"][0]) > 0
    ]
    if not nodes:
        return []
    matrix = np.asarray([node["features"] for node in nodes], dtype=float)
    probabilities = estimator.predict_proba(matrix)
    classes = list(estimator.classes_)
    suspicious_index = classes.index(1) if 1 in classes else -1
    scores = probabilities[:, suspicious_index] if suspicious_index >= 0 else np.zeros(len(nodes))
    return [
        {
            "source_ip": str(node["id"]),
            "score": float(score),
            "timestamp": float(graph.get("timestamp", 0)),
        }
        for node, score in zip(nodes, scores, strict=True)
    ]


def _edge_tensors(graph: dict[str, Any], index: dict[str, int], torch):
    """Build the same sorted bidirectional edge tensors used during GAT training."""
    rows = []
    for edge in graph.get("edges", []):
        source, target = edge.get("source"), edge.get("target")
        if source not in index or target not in index:
            continue
        raw_features = edge.get("features") or []
        values = []
        for position in range(len(EDGE_FEATURE_NAMES)):
            try:
                value = float(raw_features[position])
                if not np.isfinite(value):
                    value = 0.0
            except (IndexError, TypeError, ValueError):
                value = 0.0
            values.append(value)
        src_index, dst_index = index[source], index[target]
        rows.append((src_index, dst_index, values))
        rows.append((dst_index, src_index, values))
    rows.sort(key=lambda item: (item[0], item[1], tuple(item[2])))

    edge_index = (
        torch.tensor([[row[0], row[1]] for row in rows], dtype=torch.long).t().contiguous()
        if rows else torch.empty((2, 0), dtype=torch.long)
    )
    edge_attr = (
        torch.tensor([row[2] for row in rows], dtype=torch.float32)
        if rows else torch.empty((0, len(EDGE_FEATURE_NAMES)), dtype=torch.float32)
    )
    return edge_index, edge_attr


def score_gnn_nodes(
    graph: dict[str, Any],
    model_path: str | Path,
) -> list[dict[str, Any]]:
    """Score source hosts while retaining all nodes and edge attributes for message passing."""
    import torch

    from .models.gnn import create_model

    checkpoint = torch.load(model_path, map_location="cpu", weights_only=False)
    model_name = str(checkpoint["model_name"])
    feature_dim = int(checkpoint.get("feature_dim", len(NODE_FEATURE_NAMES)))
    if feature_dim != len(NODE_FEATURE_NAMES):
        raise ValueError("Saved GNN feature schema differs from the current graph schema")
    saved_names = checkpoint.get("feature_names", NODE_FEATURE_NAMES)
    if list(saved_names) != NODE_FEATURE_NAMES:
        raise ValueError("Saved GNN feature names differ from the current graph schema")

    nodes = graph.get("nodes", [])
    if not nodes:
        return []
    source_positions = [
        i for i, node in enumerate(nodes)
        if node.get("features") and float(node["features"][0]) > 0
    ]
    if not source_positions:
        return []

    # Keep destination-only nodes so their information can propagate through the graph.
    index = {node["id"]: i for i, node in enumerate(nodes)}
    x = torch.tensor([node["features"] for node in nodes], dtype=torch.float32)
    means = checkpoint.get("scaler_mean")
    scales = checkpoint.get("scaler_scale")
    if means is not None and scales is not None:
        mean_tensor = torch.tensor(means, dtype=torch.float32)
        scale_tensor = torch.tensor(scales, dtype=torch.float32).clamp_min(1e-12)
        x = (x - mean_tensor) / scale_tensor

    edge_index, edge_attr = _edge_tensors(graph, index, torch)
    edge_dim = int(checkpoint.get("edge_dim", 0))
    if edge_dim:
        expected_edge_names = checkpoint.get("edge_feature_names", EDGE_FEATURE_NAMES)
        if list(expected_edge_names) != EDGE_FEATURE_NAMES:
            raise ValueError("Saved GNN edge feature names differ from the current graph schema")
        edge_means = checkpoint.get("edge_scaler_mean")
        edge_scales = checkpoint.get("edge_scaler_scale")
        if edge_means is not None and edge_scales is not None and edge_attr.numel() > 0:
            mean_tensor = torch.tensor(edge_means, dtype=torch.float32)
            scale_tensor = torch.tensor(edge_scales, dtype=torch.float32).clamp_min(1e-12)
            edge_attr = (edge_attr - mean_tensor) / scale_tensor
        if edge_attr.shape[1] != edge_dim:
            raise ValueError("Graph edge feature dimension differs from the saved GAT model")

    model = create_model(
        model_name,
        input_dim=feature_dim,
        hidden_dim=int(checkpoint.get("hidden_dim", 32)),
        dropout=float(checkpoint.get("dropout", 0.25)),
        heads=int(checkpoint.get("attention_heads", 4)),
        edge_dim=edge_dim,
    )
    model.load_state_dict(checkpoint["state_dict"])
    model.eval()
    with torch.no_grad():
        if edge_dim:
            probabilities = torch.softmax(model(x, edge_index, edge_attr), dim=1)[:, 1].tolist()
        else:
            probabilities = torch.softmax(model(x, edge_index), dim=1)[:, 1].tolist()
    return [
        {
            "source_ip": str(nodes[position]["id"]),
            "score": float(probabilities[position]),
            "timestamp": float(graph.get("timestamp", 0)),
        }
        for position in source_positions
    ]


def load_saved_threshold(
    model_name: str,
    model_path: str | Path,
    fallback: float = 0.9,
) -> float:
    """Load the threshold persisted alongside a trained baseline/GNN artifact."""
    if model_name.lower() == "baseline":
        return load_baseline_threshold(model_path, fallback=fallback)

    import torch

    checkpoint = torch.load(model_path, map_location="cpu", weights_only=False)
    threshold = float(checkpoint.get("threshold", fallback))
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("Saved model threshold must be in the [0, 1] interval")
    return threshold
