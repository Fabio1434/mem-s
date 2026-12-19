"""Inference adapters for the classical baseline and optional GNN models."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np

from .models.baseline import load_baseline, load_baseline_threshold
from .schema import NODE_FEATURE_NAMES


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


def score_gnn_nodes(
    graph: dict[str, Any],
    model_path: str | Path,
    history: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Score source hosts while retaining all nodes for GNN message passing.

    ``history`` holds the earlier snapshots (oldest first). It is only used when
    the checkpoint was trained with temporal context (``context_k`` > 0).
    """
    import torch

    from .graph.context import add_temporal_context
    from .models.gnn import create_model
    from .models.pyg_data import Scalers, raw_graph, to_data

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
    source_ids = [
        node["id"] for node in nodes
        if node.get("features") and float(node["features"][0]) > 0
    ]
    if not source_ids:
        return []

    legacy = "arch_version" not in checkpoint  # checkpoints written before the v2 models
    if legacy:
        model_name = f"{model_name}_basic"
        context_k, mode = 0, None
        scalers = Scalers(checkpoint["scaler_mean"], checkpoint["scaler_scale"])
        input_dim, edge_dim, kwargs = feature_dim, 0, {}
    else:
        context_k = int(checkpoint.get("context_k", 0))
        mode = checkpoint.get("preprocess")
        scalers = Scalers.from_dict(checkpoint["scalers"])
        input_dim = int(checkpoint["input_dim"])
        edge_dim = int(checkpoint.get("edge_dim", 0))
        kwargs = dict(checkpoint.get("model_kwargs", {}))

    # Keep destination-only nodes in the graph so their features can propagate
    # through the message-passing layers even though they get no direct decision.
    sequence = list(history or []) + [graph]
    contextual = add_temporal_context(sequence, len(sequence) - 1, context_k)
    data = to_data(raw_graph(contextual, mode), scalers)
    positions = {node["id"]: i for i, node in enumerate(contextual["nodes"])}

    model = create_model(model_name, input_dim=input_dim,
                         hidden_dim=int(checkpoint.get("hidden_dim", 32)),
                         edge_dim=edge_dim, **kwargs)
    model.load_state_dict(checkpoint["state_dict"])
    model.eval()
    with torch.no_grad():
        probabilities = torch.softmax(
            model(data.x, data.edge_index, data.edge_attr), dim=1
        )[:, 1].tolist()
    return [
        {
            "source_ip": str(node_id),
            "score": float(probabilities[positions[node_id]]),
            "timestamp": float(graph.get("timestamp", 0)),
        }
        for node_id in source_ids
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
