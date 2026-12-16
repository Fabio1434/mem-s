"""Train and evaluate GCN or edge-aware GAT on chronological graph snapshots."""
from __future__ import annotations

import copy
import json
import random
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.preprocessing import StandardScaler
from torch_geometric.data import Data

from ..graph.io import read_graphs
from ..schema import EDGE_FEATURE_NAMES, NODE_FEATURE_NAMES
from .gnn import create_model


def _edge_rows(graph: dict[str, Any], index: dict[str, int]) -> list[tuple[int, int, list[float]]]:
    """Create bidirectional message-passing edges while retaining flow attributes."""
    rows: list[tuple[int, int, list[float]]] = []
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
    # Stable ordering keeps edge_index and edge_attr aligned across runs.
    rows.sort(key=lambda item: (item[0], item[1], tuple(item[2])))
    return rows


def _to_data(graph: dict[str, Any]) -> Data:
    index = {node["id"]: position for position, node in enumerate(graph.get("nodes", []))}
    if not index:
        return Data(
            x=torch.zeros((0, len(NODE_FEATURE_NAMES)), dtype=torch.float32),
            edge_index=torch.empty((2, 0), dtype=torch.long),
            edge_attr=torch.empty((0, len(EDGE_FEATURE_NAMES)), dtype=torch.float32),
            y=torch.empty((0,), dtype=torch.long),
        )

    x = torch.tensor([node["features"] for node in graph["nodes"]], dtype=torch.float32)
    y = torch.tensor(
        [int(node.get("label", -1)) for node in graph["nodes"]], dtype=torch.long
    )
    rows = _edge_rows(graph, index)
    edge_index = (
        torch.tensor([[row[0], row[1]] for row in rows], dtype=torch.long).t().contiguous()
        if rows else torch.empty((2, 0), dtype=torch.long)
    )
    edge_attr = (
        torch.tensor([row[2] for row in rows], dtype=torch.float32)
        if rows else torch.empty((0, len(EDGE_FEATURE_NAMES)), dtype=torch.float32)
    )
    return Data(x=x, edge_index=edge_index, edge_attr=edge_attr, y=y)


def _labels_in(graphs: list[Data]) -> set[int]:
    return {
        int(label)
        for data in graphs
        for label in data.y[data.y >= 0].tolist()
    }


def _forward(model, data: Data, model_name: str):
    if model_name == "gat":
        return model(data.x, data.edge_index, data.edge_attr)
    return model(data.x, data.edge_index)


def _choose_threshold(
    y_true: np.ndarray,
    scores: np.ndarray,
    configured_threshold: float,
) -> tuple[float, dict[str, float]]:
    """Select validation threshold by F1, tie-breaking toward lower FPR then higher threshold."""
    candidates = sorted(set(np.linspace(0.05, 0.95, 19).tolist() + [configured_threshold]))
    best_threshold = configured_threshold
    best_key = (-1.0, -1.0, -1.0)
    for candidate in candidates:
        predicted = (scores >= candidate).astype(int)
        matrix = confusion_matrix(y_true, predicted, labels=[0, 1])
        tn, fp, _fn, _tp = matrix.ravel()
        f1 = float(f1_score(y_true, predicted, zero_division=0))
        fpr = float(fp / (fp + tn)) if tn + fp else 0.0
        key = (f1, -fpr, candidate)
        if key > best_key:
            best_key = key
            best_threshold = float(candidate)
    return best_threshold, {
        "validation_f1": float(best_key[0]),
        "validation_false_positive_rate": float(-best_key[1]),
    }


def _validation_loss(model, graphs: list[Data], model_name: str) -> float:
    model.eval()
    weighted_loss = 0.0
    observations = 0
    with torch.no_grad():
        for data in graphs:
            mask = data.y >= 0
            if not bool(mask.any()):
                continue
            logits = _forward(model, data, model_name)
            count = int(mask.sum())
            weighted_loss += float(F.cross_entropy(logits[mask], data.y[mask], reduction="sum"))
            observations += count
    return weighted_loss / observations if observations else float("inf")


def train_gnn(
    graphs_path: str | Path,
    model_path: str | Path,
    report_path: str | Path,
    model_name: str = "gcn",
    epochs: int = 150,
    learning_rate: float = 0.001,
    hidden_dim: int = 64,
    threshold: float = 0.9,
    calibrate_threshold: bool = False,
    dropout: float = 0.30,
    attention_heads: int = 4,
    weight_decay: float = 0.0005,
    patience: int = 20,
    seed: int = 42,
) -> dict[str, Any]:
    """Train chronologically, early-stop on validation loss, and test only on later snapshots.

    GAT additionally consumes the five edge-level flow features. Scaling is fitted
    on training snapshots only. Class weights are also computed from training labels.
    """
    model_name = model_name.strip().lower()
    if model_name not in {"gcn", "gat"}:
        raise ValueError("model_name must be 'gcn' or 'gat'")
    if epochs < 1 or patience < 1:
        raise ValueError("epochs and patience must be positive")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be in the [0, 1] interval")
    if not 0.0 <= dropout < 1.0:
        raise ValueError("dropout must be in the [0, 1) interval")
    if learning_rate <= 0 or weight_decay < 0:
        raise ValueError("learning_rate must be positive and weight_decay non-negative")

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

    graphs = sorted(read_graphs(graphs_path), key=lambda graph: float(graph.get("timestamp", 0)))
    usable_graphs = [
        graph for graph in graphs
        if graph.get("nodes") and any(int(node.get("label", -1)) in (0, 1) for node in graph["nodes"])
    ]
    datasets = [_to_data(graph) for graph in usable_graphs]
    if len(datasets) < 3:
        raise ValueError(
            f"Need at least 3 labeled graph snapshots for a temporal GNN split; found {len(datasets)}."
        )
    if _labels_in(datasets) != {0, 1}:
        raise ValueError("Graph dataset must include both normal (0) and suspicious (1) labels.")

    use_validation = False
    if calibrate_threshold and len(datasets) >= 6:
        train_cut = max(2, int(len(datasets) * 0.6))
        validation_cut = max(train_cut + 1, int(len(datasets) * 0.8))
        validation_cut = min(validation_cut, len(datasets) - 1)
        candidate_train = datasets[:train_cut]
        candidate_validation = datasets[train_cut:validation_cut]
        candidate_test = datasets[validation_cut:]
        if (
            _labels_in(candidate_train) == {0, 1}
            and _labels_in(candidate_validation) == {0, 1}
            and _labels_in(candidate_test) == {0, 1}
        ):
            train_graphs = candidate_train
            validation_graphs = candidate_validation
            test_graphs = candidate_test
            use_validation = True
            split_method = "temporal-train-validation-test"
        else:
            split_method = "temporal-train-test-70-30-validation-unavailable"
    else:
        split_method = "temporal-train-test-70-30-validation-unavailable"

    if not use_validation:
        split_at = max(1, int(len(datasets) * 0.7))
        split_at = min(split_at, len(datasets) - 1)
        train_graphs, test_graphs = datasets[:split_at], datasets[split_at:]
        validation_graphs = []

    if _labels_in(train_graphs) != {0, 1}:
        raise ValueError("Chronological training partition must contain both classes.")
    if _labels_in(test_graphs) != {0, 1}:
        raise ValueError("Chronological test partition must contain both classes.")

    # Fit node and edge normalization on training data only.
    node_scaler = StandardScaler()
    train_nodes = torch.cat([graph.x for graph in train_graphs], dim=0).numpy()
    node_scaler.fit(train_nodes)
    for data in datasets:
        data.x = torch.tensor(node_scaler.transform(data.x.numpy()), dtype=torch.float32)

    edge_scaler = None
    train_edges = [graph.edge_attr for graph in train_graphs if graph.edge_attr.numel() > 0]
    if train_edges:
        edge_scaler = StandardScaler()
        edge_scaler.fit(torch.cat(train_edges, dim=0).numpy())
        for data in datasets:
            if data.edge_attr.numel() > 0:
                data.edge_attr = torch.tensor(
                    edge_scaler.transform(data.edge_attr.numpy()), dtype=torch.float32
                )

    model_edge_dim = len(EDGE_FEATURE_NAMES) if model_name == "gat" else 0
    model = create_model(
        model_name,
        input_dim=len(NODE_FEATURE_NAMES),
        hidden_dim=hidden_dim,
        dropout=dropout,
        heads=attention_heads,
        edge_dim=model_edge_dim,
    )
    train_labels = torch.cat([data.y[data.y >= 0] for data in train_graphs])
    class_counts = torch.bincount(train_labels, minlength=2).float()
    class_weights = class_counts.sum() / (2.0 * class_counts.clamp_min(1.0))
    loss_fn = torch.nn.CrossEntropyLoss(weight=class_weights)
    optimizer = torch.optim.Adam(
        model.parameters(), lr=learning_rate, weight_decay=weight_decay
    )

    best_state = None
    best_validation_loss = float("inf")
    best_epoch = 0
    epochs_without_improvement = 0
    epochs_completed = 0

    for epoch in range(1, epochs + 1):
        model.train()
        for data in train_graphs:
            mask = data.y >= 0
            if not bool(mask.any()):
                continue
            optimizer.zero_grad()
            logits = _forward(model, data, model_name)
            loss = loss_fn(logits[mask], data.y[mask])
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
            optimizer.step()
        epochs_completed = epoch

        if use_validation:
            val_loss = _validation_loss(model, validation_graphs, model_name)
            if val_loss < best_validation_loss - 1e-5:
                best_validation_loss = val_loss
                best_epoch = epoch
                best_state = copy.deepcopy(model.state_dict())
                epochs_without_improvement = 0
            else:
                epochs_without_improvement += 1
            if epochs_without_improvement >= patience:
                break

    if best_state is not None:
        model.load_state_dict(best_state)

    threshold_used = float(threshold)
    threshold_selection = "configured"
    validation_metrics: dict[str, float] = {}
    if use_validation:
        model.eval()
        validation_truth: list[int] = []
        validation_scores: list[float] = []
        with torch.no_grad():
            for data in validation_graphs:
                mask = data.y >= 0
                if not bool(mask.any()):
                    continue
                scores = torch.softmax(_forward(model, data, model_name), dim=1)[:, 1]
                validation_truth.extend(data.y[mask].tolist())
                validation_scores.extend(scores[mask].tolist())
        threshold_used, validation_metrics = _choose_threshold(
            np.asarray(validation_truth, dtype=int),
            np.asarray(validation_scores, dtype=float),
            configured_threshold=threshold,
        )
        threshold_selection = "validation-f1"
        validation_metrics["best_validation_loss"] = float(best_validation_loss)
        validation_metrics["best_epoch"] = float(best_epoch)

    model.eval()
    truth: list[int] = []
    predicted: list[int] = []
    with torch.no_grad():
        for data in test_graphs:
            mask = data.y >= 0
            if not bool(mask.any()):
                continue
            scores = torch.softmax(_forward(model, data, model_name), dim=1)[:, 1]
            truth.extend(data.y[mask].tolist())
            predicted.extend((scores[mask] >= threshold_used).to(torch.long).tolist())

    if not truth:
        raise ValueError("The temporal test partition contains no labeled nodes.")
    matrix = confusion_matrix(truth, predicted, labels=[0, 1])
    tn, fp, fn, tp = matrix.ravel()
    report = {
        "model": model_name.upper(),
        "split_method": split_method,
        "threshold": threshold_used,
        "threshold_selection": threshold_selection,
        "configured_threshold": float(threshold),
        "validation_metrics": validation_metrics,
        "graph_snapshots": len(datasets),
        "train_graph_snapshots": len(train_graphs),
        "validation_graph_snapshots": len(validation_graphs),
        "test_graph_snapshots": len(test_graphs),
        "train_timestamps": [float(g.get("timestamp", 0)) for g in usable_graphs[:len(train_graphs)]],
        "validation_timestamps": [float(g.get("timestamp", 0)) for g in usable_graphs[len(train_graphs):len(train_graphs) + len(validation_graphs)]],
        "test_timestamps": [float(g.get("timestamp", 0)) for g in usable_graphs[-len(test_graphs):]],
        "epochs_requested": epochs,
        "epochs_completed": epochs_completed,
        "best_epoch": best_epoch if use_validation else epochs_completed,
        "patience": patience,
        "seed": seed,
        "hidden_dim": hidden_dim,
        "dropout": dropout,
        "attention_heads": attention_heads if model_name == "gat" else None,
        "learning_rate": learning_rate,
        "weight_decay": weight_decay,
        "class_counts_train": {
            "normal": int(class_counts[0].item()),
            "suspicious": int(class_counts[1].item()),
        },
        "edge_features_used": model_name == "gat",
        "edge_feature_names": EDGE_FEATURE_NAMES if model_name == "gat" else [],
        "node_feature_names": NODE_FEATURE_NAMES,
        "test_observations": len(truth),
        "test_class_counts": {
            "normal": int((np.asarray(truth) == 0).sum()),
            "suspicious": int((np.asarray(truth) == 1).sum()),
        },
        "accuracy": float(accuracy_score(truth, predicted)),
        "precision": float(precision_score(truth, predicted, zero_division=0)),
        "recall": float(recall_score(truth, predicted, zero_division=0)),
        "f1": float(f1_score(truth, predicted, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "confusion_matrix_labels_0_1": matrix.tolist(),
    }

    artifact = Path(model_path)
    artifact.parent.mkdir(parents=True, exist_ok=True)
    torch.save({
        "architecture_version": 2,
        "model_name": model_name,
        "feature_dim": len(NODE_FEATURE_NAMES),
        "edge_dim": model_edge_dim,
        "hidden_dim": hidden_dim,
        "dropout": dropout,
        "attention_heads": attention_heads,
        "feature_names": NODE_FEATURE_NAMES,
        "edge_feature_names": EDGE_FEATURE_NAMES if model_name == "gat" else [],
        "scaler_mean": node_scaler.mean_.tolist(),
        "scaler_scale": node_scaler.scale_.tolist(),
        "edge_scaler_mean": edge_scaler.mean_.tolist() if edge_scaler else None,
        "edge_scaler_scale": edge_scaler.scale_.tolist() if edge_scaler else None,
        "threshold": threshold_used,
        "threshold_selection": threshold_selection,
        "seed": seed,
        "state_dict": model.state_dict(),
    }, artifact)
    report_file = Path(report_path)
    report_file.parent.mkdir(parents=True, exist_ok=True)
    report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
