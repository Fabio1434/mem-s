"""Train and evaluate a GCN or GAT on temporal graph snapshots.

Training improvements over the first version (each one is a switch so it can be
ablated in the thesis):

* ``signed_log1p`` feature preprocessing before standardisation;
* class-weighted cross-entropy (attack windows are rare);
* temporal context: the last ``context_k`` windows are merged into each graph;
* edge features and direction-aware message passing (see ``gnn.py``);
* mini-batches of snapshots, early stopping on validation PR-AUC, fixed seed.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import numpy as np
import torch
from sklearn.metrics import (
    accuracy_score, average_precision_score, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score, roc_curve,
)
from torch_geometric.data import Batch, Data

from ..graph.context import contextualize
from ..graph.io import read_graphs
from ..schema import NODE_FEATURE_NAMES
from .gnn import create_model
from .pyg_data import RawGraph, Scalers, raw_graph, to_data

DEFAULT_PREPROCESS = "signed_log1p"


# --------------------------------------------------------------------------- #
# Metrics and thresholds                                                       #
# --------------------------------------------------------------------------- #
def ranking_metrics(y_true: np.ndarray, scores: np.ndarray, max_fpr: float = 0.05) -> dict[str, float]:
    """Threshold-free metrics: PR-AUC (average precision), ROC-AUC, recall at FPR <= max_fpr."""
    y_true = np.asarray(y_true, dtype=int)
    scores = np.asarray(scores, dtype=float)
    if len(np.unique(y_true)) < 2:
        return {"pr_auc": float("nan"), "roc_auc": float("nan"), "recall_at_fpr": float("nan")}
    fpr, tpr, _ = roc_curve(y_true, scores)
    allowed = tpr[fpr <= max_fpr]
    return {
        "pr_auc": float(average_precision_score(y_true, scores)),
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "recall_at_fpr": float(allowed.max()) if allowed.size else 0.0,
    }


def choose_threshold(
    y_true: np.ndarray, scores: np.ndarray, configured_threshold: float
) -> tuple[float, dict[str, float]]:
    """Select validation threshold by F1, tie-breaking toward lower FPR then higher threshold."""
    candidates = sorted(set(np.linspace(0.05, 0.95, 19).tolist() + [configured_threshold]))
    best_threshold = configured_threshold
    best_key = (-1.0, -1.0, -1.0)
    for candidate in candidates:
        predicted = (scores >= candidate).astype(int)
        tn, fp, _fn, _tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
        f1 = float(f1_score(y_true, predicted, zero_division=0))
        fpr = float(fp / (fp + tn)) if tn + fp else 0.0
        key = (f1, -fpr, candidate)
        if key > best_key:
            best_key, best_threshold = key, float(candidate)
    return best_threshold, {
        "validation_f1": float(best_key[0]),
        "validation_false_positive_rate": float(-best_key[1]),
    }


_choose_threshold = choose_threshold  # backwards-compatible name


def threshold_metrics(truth, scores, threshold: float) -> dict[str, Any]:
    predicted = (np.asarray(scores) >= threshold).astype(int)
    matrix = confusion_matrix(truth, predicted, labels=[0, 1])
    tn, fp, fn, tp = matrix.ravel()
    return {
        "accuracy": float(accuracy_score(truth, predicted)),
        "precision": float(precision_score(truth, predicted, zero_division=0)),
        "recall": float(recall_score(truth, predicted, zero_division=0)),
        "f1": float(f1_score(truth, predicted, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "confusion_matrix_labels_0_1": matrix.tolist(),
    }


# --------------------------------------------------------------------------- #
# Chronological partition                                                      #
# --------------------------------------------------------------------------- #
def labels_in(items: list[Any]) -> set[int]:
    values: set[int] = set()
    for item in items:
        arr = item.y.numpy() if torch.is_tensor(item.y) else np.asarray(item.y)
        values.update(int(v) for v in arr[arr >= 0].tolist())
    return values


def temporal_partition(items: list[Any], calibrate_threshold: bool):
    """60/20/20 chronological split when validation is viable, else 70/30."""
    if calibrate_threshold and len(items) >= 6:
        train_cut = max(2, int(len(items) * 0.6))
        validation_cut = min(max(train_cut + 1, int(len(items) * 0.8)), len(items) - 1)
        train, validation, test = items[:train_cut], items[train_cut:validation_cut], items[validation_cut:]
        if all(labels_in(part) == {0, 1} for part in (train, validation, test)):
            return train, validation, test, "temporal-train-validation-test"
    split_at = min(max(1, int(len(items) * 0.7)), len(items) - 1)
    return items[:split_at], [], items[split_at:], "temporal-train-test-validation-unavailable"


# --------------------------------------------------------------------------- #
# Core fit routine (used by train_gnn and by the benchmark)                    #
# --------------------------------------------------------------------------- #
def collect_scores(model, data_list: list[Data]) -> tuple[np.ndarray, np.ndarray]:
    model.eval()
    truth: list[int] = []
    scores: list[float] = []
    with torch.no_grad():
        for data in data_list:
            mask = data.y >= 0
            if not bool(mask.any()):
                continue
            probs = torch.softmax(model(data.x, data.edge_index, data.edge_attr), dim=1)[:, 1]
            truth.extend(data.y[mask].tolist())
            scores.extend(probs[mask].tolist())
    return np.asarray(truth, dtype=int), np.asarray(scores, dtype=float)


def fit_gnn(
    train_data: list[Data],
    validation_data: list[Data],
    model_name: str,
    *,
    input_dim: int,
    edge_dim: int,
    epochs: int = 100,
    learning_rate: float = 0.005,
    hidden_dim: int = 64,
    weight_decay: float = 5e-4,
    seed: int = 0,
    batch_size: int = 16,
    patience: int = 25,
    class_weighted: bool = True,
    model_kwargs: dict[str, Any] | None = None,
):
    """Train one model; early-stop on validation PR-AUC when validation data exist."""
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    model = create_model(model_name, input_dim=input_dim, hidden_dim=hidden_dim,
                         edge_dim=edge_dim, **(model_kwargs or {}))
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=weight_decay)

    labelled = torch.cat([d.y[d.y >= 0] for d in train_data])
    counts = torch.bincount(labelled, minlength=2).float().clamp_min(1.0)
    weights = (counts.sum() / (2.0 * counts)) if class_weighted else torch.ones(2)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weights)

    best_state, best_score, best_epoch, stale = None, -1.0, 0, 0
    for epoch in range(1, epochs + 1):
        model.train()
        order = rng.permutation(len(train_data))
        for start in range(0, len(order), batch_size):
            batch = Batch.from_data_list([train_data[i] for i in order[start:start + batch_size]])
            mask = batch.y >= 0
            if not bool(mask.any()):
                continue
            optimizer.zero_grad()
            logits = model(batch.x, batch.edge_index, batch.edge_attr)
            loss = loss_fn(logits[mask], batch.y[mask])
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
            optimizer.step()
        if validation_data:
            truth, scores = collect_scores(model, validation_data)
            value = ranking_metrics(truth, scores)["pr_auc"]
            value = -1.0 if np.isnan(value) else value
            if value > best_score + 1e-6:
                best_score, best_epoch, stale = value, epoch, 0
                best_state = copy.deepcopy(model.state_dict())
            else:
                stale += 1
                if stale >= patience:
                    break
    if best_state is not None:
        model.load_state_dict(best_state)
    else:
        best_epoch = epochs
    model.eval()
    return model, best_epoch


# --------------------------------------------------------------------------- #
# File-based entry point (CLI)                                                 #
# --------------------------------------------------------------------------- #
def train_gnn(
    graphs_path: str | Path,
    model_path: str | Path,
    report_path: str | Path,
    model_name: str = "gcn",
    epochs: int = 100,
    learning_rate: float = 0.005,
    hidden_dim: int = 64,
    threshold: float = 0.9,
    calibrate_threshold: bool = False,
    *,
    context_k: int = 1,
    seed: int = 0,
    preprocess_mode: str = DEFAULT_PREPROCESS,
    class_weighted: bool = True,
    patience: int = 25,
    num_layers: int = 2,
) -> dict[str, Any]:
    """Train with earlier snapshots, optionally calibrate on middle snapshots, test on later ones."""
    if epochs < 1:
        raise ValueError("epochs must be positive")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be in the [0, 1] interval")

    graphs = sorted(read_graphs(graphs_path), key=lambda g: float(g.get("timestamp", 0)))
    contextual = contextualize(graphs, context_k)
    raws: list[RawGraph] = [raw_graph(g, preprocess_mode) for g in contextual]
    raws = [r for r in raws if len(r.x) > 0 and bool((r.y >= 0).any())]
    if len(raws) < 3:
        raise ValueError(
            f"Need at least 3 labeled graph snapshots for a temporal GNN split; found {len(raws)}."
        )
    if labels_in(raws) != {0, 1}:
        raise ValueError("Graph dataset must include both normal (0) and suspicious (1) labels.")

    train_raw, validation_raw, test_raw, split_method = temporal_partition(raws, calibrate_threshold)
    use_validation = bool(validation_raw)
    if labels_in(train_raw) != {0, 1}:
        raise ValueError(
            "The chronological training partition does not contain both classes. "
            "Collect more normal and suspicious windows before training."
        )
    if labels_in(test_raw) != {0, 1}:
        raise ValueError(
            "The chronological test partition does not contain both classes. "
            "Collect more normal and suspicious windows before training."
        )

    scalers = Scalers.fit(train_raw)  # fit on train snapshots only: no temporal leakage
    train_data = [to_data(r, scalers) for r in train_raw]
    validation_data = [to_data(r, scalers) for r in validation_raw]
    test_data = [to_data(r, scalers) for r in test_raw]
    input_dim = train_data[0].x.size(1)
    edge_dim = len(scalers.edge_mean) if scalers.edge_mean is not None else 0
    kwargs = {} if model_name.endswith("_basic") else {"num_layers": num_layers}

    model, best_epoch = fit_gnn(
        train_data, validation_data, model_name,
        input_dim=input_dim, edge_dim=edge_dim, epochs=epochs,
        learning_rate=learning_rate, hidden_dim=hidden_dim, seed=seed,
        patience=patience, class_weighted=class_weighted, model_kwargs=kwargs,
    )

    threshold_used, threshold_selection, validation_metrics = float(threshold), "configured", {}
    if use_validation:
        v_truth, v_scores = collect_scores(model, validation_data)
        threshold_used, validation_metrics = choose_threshold(v_truth, v_scores, threshold)
        validation_metrics.update({f"validation_{k}": v for k, v in ranking_metrics(v_truth, v_scores).items()})
        threshold_selection = "validation-f1"

    truth, scores = collect_scores(model, test_data)
    if not len(truth):
        raise ValueError("The temporal test partition contains no labeled nodes.")
    report = {
        "model": model_name.upper(),
        "split_method": split_method,
        "threshold": threshold_used,
        "threshold_selection": threshold_selection,
        "configured_threshold": float(threshold),
        "validation_metrics": validation_metrics,
        "graph_snapshots": len(raws),
        "train_graph_snapshots": len(train_raw),
        "validation_graph_snapshots": len(validation_raw),
        "test_graph_snapshots": len(test_raw),
        "epochs": epochs,
        "best_epoch": best_epoch,
        "seed": seed,
        "context_k": context_k,
        "preprocess": preprocess_mode,
        "class_weighted": class_weighted,
        "node_feature_names": NODE_FEATURE_NAMES,
        "test_observations": int(len(truth)),
        **threshold_metrics(truth, scores, threshold_used),
        **ranking_metrics(truth, scores),
    }

    artifact = Path(model_path)
    artifact.parent.mkdir(parents=True, exist_ok=True)
    torch.save({
        "arch_version": 2,
        "model_name": model_name.lower(),
        "feature_dim": len(NODE_FEATURE_NAMES),
        "input_dim": input_dim,
        "edge_dim": edge_dim,
        "hidden_dim": hidden_dim,
        "model_kwargs": kwargs,
        "context_k": context_k,
        "preprocess": preprocess_mode,
        "feature_names": NODE_FEATURE_NAMES,
        "scalers": scalers.to_dict(),
        "threshold": threshold_used,
        "threshold_selection": threshold_selection,
        "state_dict": model.state_dict(),
    }, artifact)
    report_file = Path(report_path)
    report_file.parent.mkdir(parents=True, exist_ok=True)
    report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
