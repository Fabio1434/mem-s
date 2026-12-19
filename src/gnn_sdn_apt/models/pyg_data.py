"""Conversion of stored graph snapshots to PyTorch Geometric ``Data`` objects.

Used by both training and inference so the two can never disagree about how a
snapshot is turned into tensors (preprocessing, scaling, edge direction).
"""
from __future__ import annotations

from typing import Any

import numpy as np
import torch
from torch_geometric.data import Data

from ..graph.context import preprocess


class Scalers:
    """Mean/scale pair for node and edge features (fit on training snapshots only)."""

    def __init__(self, node_mean, node_scale, edge_mean=None, edge_scale=None):
        self.node_mean = np.asarray(node_mean, dtype=float)
        self.node_scale = np.asarray(node_scale, dtype=float)
        self.edge_mean = None if edge_mean is None else np.asarray(edge_mean, dtype=float)
        self.edge_scale = None if edge_scale is None else np.asarray(edge_scale, dtype=float)

    @staticmethod
    def fit(raw_graphs: list["RawGraph"]) -> "Scalers":
        nodes = np.concatenate([g.x for g in raw_graphs if len(g.x)], axis=0)
        edge_blocks = [g.edge_attr for g in raw_graphs if len(g.edge_attr)]
        edges = np.concatenate(edge_blocks, axis=0) if edge_blocks else None

        def stats(matrix):
            mean = matrix.mean(axis=0)
            scale = matrix.std(axis=0)
            scale[scale < 1e-12] = 1.0
            return mean, scale

        node_mean, node_scale = stats(nodes)
        if edges is None:
            return Scalers(node_mean, node_scale)
        edge_mean, edge_scale = stats(edges)
        return Scalers(node_mean, node_scale, edge_mean, edge_scale)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_mean": self.node_mean.tolist(), "node_scale": self.node_scale.tolist(),
            "edge_mean": None if self.edge_mean is None else self.edge_mean.tolist(),
            "edge_scale": None if self.edge_scale is None else self.edge_scale.tolist(),
        }

    @staticmethod
    def from_dict(payload: dict[str, Any]) -> "Scalers":
        return Scalers(payload["node_mean"], payload["node_scale"],
                       payload.get("edge_mean"), payload.get("edge_scale"))


class RawGraph:
    """Preprocessed (not yet scaled) arrays of one snapshot."""

    def __init__(self, x, edge_index, edge_attr, y, node_ids):
        self.x, self.edge_index, self.edge_attr, self.y, self.node_ids = x, edge_index, edge_attr, y, node_ids


def raw_graph(graph: dict[str, Any], mode: str | None) -> RawGraph:
    """Directed edge list (src -> dst) plus preprocessed features."""
    nodes = graph.get("nodes", [])
    ids = [node["id"] for node in nodes]
    index = {node_id: i for i, node_id in enumerate(ids)}
    width = len(nodes[0]["features"]) if nodes else 0
    x = preprocess(np.asarray([n["features"] for n in nodes], dtype=float).reshape(len(nodes), width), mode)
    y = np.asarray([int(n.get("label", -1)) for n in nodes], dtype=np.int64)

    pairs: list[tuple[int, int]] = []
    attrs: list[list[float]] = []
    for edge in graph.get("edges", []):
        s, t = index.get(edge.get("source")), index.get(edge.get("target"))
        if s is None or t is None:
            continue
        pairs.append((s, t))
        attrs.append([float(v) for v in edge.get("features", [])])
    edge_dim = len(attrs[0]) if attrs else 0
    edge_index = np.asarray(pairs, dtype=np.int64).T.reshape(2, len(pairs))
    edge_attr = preprocess(np.asarray(attrs, dtype=float).reshape(len(attrs), edge_dim), mode)
    return RawGraph(x, edge_index, edge_attr, y, ids)


def to_data(raw: RawGraph, scalers: Scalers) -> Data:
    x = (raw.x - scalers.node_mean) / scalers.node_scale if len(raw.x) else raw.x
    if scalers.edge_mean is not None and len(raw.edge_attr):
        edge_attr = (raw.edge_attr - scalers.edge_mean) / scalers.edge_scale
    else:
        edge_attr = raw.edge_attr
    return Data(
        x=torch.tensor(x, dtype=torch.float32),
        edge_index=torch.tensor(raw.edge_index, dtype=torch.long),
        edge_attr=torch.tensor(edge_attr, dtype=torch.float32),
        y=torch.tensor(raw.y, dtype=torch.long),
    )
