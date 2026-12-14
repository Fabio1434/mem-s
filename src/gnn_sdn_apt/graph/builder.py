"""Build temporal directed communication graphs from engineered flow records."""
from __future__ import annotations

from typing import Any

import pandas as pd

from ..schema import FLOW_FEATURE_COLUMNS, NODE_FEATURE_NAMES

EDGE_FEATURES = ["packets_delta", "bytes_delta", "packet_rate", "byte_rate", "duration_sec"]


def build_graph_snapshots(
    flows: pd.DataFrame,
    window_seconds: int = 10,
) -> list[dict[str, Any]]:
    """Build directed graph snapshots using vectorized per-window aggregation.

    Nodes are IP endpoints. A node label describes the observed source host:
    1 if its outgoing flow is annotated suspicious, 0 if normal, and -1 if
    there is no ground truth for that host in the window.
    """
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    if flows.empty:
        return []

    data = flows.copy()
    for required in ["timestamp", "ip_src", "ip_dst", "label", *FLOW_FEATURE_COLUMNS]:
        if required not in data.columns:
            data[required] = -1 if required == "label" else 0
    if "dst_port_num" not in data.columns:
        data["dst_port_num"] = -1

    data["timestamp"] = pd.to_numeric(data["timestamp"], errors="coerce")
    data["label"] = pd.to_numeric(data["label"], errors="coerce").fillna(-1).astype(int)
    for column in FLOW_FEATURE_COLUMNS:
        if column != "dst_port_num":
            data[column] = pd.to_numeric(data[column], errors="coerce").fillna(0)
    data["dst_port_num"] = pd.to_numeric(
        data["dst_port_num"], errors="coerce"
    ).fillna(-1)

    data = data.dropna(subset=["timestamp"]).copy()
    data["src_ip"] = data["ip_src"].fillna("").astype(str)
    data["dst_ip"] = data["ip_dst"].fillna("").astype(str)
    data = data[
        (data["src_ip"] != "")
        & (data["dst_ip"] != "")
        & (data["src_ip"] != "nan")
        & (data["dst_ip"] != "nan")
    ].copy()
    if data.empty:
        return []

    data["window_id"] = (data["timestamp"] // window_seconds).astype("int64")
    snapshots: list[dict[str, Any]] = []
    previous_out_flows: dict[str, float] = {}
    previous_destinations: dict[str, set[str]] = {}
    previous_streak: dict[str, int] = {}
    previous_window_id: int | None = None

    for window_id, group in data.groupby("window_id", sort=True):
        window_id = int(window_id)
        if previous_window_id is not None and window_id > previous_window_id + 1:
            previous_out_flows = {}
            previous_destinations = {}
            previous_streak = {}

        # One aggregation per direction replaces repeated DataFrame filtering
        # and Python dictionary creation for every row and every node.
        outgoing = group.groupby("src_ip", sort=True).agg(
            out_flows=("dst_ip", "size"),
            unique_destinations=("dst_ip", "nunique"),
            packets_out=("packets_delta", "sum"),
            bytes_out=("bytes_delta", "sum"),
            packet_rate_out_mean=("packet_rate", "mean"),
            byte_rate_out_mean=("byte_rate", "mean"),
            duration_out_mean=("duration_sec", "mean"),
        )
        incoming = group.groupby("dst_ip", sort=True).agg(
            in_flows=("src_ip", "size"),
            unique_sources=("src_ip", "nunique"),
            packets_in=("packets_delta", "sum"),
            bytes_in=("bytes_delta", "sum"),
        )
        destinations_by_node = group.groupby("src_ip", sort=True)["dst_ip"].agg(
            lambda values: set(values)
        )
        valid_ports = group[group["dst_port_num"] >= 0]
        ports_by_node = (
            valid_ports.groupby("src_ip")["dst_port_num"].nunique()
            if not valid_ports.empty else pd.Series(dtype=float)
        )

        known_node_labels = group[group["label"].isin((0, 1))].groupby("src_ip")["label"].agg(
            ["max", "size"]
        )
        known_edge_labels = group[group["label"].isin((0, 1))].groupby(
            ["src_ip", "dst_ip"]
        )["label"].max()

        edge_aggregates = group.groupby(["src_ip", "dst_ip"], sort=True).agg(
            packets_delta=("packets_delta", "mean"),
            bytes_delta=("bytes_delta", "mean"),
            packet_rate=("packet_rate", "mean"),
            byte_rate=("byte_rate", "mean"),
            duration_sec=("duration_sec", "mean"),
            observations=("src_ip", "size"),
        )

        nodes = sorted(set(outgoing.index.astype(str)) | set(incoming.index.astype(str)))
        node_rows: list[dict[str, Any]] = []
        current_out_flows: dict[str, float] = {}
        current_destinations: dict[str, set[str]] = {}
        current_streak: dict[str, int] = {}

        for node in nodes:
            out_row = outgoing.loc[node] if node in outgoing.index else None
            in_row = incoming.loc[node] if node in incoming.index else None
            out_count = float(out_row["out_flows"]) if out_row is not None else 0.0
            in_count = float(in_row["in_flows"]) if in_row is not None else 0.0
            destinations = destinations_by_node.get(node, set())
            destination_count = (
                float(out_row["unique_destinations"]) if out_row is not None else 0.0
            )
            source_count = float(in_row["unique_sources"]) if in_row is not None else 0.0
            dst_port_count = float(ports_by_node.get(node, 0))
            previous_count = previous_out_flows.get(node, 0.0)
            previous_targets = previous_destinations.get(node, set())
            streak = previous_streak.get(node, 0) + 1 if out_count > 0 else 0

            node_label = -1
            label_count = 0
            if node in known_node_labels.index:
                node_label = int(known_node_labels.loc[node, "max"])
                label_count = int(known_node_labels.loc[node, "size"])

            feature_values = [
                out_count,
                in_count,
                destination_count,
                source_count,
                dst_port_count,
                float(out_row["packets_out"]) if out_row is not None else 0.0,
                float(in_row["packets_in"]) if in_row is not None else 0.0,
                float(out_row["bytes_out"]) if out_row is not None else 0.0,
                float(in_row["bytes_in"]) if in_row is not None else 0.0,
                float(out_row["packet_rate_out_mean"]) if out_row is not None else 0.0,
                float(out_row["byte_rate_out_mean"]) if out_row is not None else 0.0,
                float(out_row["duration_out_mean"]) if out_row is not None else 0.0,
                1.0 if previous_count > 0 else 0.0,
                out_count - previous_count,
                float(len(destinations - previous_targets)),
                float(streak),
            ]
            node_rows.append({
                "id": node,
                "features": feature_values,
                "label": node_label,
                "label_count": label_count,
            })

            current_out_flows[node] = out_count
            current_destinations[node] = destinations
            current_streak[node] = streak

        edge_rows: list[dict[str, Any]] = []
        for (src, dst), row in edge_aggregates.iterrows():
            label = int(known_edge_labels.loc[(src, dst)]) if (src, dst) in known_edge_labels.index else -1
            edge_rows.append({
                "source": str(src),
                "target": str(dst),
                "features": [float(row[name]) for name in EDGE_FEATURES],
                "label": label,
                "observations": int(row["observations"]),
            })

        snapshots.append({
            "timestamp": float(group["timestamp"].max()),
            "window_id": window_id,
            "node_feature_names": NODE_FEATURE_NAMES,
            "edge_feature_names": EDGE_FEATURES,
            "nodes": node_rows,
            "edges": edge_rows,
        })
        previous_out_flows = current_out_flows
        previous_destinations = current_destinations
        previous_streak = current_streak
        previous_window_id = window_id

    return snapshots
