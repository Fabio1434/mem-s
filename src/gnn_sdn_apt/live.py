"""Incremental polling inference for recent SDN flow observations.

The SIEM ingests the append-only Ryu CSV incrementally. Live inference then
builds only a short recent graph window from SQLite instead of rebuilding the
entire offline training dataset on every polling cycle.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from .config import load_config
from .decision import decide_action
from .features import engineer_flow_features
from .graph.builder import build_graph_snapshots
from .inference import load_saved_threshold, score_baseline_nodes, score_gnn_nodes
from .siem import SQLiteSiemStore
from .siem_ingest import persist_model_findings
from .siem_stream import ingest_ryu_csv_incremental

LOGGER = logging.getLogger("gnn_sdn_apt.live")
_LAST_EMITTED: dict[tuple[str, str], float] = {}
_LAST_SCORED_TIMESTAMP: dict[str, float] = {}


def _append_jsonl(path: str | Path, record: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, allow_nan=False) + "\n")


def _epoch_to_utc(value: float) -> str:
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat(
        timespec="milliseconds"
    ).replace("+00:00", "Z")


def _build_recent_graphs(
    database_path: str | Path,
    annotations_path: str | Path | None,
    *,
    window_seconds: int,
    lookback_seconds: int = 30,
    max_events: int = 50000,
) -> list[dict[str, Any]]:
    """Build a small live graph dataset from recent SIEM events only."""
    if window_seconds <= 0 or lookback_seconds <= 0 or max_events <= 0:
        raise ValueError("live graph window and event limit must be positive")

    store = SQLiteSiemStore(database_path)
    last_timestamp = store.event_stats().get("last")
    if not last_timestamp:
        return []
    latest_epoch = datetime.fromisoformat(
        last_timestamp.replace("Z", "+00:00")
    ).timestamp()
    since = _epoch_to_utc(latest_epoch - lookback_seconds)

    # The SQL query uses the timestamp index and returns newest rows first.
    # Reverse the bounded result to restore chronological counter processing.
    events = store.recent_flow_events(since, limit=max_events)
    events = [
        event for event in reversed(events)
        if event.get("event_type") == "flow_stats"
    ]
    if not events:
        return []

    rows: list[dict[str, Any]] = []
    for event in events:
        payload = event.get("payload") or {}
        timestamp = datetime.fromisoformat(
            str(event["timestamp"]).replace("Z", "+00:00")
        ).timestamp()
        rows.append({
            "timestamp": timestamp,
            "datapath_id": event.get("datapath_id"),
            "in_port": payload.get("in_port"),
            "eth_src": payload.get("eth_src", ""),
            "eth_dst": payload.get("eth_dst", ""),
            "ip_src": event.get("src_ip"),
            "ip_dst": event.get("dst_ip"),
            "ip_proto": event.get("protocol"),
            "src_port": event.get("src_port"),
            "dst_port": event.get("dst_port"),
            "packet_count": payload.get("packet_count", 0),
            "byte_count": payload.get("byte_count", 0),
            "duration_sec": payload.get("duration_sec", 0),
            "label": event.get("label", -1),
        })

    raw = pd.DataFrame.from_records(rows)
    features = engineer_flow_features(
        raw,
        annotations_path=annotations_path,
        default_window_seconds=5.0,
    )
    return build_graph_snapshots(features, window_seconds=window_seconds)


def run_once(
    config_path: str = "config/config.yaml",
    model_name: str | None = None,
    model_path: str | None = None,
) -> int:
    """Ingest appended rows, score the newest recent graph, and emit decisions."""
    config = load_config(config_path)
    paths = config["paths"]
    detection_config = config.get("detection", {})
    model_name = (model_name or detection_config.get("model", "baseline")).lower()
    raw_path = Path(paths["raw_flows"])
    if not raw_path.exists() or raw_path.stat().st_size == 0:
        LOGGER.warning("No raw flow data is available yet: %s", raw_path)
        return 0

    siem_config = config.get("siem", {})
    if not bool(siem_config.get("enabled", True)):
        LOGGER.error(
            "Incremental live inference requires siem.enabled=true; "
            "enable the SIEM ingestion in config/config.yaml."
        )
        return 0

    ingest_started = time.perf_counter()
    siem_result = ingest_ryu_csv_incremental(
        raw_path,
        paths.get("siem_db", "data/siem/siem.db"),
        window_seconds=int(siem_config.get("correlation_window_seconds", 60)),
        min_distinct_destinations=int(siem_config.get("min_distinct_destinations", 5)),
        apt_rules=siem_config.get("apt_rules"),
    )
    LOGGER.info(
        "SIEM ingestion: read=%d recent=%d findings=%d apt_findings=%d "
        "elapsed=%.2fs",
        siem_result["events_read"],
        siem_result.get("recent_events", 0),
        siem_result["findings"],
        siem_result.get("apt_findings", 0),
        time.perf_counter() - ingest_started,
    )

    if model_path:
        artifact = Path(model_path)
    elif model_name == "baseline":
        artifact = Path(paths["models"]) / "baseline.joblib"
    else:
        artifact = Path(paths["models"]) / f"{model_name}.pt"
    if not artifact.exists():
        LOGGER.warning(
            "No trained model found at %s; train a model before live scoring",
            artifact,
        )
        return 0

    graph_window = int(config["graph"].get("temporal_window_seconds", 10))
    lookback = int(detection_config.get(
        "live_lookback_seconds", max(30, graph_window * 3)
    ))
    max_events = int(detection_config.get("live_max_events", 50000))

    graph_started = time.perf_counter()
    graphs = _build_recent_graphs(
        paths.get("siem_db", "data/siem/siem.db"),
        paths.get("scenario_labels"),
        window_seconds=graph_window,
        lookback_seconds=lookback,
        max_events=max_events,
    )
    if not graphs:
        LOGGER.info("No recent IP-level graph can be built from SIEM events")
        return 0

    latest_graph = graphs[-1]
    graph_timestamp = float(latest_graph.get("timestamp", 0))
    if graph_timestamp <= _LAST_SCORED_TIMESTAMP.get(model_name, float("-inf")):
        LOGGER.debug("No new graph snapshot to score for model %s", model_name)
        return 0
    LOGGER.info(
        "Built %d recent graph snapshots (%d nodes in latest snapshot) in %.2fs",
        len(graphs),
        len(latest_graph.get("nodes", [])),
        time.perf_counter() - graph_started,
    )

    if model_name == "baseline":
        scores = score_baseline_nodes(latest_graph, artifact)
    elif model_name in ("gcn", "gat"):
        scores = score_gnn_nodes(latest_graph, artifact)
    else:
        raise ValueError("model must be baseline, gcn, or gat")

    configured_threshold = float(detection_config.get("threshold", 0.9))
    if bool(detection_config.get("use_model_threshold", True)):
        threshold = load_saved_threshold(
            model_name, artifact, fallback=configured_threshold
        )
    else:
        threshold = configured_threshold

    incident_count = persist_model_findings(
        paths.get("siem_db", "data/siem/siem.db"),
        scores,
        model_name=model_name,
        threshold=threshold,
        window_seconds=graph_window,
    )
    LOGGER.info("SIEM persisted %d model-score incidents", incident_count)

    mitigation_enabled = (
        bool(config.get("mitigation", {}).get("enabled", False))
        and os.getenv("GNN_SDN_MITIGATION", "0") == "1"
    )
    emitted = 0
    cooldown = float(config.get("mitigation", {}).get("block_timeout_seconds", 60))
    for item in scores:
        if item["score"] < threshold:
            continue
        key = (item["source_ip"], model_name)
        now = time.time()
        if now - _LAST_EMITTED.get(key, 0.0) < cooldown:
            continue
        _LAST_EMITTED[key] = now
        policy = decide_action(
            item["source_ip"],
            item["score"],
            threshold=threshold,
            mitigation_enabled=mitigation_enabled,
        )
        record = {
            **item,
            **policy,
            "model": model_name,
            "mitigation_enabled": mitigation_enabled,
            "created_at": now,
        }
        _append_jsonl(paths["alerts"], record)
        _append_jsonl(paths["decisions"], record)
        LOGGER.warning(
            "Threat score %.3f for %s; action=%s",
            item["score"],
            item["source_ip"],
            record["action"],
        )
        emitted += 1

    _LAST_SCORED_TIMESTAMP[model_name] = graph_timestamp
    LOGGER.info(
        "Scored %d graph nodes; emitted %d suspicious decisions",
        len(scores),
        emitted,
    )
    return emitted


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--model", choices=["baseline", "gcn", "gat"], default=None)
    parser.add_argument("--model-path", default=None)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--once", action="store_true", help="run one inference cycle and exit")
    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval must be positive")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    if args.once:
        run_once(args.config, args.model, args.model_path)
        return
    while True:
        cycle_started = time.perf_counter()
        try:
            run_once(args.config, args.model, args.model_path)
        except (OSError, ValueError, KeyError) as exc:
            LOGGER.exception("Live inference cycle failed: %s", exc)
        sleep_seconds = max(0.0, args.interval - (time.perf_counter() - cycle_started))
        time.sleep(sleep_seconds)


if __name__ == "__main__":
    main()
