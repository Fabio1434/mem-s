"""Utilities to aggregate model reports and mitigation timing measurements."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

REPORT_FIELDS = [
    "model",
    "split_method",
    "threshold",
    "accuracy",
    "precision",
    "recall",
    "f1",
    "false_positive_rate",
    "false_negative_rate",
    "test_observations",
    "test_timestamps",
    "same_test_partition",
    "comparison_note",
]


def compare_model_reports(
    reports_dir: str | Path = "reports",
    output_path: str | Path | None = None,
    markdown_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Combine any saved baseline/GCN/GAT reports into a comparable table."""
    directory = Path(reports_dir)
    candidates = [
        directory / "baseline_metrics.json",
        directory / "gcn_metrics.json",
        directory / "gat_metrics.json",
    ]
    rows: list[dict[str, Any]] = []
    for path in candidates:
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8") as handle:
            report = json.load(handle)
        row = {field: report.get(field) for field in REPORT_FIELDS}
        row["report_file"] = path.name
        rows.append(row)
    if not rows:
        raise FileNotFoundError(
            f"No model metrics reports found in {directory}. Train at least the baseline first."
        )
    if len(rows) > 1:
        signatures = [tuple(row.get("test_timestamps") or []) for row in rows]
        same_partition = bool(signatures[0]) and all(sig == signatures[0] for sig in signatures)
    else:
        same_partition = False
    for row in rows:
        row["same_test_partition"] = same_partition
        row["comparison_note"] = (
            "All reports use the same chronological test timestamps."
            if same_partition else
            "NOT DIRECTLY COMPARABLE: test timestamps are missing or differ. Retrain all models on the same frozen split."
        )
    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        pd.DataFrame(rows).to_csv(target, index=False)
    if markdown_path is not None:
        md_target = Path(markdown_path)
        md_target.parent.mkdir(parents=True, exist_ok=True)
        md_target.write_text(comparison_to_markdown(rows), encoding="utf-8")
    return rows


def summarize_mitigation_events(path: str | Path) -> dict[str, Any]:
    """Summarize action timing from Ryu mitigation event JSONL."""
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"Mitigation event log not found: {source}")
    events: list[dict[str, Any]] = []
    with source.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {number} of {source}") from exc
            events.append(event)
    latencies = [
        float(event["decision_action_latency_seconds"])
        for event in events
        if "decision_action_latency_seconds" in event
    ]
    return {
        "events": len(events),
        "unique_sources": len({event.get("source_ip") for event in events}),
        "mean_decision_action_latency_seconds": sum(latencies) / len(latencies) if latencies else None,
        "max_decision_action_latency_seconds": max(latencies) if latencies else None,
        "minimum_decision_action_latency_seconds": min(latencies) if latencies else None,
        "note": "Timing summaries are meaningful only for events actually observed in the lab.",
    }


# --------------------------------------------------------------------------- #
# Detection-delay and uncertainty tools                                       #
# --------------------------------------------------------------------------- #
import csv
import random
import statistics


def read_jsonl_records(path: str | Path) -> list[dict[str, Any]]:
    """Read a JSONL file of score/alert records, skipping blank lines."""
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"JSONL file not found: {source}")
    records = []
    with source.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {number} of {source}") from exc
    return records


def read_annotations(path: str | Path) -> list[dict[str, Any]]:
    """Read scenario annotations (timestamp_start, timestamp_end, src_ip, label, scenario)."""
    with Path(path).open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        row["timestamp_start"] = float(row["timestamp_start"])
        row["timestamp_end"] = float(row["timestamp_end"])
        row["label"] = int(row["label"])
    return rows


def detection_delays(
    scores: list[dict[str, Any]],
    annotations: list[dict[str, Any]],
    *,
    threshold: float | None = None,
    grace_seconds: float = 30.0,
) -> dict[str, Any]:
    """Time from the start of each annotated attack to the first alert on that host.

    ``scores`` are records with ``source_ip``, ``timestamp`` and ``score``. A score
    counts as an alert when ``score >= threshold`` (every record counts when
    ``threshold`` is None, e.g. for alerts.jsonl which only keeps alerts). An alert
    is attributed to an attack when it is on the annotated source host and falls in
    ``[start, end + grace_seconds]``. Alerts on hosts/times covered by no attack
    annotation are reported as false alerts. A missed attack has ``delay_seconds``
    None: it is *not* silently dropped from the denominator.
    """
    if grace_seconds < 0:
        raise ValueError("grace_seconds must be >= 0")

    def is_alert(record: dict[str, Any]) -> bool:
        return threshold is None or float(record["score"]) >= threshold

    alerts = sorted((r for r in scores if is_alert(r)), key=lambda r: float(r["timestamp"]))
    attacks = [a for a in annotations if int(a["label"]) == 1]
    per_attack = []
    for attack in attacks:
        start, end = float(attack["timestamp_start"]), float(attack["timestamp_end"])
        hit = next(
            (r for r in alerts
             if str(r["source_ip"]) == str(attack["src_ip"])
             and start <= float(r["timestamp"]) <= end + grace_seconds),
            None,
        )
        per_attack.append({
            "scenario": attack.get("scenario"),
            "src_ip": attack["src_ip"],
            "detected": hit is not None,
            "delay_seconds": max(0.0, float(hit["timestamp"]) - start) if hit else None,
        })

    def covered(record: dict[str, Any]) -> bool:
        stamp = float(record["timestamp"])
        return any(
            str(record["source_ip"]) == str(a["src_ip"])
            and float(a["timestamp_start"]) <= stamp <= float(a["timestamp_end"]) + grace_seconds
            for a in attacks
        )

    delays = [item["delay_seconds"] for item in per_attack if item["detected"]]
    return {
        "attacks": len(per_attack),
        "detected": len(delays),
        "detection_rate": len(delays) / len(per_attack) if per_attack else None,
        "mean_delay_seconds": statistics.fmean(delays) if delays else None,
        "median_delay_seconds": statistics.median(delays) if delays else None,
        "max_delay_seconds": max(delays) if delays else None,
        "false_alerts": sum(1 for r in alerts if not covered(r)),
        "per_attack": per_attack,
    }


_METRICS = ("precision", "recall", "f1", "false_positive_rate")


def _confusion_metric(y_true: list[int], y_pred: list[int], metric: str) -> float:
    tp = sum(t == 1 and p == 1 for t, p in zip(y_true, y_pred))
    fp = sum(t == 0 and p == 1 for t, p in zip(y_true, y_pred))
    fn = sum(t == 1 and p == 0 for t, p in zip(y_true, y_pred))
    tn = sum(t == 0 and p == 0 for t, p in zip(y_true, y_pred))
    if metric == "precision":
        return tp / (tp + fp) if tp + fp else 0.0
    if metric == "recall":
        return tp / (tp + fn) if tp + fn else 0.0
    if metric == "false_positive_rate":
        return fp / (fp + tn) if fp + tn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return 2 * precision * recall / (precision + recall) if precision + recall else 0.0


def bootstrap_metric_ci(
    y_true: list[int],
    y_pred: list[int],
    metric: str = "f1",
    *,
    n_boot: int = 1000,
    block_size: int = 1,
    alpha: float = 0.05,
    seed: int = 0,
) -> dict[str, float]:
    """Percentile bootstrap confidence interval for a detection metric.

    Observations must be in chronological order. Consecutive windows are
    correlated, so ``block_size > 1`` resamples contiguous blocks (moving-block
    bootstrap) and gives a wider, more honest interval than ``block_size=1``.
    With only a handful of test windows the interval will be very wide: that is
    the point of reporting it.
    """
    if metric not in _METRICS:
        raise ValueError(f"metric must be one of {_METRICS}")
    if len(y_true) != len(y_pred) or not y_true:
        raise ValueError("y_true and y_pred must be non-empty and have the same length")
    if n_boot < 100 or not 0 < alpha < 1 or not 1 <= block_size <= len(y_true):
        raise ValueError("invalid bootstrap settings")
    rng = random.Random(seed)
    n = len(y_true)
    values = []
    for _ in range(n_boot):
        indices: list[int] = []
        while len(indices) < n:
            begin = rng.randrange(0, n - block_size + 1)
            indices.extend(range(begin, begin + block_size))
        indices = indices[:n]
        values.append(_confusion_metric(
            [y_true[i] for i in indices], [y_pred[i] for i in indices], metric))
    values.sort()
    low = values[int((alpha / 2) * (n_boot - 1))]
    high = values[int((1 - alpha / 2) * (n_boot - 1))]
    return {
        "metric": metric,
        "estimate": _confusion_metric(y_true, y_pred, metric),
        "ci_low": low, "ci_high": high,
        "confidence": 1 - alpha, "n_boot": n_boot, "block_size": block_size, "n": n,
    }


def comparison_to_markdown(rows: list[dict[str, Any]]) -> str:
    """Render the model-comparison rows as a Markdown table for the thesis."""
    columns = [c for c in REPORT_FIELDS]
    def cell(value: Any) -> str:
        if value is None:
            return "n/a"
        return f"{value:.3f}" if isinstance(value, float) else str(value)
    lines = ["| " + " | ".join(columns) + " |", "|" + "|".join(["---"] * len(columns)) + "|"]
    lines += ["| " + " | ".join(cell(row.get(c)) for c in columns) + " |" for row in rows]
    return "\n".join(lines) + "\n"
