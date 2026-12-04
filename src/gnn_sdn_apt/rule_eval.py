"""Evaluate the APT correlation rules against annotated captures.

The capture is replayed in time slices, so the reported delay is *when a rule would
have fired in a live run* (with ``step_seconds`` resolution), not when the attack
started in the data. Findings are classified with the project's labelling rule:
hosts without any annotation are unknown, never assumed benign.
"""
from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path
from typing import Any

from .apt_rules import AptRuleConfig, correlate_apt_patterns
from .attack_mapping import CHAIN_RULE_ID, rules_expected_for
from .evaluation import read_annotations


def load_events_from_csv(path: str | Path) -> list[dict[str, Any]]:
    """Read a Ryu-shaped flow CSV into normalized-event inputs, sorted by time."""
    events = []
    with Path(path).open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            if not (row.get("ip_src") and row.get("ip_dst") and row.get("timestamp")):
                continue
            events.append({
                "timestamp": float(row["timestamp"]), "src_ip": row["ip_src"],
                "dst_ip": row["ip_dst"], "src_port": row.get("src_port"),
                "dst_port": row.get("dst_port"), "protocol": row.get("ip_proto"),
                "payload": {"byte_count": row.get("byte_count")},
            })
    events.sort(key=lambda e: e["timestamp"])
    return events


def _hosts(finding: dict[str, Any]) -> set[str]:
    return {str(finding["host"]), *map(str, finding.get("related_hosts", []))}


def evaluate_rules(
    raw_path: str | Path,
    labels_path: str | Path,
    config: AptRuleConfig | None = None,
    *,
    step_seconds: float = 30.0,
    grace_seconds: float = 30.0,
) -> dict[str, Any]:
    """Replay a capture and score the rules against scenario annotations."""
    if step_seconds <= 0 or grace_seconds < 0:
        raise ValueError("step_seconds must be positive and grace_seconds non-negative")
    cfg = config or AptRuleConfig()
    events = load_events_from_csv(raw_path)
    annotations = read_annotations(labels_path)
    if not events:
        raise ValueError("the capture contains no usable flow rows")

    # incident_id -> (rule_id, hosts, first replay time at which it appeared)
    first_seen: dict[str, dict[str, Any]] = {}
    start, end = events[0]["timestamp"], events[-1]["timestamp"]
    cursor, tick = 0, start
    while tick < end + step_seconds:
        tick += step_seconds
        while cursor < len(events) and events[cursor]["timestamp"] <= tick:
            cursor += 1
        for finding in correlate_apt_patterns(events[:cursor], cfg):
            first_seen.setdefault(finding["incident_id"], {
                "rule_id": finding["rule_id"], "hosts": _hosts(finding),
                "fired_at": tick,
                "window": (_epoch(finding["first_seen"]), _epoch(finding["last_seen"])),
            })

    attacks = [a for a in annotations if a["label"] == 1]
    benign = [a for a in annotations if a["label"] == 0]

    def can_detect(rule_id: str, annotation: dict[str, Any]) -> bool:
        """A stage is detected only by the rules that fit it (chain rule: campaign level)."""
        if rule_id == CHAIN_RULE_ID:
            return False  # reported separately; it never proves one individual stage
        expected = rules_expected_for(str(annotation.get("scenario", "")))
        return expected is None or rule_id in expected

    def overlaps(item: dict[str, Any], rows: list[dict[str, Any]], *, stage_aware: bool) -> bool:
        low, high = item["window"]
        return any(
            row["src_ip"] in item["hosts"]
            and low <= row["timestamp_end"] + grace_seconds
            and high >= row["timestamp_start"] - grace_seconds
            and (not stage_aware or can_detect(item["rule_id"], row))
            for row in rows
        )

    per_attack = []
    for attack in attacks:
        hits = [item for item in first_seen.values() if overlaps(item, [attack], stage_aware=True)]
        fired = min((h["fired_at"] for h in hits), default=None)
        per_attack.append({
            "scenario": attack["scenario"], "src_ip": attack["src_ip"],
            "detected": bool(hits),
            "rules": sorted({h["rule_id"] for h in hits}),
            "delay_seconds": max(0.0, fired - attack["timestamp_start"]) if fired else None,
        })

    per_rule: dict[str, dict[str, int]] = defaultdict(
        lambda: {"matched_attack": 0, "false_positive": 0, "unlabeled": 0})
    for item in first_seen.values():
        campaign = item["rule_id"] == CHAIN_RULE_ID
        if overlaps(item, attacks, stage_aware=not campaign):
            per_rule[item["rule_id"]]["matched_attack"] += 1
        elif overlaps(item, benign, stage_aware=False):
            per_rule[item["rule_id"]]["false_positive"] += 1
        else:
            per_rule[item["rule_id"]]["unlabeled"] += 1

    benign_seconds = sum(b["timestamp_end"] - b["timestamp_start"] for b in benign)
    false_positives = sum(v["false_positive"] for v in per_rule.values())
    delays = [a["delay_seconds"] for a in per_attack if a["detected"]]
    return {
        "step_seconds": step_seconds,
        "attacks": len(per_attack),
        "detected": len(delays),
        "detection_rate": len(delays) / len(per_attack) if per_attack else None,
        "mean_delay_seconds": sum(delays) / len(delays) if delays else None,
        "benign_observation_seconds": benign_seconds,
        "false_positives": false_positives,
        "false_positives_per_hour": (
            false_positives / (benign_seconds / 3600) if benign_seconds > 0 else None),
        "per_rule": dict(per_rule),
        "per_attack": per_attack,
        "note": ("Hosts without annotation count as 'unlabeled', never as benign. "
                 "False-positive rates are meaningful only on real benign traffic."),
    }


def _epoch(timestamp: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
