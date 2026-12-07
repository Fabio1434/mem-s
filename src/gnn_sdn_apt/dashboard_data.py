"""Analytics behind the SIEM dashboard (pure functions over the SQLite store).

Every function returns plain JSON-serialisable data and never mutates anything.
Time windows are measured from the newest observation in the database rather than
from the wall clock, so a replayed or frozen capture still shows meaningful charts.
"""
from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .siem import SQLiteSiemStore, _utc_timestamp

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5}
STATUSES = ("open", "investigating", "contained", "closed")
ALLOWED_TRANSITIONS = {
    "open": ["investigating", "contained", "closed"],
    "investigating": ["open", "contained", "closed"],
    "contained": ["investigating", "closed"],
    "closed": [],
}
# MITRE ATT&CK Enterprise tactics in matrix order (id, name).
TACTICS = (
    ("TA0043", "Reconnaissance"), ("TA0042", "Resource Development"), ("TA0001", "Initial Access"),
    ("TA0002", "Execution"), ("TA0003", "Persistence"), ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"), ("TA0006", "Credential Access"), ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"), ("TA0009", "Collection"), ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"), ("TA0040", "Impact"),
)
TACTIC_NAMES = dict(TACTICS)
ATTACK_ID = re.compile(r"^(TA\d{4}|T\d{4}(\.\d{3})?)$")
IP_LIKE = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")
MAX_WINDOW_SECONDS = 90 * 24 * 3600
CONTEXT_SECONDS = 120
NICE_BUCKETS = (10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 86400)


# --------------------------------------------------------------------------- #
# Time helpers                                                                #
# --------------------------------------------------------------------------- #
def epoch_of(timestamp: str) -> float:
    return datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")).timestamp()


def resolve_window(value: Any, default: int = 3600) -> int:
    """Window in seconds; 0 means the whole history. Invalid input falls back to default."""
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return default
    if seconds == 0:
        return 0
    return max(60, min(seconds, MAX_WINDOW_SECONDS))


def reference_epoch(store: SQLiteSiemStore) -> float:
    """Newest event or incident time; wall clock only when the database is empty."""
    latest = store.event_stats()["last"]
    incidents = store.list_incidents()
    candidates = [epoch_of(latest)] if latest else []
    candidates += [epoch_of(item["last_seen"]) for item in incidents]
    return max(candidates) if candidates else datetime.now(timezone.utc).timestamp()


def since_iso(reference: float, window: int) -> str | None:
    return None if window == 0 else _utc_timestamp(reference - window)


# --------------------------------------------------------------------------- #
# Risk and ATT&CK helpers                                                     #
# --------------------------------------------------------------------------- #
def is_active(incident: dict[str, Any]) -> bool:
    return incident["status"] != "closed"


def risk_score(incidents: list[dict[str, Any]]) -> int:
    """0-100 score: sum of severity weight x confidence over non-closed incidents, capped."""
    total = sum(
        SEVERITY_WEIGHT.get(item["severity"], 5) * float(item["confidence"])
        for item in incidents if is_active(item)
    )
    return int(min(100, round(total)))


def top_severity(incidents: list[dict[str, Any]]) -> str | None:
    seen = {item["severity"] for item in incidents if is_active(item)}
    return next((level for level in SEVERITIES if level in seen), None)


def attack_pairs(attack: dict[str, Any] | None) -> list[dict[str, str]]:
    """Split an incident's ATT&CK tag into (tactic, technique) pairs.

    A single-technique tag yields one pair; a multi-tactic chain tag
    ("A -> B", "TA1,TA2") yields one pair per tactic and no technique.
    """
    if not attack:
        return []
    tactic_ids = [part.strip() for part in str(attack.get("tactic_id", "")).split(",") if part.strip()]
    names = [part.strip() for part in str(attack.get("tactic", "")).split("->") if part.strip()]
    technique_id = str(attack.get("technique_id") or "")
    pairs = []
    for index, tactic_id in enumerate(tactic_ids):
        name = TACTIC_NAMES.get(tactic_id) or (names[index] if index < len(names) else tactic_id)
        multi = len(tactic_ids) > 1
        pairs.append({
            "tactic_id": tactic_id, "tactic": name,
            "technique_id": "" if multi else technique_id,
            "technique": "" if multi else str(attack.get("technique") or ""),
        })
    return pairs


# --------------------------------------------------------------------------- #
# Overview                                                                    #
# --------------------------------------------------------------------------- #
def _bucket_seconds(span: float, requested: int | None) -> int:
    if requested:
        return max(1, requested)
    wanted = max(span / 90.0, 1.0)
    return next((b for b in NICE_BUCKETS if b >= wanted), NICE_BUCKETS[-1])


def timeline(store: SQLiteSiemStore, window: int, *, reference: float | None = None,
             bucket: int | None = None) -> dict[str, Any]:
    """Events per time bucket (zero-filled) plus incident markers for the window."""
    reference = reference_epoch(store) if reference is None else reference
    stats = store.event_stats()
    since = since_iso(reference, window)
    if stats["first"] is None:
        return {"bucket_seconds": bucket or 60, "events": [], "incidents": []}
    start = (reference - window) if window else epoch_of(stats["first"])
    start = max(start, epoch_of(stats["first"]) - 1) if window else start
    span = max(reference - start, 1.0)
    size = _bucket_seconds(span, bucket)
    counts = store.time_counts(since, precision=19 if size < 60 else 16)
    buckets: dict[int, int] = defaultdict(int)
    for label, count in counts:
        stamp = label + (":00" if len(label) == 16 else "") + "Z"
        buckets[int(epoch_of(stamp) // size)] += count
    first, last = int(start // size), int(reference // size)
    last = min(last, first + 400)
    events = [{"t": _utc_timestamp(slot * size), "n": buckets.get(slot, 0)}
              for slot in range(first, last + 1)]
    markers = [
        {"t": item["first_seen"], "severity": item["severity"], "id": item["incident_id"],
         "rule_id": item["rule_id"], "host": item["host"]}
        for item in store.list_incidents()
        if since is None or item["last_seen"] >= since
    ]
    return {"bucket_seconds": size, "events": events, "incidents": markers}


def overview(store: SQLiteSiemStore, window: int = 3600, *, alerts_path: str | Path | None = None,
             mitigation: dict[str, Any] | None = None) -> dict[str, Any]:
    reference = reference_epoch(store)
    since = since_iso(reference, window)
    incidents = store.list_incidents()
    active = [item for item in incidents if is_active(item)]
    in_window = [item for item in incidents if since is None or item["last_seen"] >= since]
    stats = store.event_stats()
    events_in_window = stats["total"] if since is None else store.query_events(since=since, limit=1)[1]
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in incidents:
        by_host[item["host"]].append(item)
    at_risk = [host for host, items in by_host.items() if any(is_active(i) for i in items)]

    severity = Counter(item["severity"] for item in active)
    status = Counter(item["status"] for item in incidents)
    rules = Counter(item["rule_id"] for item in in_window)
    tactic_counts: Counter[str] = Counter()
    for item in active:
        for pair in attack_pairs(item.get("attack")):
            tactic_counts[pair["tactic_id"]] += 1
    incident_counts = Counter(item["host"] for item in active)
    sources = [
        {"ip": ip, "events": count, "incidents": incident_counts.get(ip, 0),
         "risk": risk_score(by_host.get(ip, []))}
        for ip, count in store.top_by("src_ip", since, limit=8)
    ]
    destinations = [{"ip": ip, "events": count} for ip, count in store.top_by("dst_ip", since, limit=8)]
    alerts = load_alerts(alerts_path, limit=500)
    alert_window = [a for a in alerts["alerts"] if since is None or (a["timestamp"] or "") >= since]
    recent = sorted(in_window, key=lambda i: i["last_seen"], reverse=True)[:8]
    return {
        "generated_at": _utc_timestamp(),
        "reference_time": _utc_timestamp(reference),
        "window_seconds": window,
        "kpis": {
            "incidents_active": len(active),
            "incidents_total": len(incidents),
            "high_critical_active": severity["critical"] + severity["high"],
            "hosts_at_risk": len(at_risk),
            "events_in_window": events_in_window,
            "events_total": stats["total"],
            "model_alerts_in_window": len(alert_window),
            "mitigations": int(((mitigation or {}).get("summary") or {}).get("events", 0)),
        },
        "severity": {level: severity.get(level, 0) for level in SEVERITIES},
        "status": {level: status.get(level, 0) for level in STATUSES},
        "top_rules": [{"rule_id": rule, "count": count} for rule, count in rules.most_common(6)],
        "top_sources": sources,
        "top_destinations": destinations,
        "tactics": [{"tactic_id": tid, "tactic": TACTIC_NAMES.get(tid, tid), "count": count}
                    for tid, count in sorted(tactic_counts.items(), key=lambda kv: (-kv[1], kv[0]))],
        "recent_incidents": [_summary(item) for item in recent],
        "timeline": timeline(store, window, reference=reference),
    }


def _summary(item: dict[str, Any]) -> dict[str, Any]:
    return {key: item[key] for key in ("incident_id", "rule_id", "host", "status", "severity",
                                       "confidence", "first_seen", "last_seen", "summary", "attack")}


# --------------------------------------------------------------------------- #
# Hosts and network graph                                                     #
# --------------------------------------------------------------------------- #
def host_table(store: SQLiteSiemStore, window: int = 3600) -> dict[str, Any]:
    reference = reference_epoch(store)
    since = since_iso(reference, window)
    activity = store.host_activity(since)
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in store.list_incidents():
        by_host[item["host"]].append(item)
    hosts = []
    for ip in sorted(set(activity) | set(by_host)):
        incidents = by_host.get(ip, [])
        info = activity.get(ip, {})
        hosts.append({
            "ip": ip,
            "events_sent": info.get("sent", 0), "events_received": info.get("received", 0),
            "peers_out": info.get("peers_out", 0), "peers_in": info.get("peers_in", 0),
            "incidents_active": sum(1 for i in incidents if is_active(i)),
            "incidents_total": len(incidents),
            "severity": top_severity(incidents), "risk": risk_score(incidents),
            "last_seen": info.get("last_seen") or (max((i["last_seen"] for i in incidents), default=None)),
        })
    hosts.sort(key=lambda h: (-h["risk"], -h["events_sent"], h["ip"]))
    return {"window_seconds": window, "hosts": hosts}


def network_graph(store: SQLiteSiemStore, window: int = 3600, *, max_nodes: int = 40,
                  max_edges: int = 150) -> dict[str, Any]:
    """Host-to-host communication graph with per-node risk (top nodes by risk, then degree)."""
    reference = reference_epoch(store)
    flows = store.recent_flow_events(since_iso(reference, window))
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for event in flows:
        key = (str(event["src_ip"]), str(event["dst_ip"]))
        edge = edges.setdefault(key, {"events": 0, "ports": Counter()})
        edge["events"] += 1
        port = event.get("dst_port")
        if port not in (None, ""):
            try:
                edge["ports"][int(float(port))] += 1
            except (TypeError, ValueError):
                pass
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in store.list_incidents():
        by_host[item["host"]].append(item)
    degree: Counter[str] = Counter()
    for (src, dst), edge in edges.items():
        degree[src] += edge["events"]
        degree[dst] += edge["events"]
    ranked = sorted(set(degree) | set(by_host), key=lambda ip: (-risk_score(by_host.get(ip, [])),
                                                                 -degree[ip], ip))
    kept = ranked[:max_nodes]
    keep = set(kept)
    kept_edges = sorted(
        ((k, v) for k, v in edges.items() if k[0] in keep and k[1] in keep),
        key=lambda kv: -kv[1]["events"])
    return {
        "window_seconds": window,
        "truncated": len(ranked) > max_nodes or len(kept_edges) > max_edges,
        "nodes": [{"id": ip, "events": degree[ip], "risk": risk_score(by_host.get(ip, [])),
                   "severity": top_severity(by_host.get(ip, [])),
                   "incidents": sum(1 for i in by_host.get(ip, []) if is_active(i))} for ip in kept],
        "edges": [{"source": s, "target": t, "events": e["events"],
                   "ports": [p for p, _ in e["ports"].most_common(5)]}
                  for (s, t), e in kept_edges[:max_edges]],
    }


# --------------------------------------------------------------------------- #
# ATT&CK matrix                                                               #
# --------------------------------------------------------------------------- #
def attack_matrix(store: SQLiteSiemStore, *, include_closed: bool = False) -> dict[str, Any]:
    cells: dict[str, dict[str, dict[str, Any]]] = {tid: {} for tid, _ in TACTICS}
    tagged = 0
    for item in store.list_incidents():
        if not include_closed and not is_active(item):
            continue
        pairs = attack_pairs(item.get("attack"))
        if not pairs:
            continue
        tagged += 1
        for pair in pairs:
            column = cells.setdefault(pair["tactic_id"], {})
            key = pair["technique_id"] or "campaign"
            cell = column.setdefault(key, {
                "technique_id": pair["technique_id"],
                "technique": pair["technique"] or "Multi-stage campaign",
                "count": 0, "severity": item["severity"], "incident_ids": [],
            })
            cell["count"] += 1
            if SEVERITIES.index(item["severity"]) < SEVERITIES.index(cell["severity"]):
                cell["severity"] = item["severity"]
            if len(cell["incident_ids"]) < 25:
                cell["incident_ids"].append(item["incident_id"])
    ordered = list(TACTICS) + [(tid, tid) for tid in cells if tid not in TACTIC_NAMES]
    return {
        "tagged_incidents": tagged,
        "tactics": [{"id": tid, "name": name,
                     "count": sum(c["count"] for c in cells.get(tid, {}).values()),
                     "cells": sorted(cells.get(tid, {}).values(), key=lambda c: -c["count"])}
                    for tid, name in ordered],
    }


# --------------------------------------------------------------------------- #
# Incident detail                                                             #
# --------------------------------------------------------------------------- #
def incident_detail(store: SQLiteSiemStore, incident_id: str, *, max_events: int = 200) -> dict[str, Any] | None:
    incident = store.get_incident(incident_id)
    if incident is None:
        return None
    events = store.events_by_ids(incident["event_ids"], limit=max_events)
    context = False
    if not incident["event_ids"]:
        # Model-score incidents carry no event ids: show the host's activity just before the
        # alert as *context* (clearly labelled), not as proof.
        begin = _utc_timestamp(epoch_of(incident["last_seen"]) - CONTEXT_SECONDS)
        nearby, _ = store.query_events(since=begin, host=incident["host"], limit=max_events)
        end = epoch_of(incident["last_seen"]) + CONTEXT_SECONDS
        events = sorted((e for e in nearby if epoch_of(e["timestamp"]) <= end),
                        key=lambda e: e.get("timestamp", ""))
        context = bool(events)
    peers: Counter[tuple[str, str]] = Counter()
    for event in events:
        peers[(str(event.get("dst_ip") or ""), str(event.get("dst_port") or ""))] += 1
    related_hosts = {incident["host"], *incident.get("related_hosts", [])}
    related = [_summary(item) for item in store.list_incidents()
               if item["incident_id"] != incident_id and
               (item["host"] in related_hosts or related_hosts & set(item.get("related_hosts", [])))]
    return {
        "incident": incident,
        "history": store.list_incident_history(incident_id),
        "attack": attack_pairs(incident.get("attack")),
        "events": events,
        "events_total": len(events) if context else len(incident["event_ids"]),
        "events_truncated": False if context else len(incident["event_ids"]) > len(events),
        "events_are_context": context,
        "top_peers": [{"dst_ip": ip, "dst_port": port, "events": count}
                      for (ip, port), count in peers.most_common(8) if ip],
        "related_incidents": related[:10],
        "next_statuses": ALLOWED_TRANSITIONS.get(incident["status"], []),
    }


# --------------------------------------------------------------------------- #
# Model alerts                                                                #
# --------------------------------------------------------------------------- #
def _tail_lines(path: Path, max_bytes: int = 2_000_000) -> list[str]:
    with path.open("rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        handle.seek(max(0, size - max_bytes))
        data = handle.read().decode("utf-8", errors="replace")
    lines = data.splitlines()
    return lines[1:] if size > max_bytes and lines else lines


def load_alerts(path: str | Path | None, *, limit: int = 100) -> dict[str, Any]:
    """Model alerts from alerts.jsonl (newest first); tolerant of missing or bad lines."""
    empty = {"available": False, "summary": {"total": 0, "by_model": {}, "top_sources": [],
                                              "max_score": None}, "alerts": []}
    if not path or not Path(path).is_file():
        return empty
    alerts: list[dict[str, Any]] = []
    for line in _tail_lines(Path(path)):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(raw, dict):
            continue
        ip = raw.get("source_ip") or raw.get("src_ip") or raw.get("host") or raw.get("node")
        try:
            score = float(raw.get("score"))
        except (TypeError, ValueError):
            score = None
        stamp = raw.get("timestamp")
        try:
            stamp = _utc_timestamp(stamp) if stamp not in (None, "") else None
        except (TypeError, ValueError):
            stamp = None
        alerts.append({
            "timestamp": stamp, "source_ip": str(ip) if ip else None, "score": score,
            "model": str(raw.get("model") or raw.get("model_name") or "inconnu"),
            "threshold": raw.get("threshold"), "action": raw.get("action"),
        })
    alerts.sort(key=lambda a: a["timestamp"] or "", reverse=True)
    scores = [a["score"] for a in alerts if a["score"] is not None]
    return {
        "available": True,
        "summary": {
            "total": len(alerts),
            "by_model": dict(Counter(a["model"] for a in alerts)),
            "top_sources": [{"ip": ip, "count": n} for ip, n in
                            Counter(a["source_ip"] for a in alerts if a["source_ip"]).most_common(5)],
            "max_score": max(scores) if scores else None,
        },
        "alerts": alerts[:limit],
    }


# --------------------------------------------------------------------------- #
# Export                                                                      #
# --------------------------------------------------------------------------- #
def _csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection (=, +, -, @, tab, CR at the start)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def incidents_to_csv(incidents: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["incident_id", "status", "severity", "confidence", "host", "rule_id",
                     "attack_tactic", "attack_technique", "first_seen", "last_seen", "summary"])
    for item in incidents:
        attack = item.get("attack") or {}
        writer.writerow([_csv_safe(v) for v in (
            item["incident_id"], item["status"], item["severity"], f"{float(item['confidence']):.3f}",
            item["host"], item["rule_id"], attack.get("tactic_id", ""), attack.get("technique_id", ""),
            item["first_seen"], item["last_seen"], item["summary"])])
    return buffer.getvalue()
