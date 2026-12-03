"""Explainable multi-stage (APT-like) correlation rules over flow observations.

Each rule looks at *behaviour over time* that a single-window detector misses:

* SDN-RECON-SLOW-001    low-and-slow discovery that stays under the fan-out rule
* SDN-C2-BEACON-001     periodic, low-jitter new connections to one service
* SDN-LATERAL-CHAIN-001 A -> B then B -> C on administrative ports
* SDN-EXFIL-VOLUME-001  large, strongly asymmetric volume towards one destination
* SDN-APT-CHAIN-001     one host showing >= 2 distinct ATT&CK tactics

These are *indicators*, not proof of an APT. They run on SQLite-persisted events
and never touch OpenFlow rules. Thresholds are lab-scale defaults: tune them and
measure false positives on benign traffic before drawing any conclusion.
"""
from __future__ import annotations

import itertools
import math
import statistics
import uuid
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime
from typing import Any

from .attack_mapping import ATTACK_MAPPING, CHAIN_RULE_ID, attack_for_rule
from .siem import _utc_timestamp, correlate_events, normalize_event, sliding_distinct_windows

MAX_EVIDENCE_EVENT_IDS = 500


@dataclass(frozen=True)
class AptRuleConfig:
    """Thresholds for the multi-stage rules (lab-scale defaults)."""

    # classic fan-out reference (a slow scan must stay below this burst)
    fanout_window_seconds: int = 60
    fanout_min_destinations: int = 5
    # slow reconnaissance
    slow_min_destinations: int = 4
    slow_min_span_seconds: float = 120.0
    # beaconing
    beacon_min_occurrences: int = 6
    beacon_max_jitter_cv: float = 0.2
    beacon_min_interval_seconds: float = 5.0
    # lateral movement
    lateral_window_seconds: float = 600.0
    admin_ports: tuple[int, ...] = (22, 135, 445, 3389, 5985)
    # exfiltration
    exfil_min_bytes: int = 100_000
    exfil_asymmetry_ratio: float = 5.0
    exfil_window_seconds: float = 300.0
    # chain correlation
    chain_min_tactics: int = 2
    # hosts never reported as source or destination of a rule (e.g. monitoring)
    allowlist_hosts: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.fanout_window_seconds < 1 or self.fanout_min_destinations < 2:
            raise ValueError("invalid fan-out reference settings")
        if self.slow_min_destinations < 2 or self.slow_min_span_seconds <= 0:
            raise ValueError("invalid slow-reconnaissance settings")
        if self.beacon_min_occurrences < 3 or self.beacon_max_jitter_cv < 0:
            raise ValueError("beacon needs >= 3 occurrences and a non-negative jitter bound")
        if self.beacon_min_interval_seconds <= 0 or self.lateral_window_seconds <= 0:
            raise ValueError("intervals and windows must be positive")
        if (self.exfil_min_bytes < 1 or self.exfil_asymmetry_ratio < 1
                or self.exfil_window_seconds <= 0):
            raise ValueError("invalid exfiltration settings")
        if self.chain_min_tactics < 2:
            raise ValueError("chain_min_tactics must be >= 2")

    @classmethod
    def from_mapping(cls, values: Mapping[str, Any] | None) -> AptRuleConfig:
        """Build from a YAML mapping; unknown keys are ignored, lists become tuples."""
        values = dict(values or {})
        known = {item.name for item in fields(cls)}
        kwargs: dict[str, Any] = {}
        for key, value in values.items():
            if key not in known:
                continue
            kwargs[key] = tuple(value) if isinstance(value, (list, tuple)) else value
        return cls(**kwargs)


@dataclass
class _Flow:
    src: str
    dst: str
    src_port: int | None
    dst_port: int | None
    first_ts: float
    last_ts: float
    max_bytes: float = 0.0
    event_ids: list[str] = field(default_factory=list)


def _epoch(timestamp: str) -> float:
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()


def _port(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _number(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    return number if math.isfinite(number) and number >= 0 else 0.0


def _build_flows(events: Iterable[Mapping[str, Any]]) -> list[_Flow]:
    """Collapse repeated polls of one flow into a single record.

    OpenFlow stats are cumulative per flow: polling the same flow many times is
    not many connections. The flow identity is the 5-tuple, so a *new* ephemeral
    source port is what counts as a new connection.
    """
    flows: dict[tuple, _Flow] = {}
    for raw in events:
        event = normalize_event(raw)
        src, dst = event.get("src_ip"), event.get("dst_ip")
        if not src or not dst:
            continue
        payload = event.get("payload") or {}
        src_port = _port(event.get("src_port") if event.get("src_port") is not None
                         else payload.get("src_port"))
        dst_port = _port(event.get("dst_port") if event.get("dst_port") is not None
                         else payload.get("dst_port"))
        key = (src, dst, event.get("protocol"), src_port, dst_port)
        ts = _epoch(event["timestamp"])
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = _Flow(str(src), str(dst), src_port, dst_port, ts, ts)
        flow.first_ts = min(flow.first_ts, ts)
        flow.last_ts = max(flow.last_ts, ts)
        flow.max_bytes = max(flow.max_bytes, _number(payload.get("byte_count")))
        flow.event_ids.append(event["event_id"])
    return sorted(flows.values(), key=lambda f: (f.first_ts, f.src, f.dst))


def _incident(rule_id: str, host: str, key: str, *, severity: str, confidence: float,
              first_ts: float, last_ts: float, event_ids: Iterable[str], summary: str,
              evidence: dict[str, Any], related_hosts: Iterable[str] = ()) -> dict[str, Any]:
    ids = sorted(set(event_ids))[:MAX_EVIDENCE_EVENT_IDS]
    return {
        "incident_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{rule_id}:{key}")),
        "rule_id": rule_id,
        "host": host,
        "status": "open",
        "severity": severity,
        "confidence": round(max(0.0, min(0.99, confidence)), 4),
        "first_seen": _utc_timestamp(first_ts),
        "last_seen": _utc_timestamp(last_ts),
        "event_ids": ids,
        "summary": summary,
        "evidence": evidence,
        "attack": attack_for_rule(rule_id),
        "related_hosts": sorted(set(related_hosts)),
    }


def _peak_distinct(series: list[tuple[float, str]], window: float) -> int:
    """Largest number of distinct values inside any sliding window."""
    peak = 0
    for left, (start, _value) in enumerate(series):
        peak = max(peak, len({v for t, v in series[left:] if t < start + window}))
    return peak


def _slow_recon(flows: list[_Flow], cfg: AptRuleConfig) -> list[dict[str, Any]]:
    by_src: dict[str, list[_Flow]] = defaultdict(list)
    for flow in flows:
        by_src[flow.src].append(flow)
    findings = []
    for src, items in by_src.items():
        destinations = sorted({f.dst for f in items})
        span = max(f.first_ts for f in items) - min(f.first_ts for f in items)
        if len(destinations) < cfg.slow_min_destinations or span < cfg.slow_min_span_seconds:
            continue
        series = sorted((f.first_ts, f.dst) for f in items)
        if sliding_distinct_windows(series, cfg.fanout_window_seconds, cfg.fanout_min_destinations):
            continue  # the classic fan-out rule already covers this burst
        peak = _peak_distinct(series, cfg.fanout_window_seconds)
        findings.append(_incident(
            "SDN-RECON-SLOW-001", src, src, severity="medium",
            confidence=0.6 + 0.05 * (len(destinations) - cfg.slow_min_destinations),
            first_ts=min(f.first_ts for f in items), last_ts=max(f.last_ts for f in items),
            event_ids=(i for f in items for i in f.event_ids),
            summary=(f"{src} contacted {len(destinations)} distinct destinations over "
                     f"{span:.0f}s without exceeding {peak} per {cfg.fanout_window_seconds}s "
                     "window (below the fan-out rule)."),
            evidence={"distinct_destinations": destinations, "span_seconds": round(span, 1),
                      "peak_destinations_per_window": peak},
        ))
    return findings


def _beaconing(flows: list[_Flow], cfg: AptRuleConfig) -> list[dict[str, Any]]:
    groups: dict[tuple, list[_Flow]] = defaultdict(list)
    for flow in flows:
        if flow.dst_port is not None:
            groups[(flow.src, flow.dst, flow.dst_port)].append(flow)
    findings = []
    for (src, dst, port), items in groups.items():
        if len(items) < cfg.beacon_min_occurrences:
            continue
        times = sorted(f.first_ts for f in items)
        gaps = [b - a for a, b in itertools.pairwise(times)]
        mean_gap = statistics.fmean(gaps)
        if mean_gap < cfg.beacon_min_interval_seconds:
            continue
        cv = statistics.pstdev(gaps) / mean_gap
        if cv > cfg.beacon_max_jitter_cv:
            continue
        findings.append(_incident(
            "SDN-C2-BEACON-001", src, f"{src}:{dst}:{port}", severity="high",
            confidence=(0.6 + 0.15 * (1 - cv / max(cfg.beacon_max_jitter_cv, 1e-9))
                        + 0.02 * (len(items) - cfg.beacon_min_occurrences)),
            first_ts=times[0], last_ts=max(f.last_ts for f in items),
            event_ids=(i for f in items for i in f.event_ids),
            summary=(f"{src} opened {len(items)} connections to {dst}:{port} every "
                     f"{mean_gap:.1f}s on average (jitter CV {cv:.2f})."),
            evidence={"destination": dst, "port": port, "occurrences": len(items),
                      "mean_interval_seconds": round(mean_gap, 2), "jitter_cv": round(cv, 3)},
            related_hosts=[dst],
        ))
    return findings


def _lateral_chains(flows: list[_Flow], cfg: AptRuleConfig) -> list[dict[str, Any]]:
    admin = [f for f in flows if f.dst_port in cfg.admin_ports]
    outgoing: dict[str, list[_Flow]] = defaultdict(list)
    for flow in admin:
        outgoing[flow.src].append(flow)
    findings, seen = [], set()
    for first in admin:
        for second in outgoing.get(first.dst, []):
            delay = second.first_ts - first.first_ts
            if not 0 < delay <= cfg.lateral_window_seconds:
                continue
            origin, pivot, target = first.src, first.dst, second.dst
            if target == origin or (origin, pivot, target) in seen:
                continue
            seen.add((origin, pivot, target))
            findings.append(_incident(
                "SDN-LATERAL-CHAIN-001", pivot, f"{origin}>{pivot}>{target}",
                severity="high", confidence=0.75,
                first_ts=first.first_ts, last_ts=second.last_ts,
                event_ids=[*first.event_ids, *second.event_ids],
                summary=(f"Administrative-port chain {origin} -> {pivot}:{first.dst_port} then "
                         f"{pivot} -> {target}:{second.dst_port} within {delay:.0f}s."),
                evidence={"chain": [origin, pivot, target],
                          "ports": [first.dst_port, second.dst_port],
                          "delay_seconds": round(delay, 1)},
                related_hosts=[origin, target],
            ))
    return findings


def _window_bytes(flows: list[_Flow], start: float, window: float) -> float:
    return sum(f.max_bytes for f in flows if start <= f.first_ts <= start + window)


def _exfiltration(flows: list[_Flow], cfg: AptRuleConfig) -> list[dict[str, Any]]:
    """Flag the busiest ``exfil_window_seconds`` window per (src, dst) pair.

    Volume is measured per sliding window, not over the whole history, otherwise
    any long-lived benign client would eventually exceed the threshold. Replies
    from a service port are excluded (see below); a limitation is that data an
    attacker *serves* from a local service port is not seen by this rule.
    """
    members: dict[tuple[str, str], list[_Flow]] = defaultdict(list)
    responses: dict[tuple[str, str], list[_Flow]] = defaultdict(list)
    for flow in flows:
        # A reply from a service port to an ephemeral port is a download served to a
        # client (normal for any server), not data pushed out by the host.
        is_response = (flow.src_port is not None and flow.dst_port is not None
                       and flow.src_port < 1024 <= flow.dst_port)
        (responses if is_response else members)[(flow.src, flow.dst)].append(flow)
    findings = []
    for (src, dst), items in members.items():
        reverse = [*members.get((dst, src), []), *responses.get((dst, src), [])]
        best = None
        for anchor in items:  # a window starting at a flow is enough to find the maximum
            sent = _window_bytes(items, anchor.first_ts, cfg.exfil_window_seconds)
            back = _window_bytes(reverse, anchor.first_ts, cfg.exfil_window_seconds)
            qualifies = (sent >= cfg.exfil_min_bytes
                         and sent >= cfg.exfil_asymmetry_ratio * max(back, 1.0))
            if qualifies and (best is None or sent > best[0]):
                best = (sent, back, anchor.first_ts)
        if best is None:
            continue
        sent, back, begin = best
        involved = [f for f in items if begin <= f.first_ts <= begin + cfg.exfil_window_seconds]
        findings.append(_incident(
            "SDN-EXFIL-VOLUME-001", src, f"{src}>{dst}", severity="high",
            confidence=0.65 + 0.1 * math.log10(max(sent / cfg.exfil_min_bytes, 1.0)),
            first_ts=min(f.first_ts for f in involved), last_ts=max(f.last_ts for f in involved),
            event_ids=(i for f in involved for i in f.event_ids),
            summary=(f"{src} sent {int(sent)} bytes to {dst} within {cfg.exfil_window_seconds:.0f}s "
                     f"against {int(back)} bytes back (ratio >= {cfg.exfil_asymmetry_ratio:g})."),
            evidence={"destination": dst, "bytes_out": int(sent), "bytes_back": int(back),
                      "window_seconds": cfg.exfil_window_seconds},
            related_hosts=[dst],
        ))
    return findings


def correlate_apt_chain(findings: Iterable[Mapping[str, Any]],
                        cfg: AptRuleConfig | None = None) -> list[dict[str, Any]]:
    """Escalate hosts that show several distinct ATT&CK tactics (campaign view)."""
    cfg = cfg or AptRuleConfig()
    tactics: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for finding in findings:
        attack = finding.get("attack") or ATTACK_MAPPING.get(str(finding.get("rule_id")))
        if not attack:
            continue
        hosts = {str(finding["host"])}
        if finding.get("rule_id") == "SDN-LATERAL-CHAIN-001":
            hosts.add(str(finding["evidence"]["chain"][0]))  # compromised origin
        for host in hosts:
            if host in cfg.allowlist_hosts:
                continue
            entry = tactics[host].setdefault(attack["tactic_id"], {
                "tactic": attack["tactic"], "tactic_id": attack["tactic_id"],
                "first_seen": finding["first_seen"], "last_seen": finding["last_seen"],
                "rules": [], "event_ids": [],
            })
            entry["first_seen"] = min(entry["first_seen"], finding["first_seen"])
            entry["last_seen"] = max(entry["last_seen"], finding["last_seen"])
            entry["rules"].append(finding["rule_id"])
            entry["event_ids"].extend(finding.get("event_ids", []))
    chains = []
    for host, per_tactic in tactics.items():
        if len(per_tactic) < cfg.chain_min_tactics:
            continue
        ordered = sorted(per_tactic.values(), key=lambda item: item["first_seen"])
        names = [item["tactic"] for item in ordered]
        chains.append({
            "incident_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{CHAIN_RULE_ID}:{host}")),
            "rule_id": CHAIN_RULE_ID,
            "host": host,
            "status": "open",
            "severity": "critical" if len(ordered) >= 3 else "high",
            "confidence": min(0.99, 0.6 + 0.12 * (len(ordered) - 1)),
            "first_seen": min(item["first_seen"] for item in ordered),
            "last_seen": max(item["last_seen"] for item in ordered),
            "event_ids": sorted({i for item in ordered for i in item["event_ids"]})[
                :MAX_EVIDENCE_EVENT_IDS],
            "summary": (f"{host} shows {len(ordered)} ATT&CK tactics in sequence: "
                        + " -> ".join(names) + " (multi-stage indicator, not proof of an APT)."),
            "evidence": {"tactics": [{k: item[k] for k in
                                      ("tactic", "tactic_id", "first_seen", "rules")}
                                     for item in ordered]},
            "attack": {"tactic": " -> ".join(names),
                       "tactic_id": ",".join(item["tactic_id"] for item in ordered),
                       "technique": "Multi-stage campaign (kill-chain view)",
                       "technique_id": ""},
            "related_hosts": [],
        })
    return sorted(chains, key=lambda item: (item["first_seen"], item["host"]))


def correlate_apt_patterns(events: Iterable[Mapping[str, Any]],
                           config: AptRuleConfig | None = None) -> list[dict[str, Any]]:
    """Run every multi-stage rule (and the chain escalation) over ``events``."""
    cfg = config or AptRuleConfig()
    event_list = [
        e for e in (normalize_event(raw) for raw in events)
        if e.get("src_ip") not in cfg.allowlist_hosts and e.get("dst_ip") not in cfg.allowlist_hosts
    ]
    flows = _build_flows(event_list)
    findings = [
        *correlate_events(event_list, window_seconds=cfg.fanout_window_seconds,
                          min_distinct_destinations=cfg.fanout_min_destinations),
        *_slow_recon(flows, cfg),
        *_beaconing(flows, cfg),
        *_lateral_chains(flows, cfg),
        *_exfiltration(flows, cfg),
    ]
    for finding in findings:
        finding.setdefault("attack", attack_for_rule(finding["rule_id"]))
    findings.extend(correlate_apt_chain(findings, cfg))
    return sorted(findings, key=lambda item: (item["first_seen"], item["rule_id"], item["host"]))
