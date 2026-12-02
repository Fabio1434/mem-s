"""Generate a synthetic capture for an end-to-end software smoke test.

This is deterministic benchmark plumbing only. It is not a real capture and
must never be used as empirical evidence for APT detection performance.
"""
from __future__ import annotations

from pathlib import Path
import random

import pandas as pd

from .schema import LABEL_COLUMNS, RAW_COLUMNS


def generate_demo_capture(
    raw_path: str | Path,
    labels_path: str | Path,
    polls: int = 40,
    seed: int = 17,
) -> dict[str, int | str]:
    """Write Ryu-shaped cumulative counters plus separate binary annotations.

    Every ten-second window contains a normal source and a suspicious source,
    making this small fixture suitable for exercising chronological train,
    validation and test splits. The events are synthetic and have no claim of
    realism.
    """
    if polls < 12:
        raise ValueError("polls must be >= 12 to cover temporal train/validation/test splits.")

    rng = random.Random(seed)
    raw_file = Path(raw_path)
    annotation_file = Path(labels_path)
    raw_file.parent.mkdir(parents=True, exist_ok=True)
    annotation_file.parent.mkdir(parents=True, exist_ok=True)

    start_time = 1_800_000_000.0  # divisible by the default ten-second graph window
    interval = 5.0
    counter_state: dict[tuple, dict[str, float]] = {}
    records: list[dict] = []

    hosts = {
        "10.0.0.1": ("00:00:00:00:00:01", "normal"),
        "10.0.0.2": ("00:00:00:00:00:02", "server"),
        "10.0.0.3": ("00:00:00:00:00:03", "suspect"),
        **{
            f"10.0.0.{host}": (f"00:00:00:00:00:{host:02x}", "target")
            for host in range(4, 9)
        },
    }

    for index in range(polls):
        timestamp = start_time + index * interval

        # Repeated TCP flow with increasing cumulative OpenFlow counters.
        normal_src, normal_dst = "10.0.0.1", "10.0.0.2"
        normal_key = (normal_src, normal_dst, 6, 40100, 80)
        packet_delta = 3 + (index % 3)
        normal_state = counter_state.setdefault(
            normal_key, {"packets": 0.0, "bytes": 0.0, "first_seen": timestamp}
        )
        normal_state["packets"] += packet_delta
        normal_state["bytes"] += packet_delta * 160
        records.append({
            "timestamp": timestamp,
            "datapath_id": 1,
            "in_port": 1,
            "eth_src": hosts[normal_src][0],
            "eth_dst": hosts[normal_dst][0],
            "ip_src": normal_src,
            "ip_dst": normal_dst,
            "ip_proto": 6,
            "src_port": 40100,
            "dst_port": 80,
            "packet_count": normal_state["packets"],
            "byte_count": normal_state["bytes"],
            "duration_sec": timestamp - normal_state["first_seen"] + interval,
        })

        # Bounded, synthetic source fan-out to fixed private lab destinations.
        target_octet = 4 + (index % 5)
        port_choices = [22, 23, 80, 443, 445, 3389, 8080]
        port_index = index % len(port_choices)
        suspect_src = "10.0.0.3"
        suspect_dst = f"10.0.0.{target_octet}"
        suspect_port = port_choices[port_index]
        suspect_src_port = 45000 + (target_octet * 10) + port_index
        suspect_key = (suspect_src, suspect_dst, 6, suspect_src_port, suspect_port)
        state = counter_state.setdefault(
            suspect_key, {"packets": 0.0, "bytes": 0.0, "first_seen": timestamp}
        )
        packet_delta = 1 + (index % 2)
        state["packets"] += packet_delta
        state["bytes"] += packet_delta * rng.randint(45, 115)
        records.append({
            "timestamp": timestamp,
            "datapath_id": 1,
            "in_port": 3,
            "eth_src": hosts[suspect_src][0],
            "eth_dst": hosts[suspect_dst][0],
            "ip_src": suspect_src,
            "ip_dst": suspect_dst,
            "ip_proto": 6,
            "src_port": suspect_src_port,
            "dst_port": suspect_port,
            "packet_count": state["packets"],
            "byte_count": state["bytes"],
            "duration_sec": timestamp - state["first_seen"] + interval,
        })

    pd.DataFrame(records, columns=RAW_COLUMNS).to_csv(raw_file, index=False)
    final_time = start_time + (polls - 1) * interval + interval
    annotations = pd.DataFrame([
        {
            "timestamp_start": start_time - 1,
            "timestamp_end": final_time + 1,
            "src_ip": "10.0.0.1",
            "dst_ip": "",
            "label": 0,
            "scenario": "synthetic_normal",
        },
        {
            "timestamp_start": start_time - 1,
            "timestamp_end": final_time + 1,
            "src_ip": "10.0.0.3",
            "dst_ip": "",
            "label": 1,
            "scenario": "synthetic_suspicious",
        },
    ], columns=LABEL_COLUMNS)
    annotations.to_csv(annotation_file, index=False)
    return {
        "raw_file": str(raw_file),
        "labels_file": str(annotation_file),
        "polls": polls,
        "rows": len(records),
        "graph_windows_expected": (polls + 1) // 2,
        "note": "Synthetic software-smoke-test data only; not real attack evidence.",
    }


def generate_apt_capture(
    raw_path: str | Path,
    labels_path: str | Path,
    seed: int = 7,
) -> dict[str, int | str]:
    """Write a synthetic, multi-stage "low and slow" APT-like capture (Ryu-shaped CSV).

    Timeline of the compromised host 10.0.0.3 (all times in seconds, 5 s polling):

    * 0-160    slow discovery: one new destination every 40 s (never a burst)
    * 60-270   beaconing to 10.0.0.9:443 roughly every 30 s (+/- one poll)
    * 400/430  lateral chain 10.0.0.3 -> 10.0.0.5:445 then 10.0.0.5 -> 10.0.0.6:445
    * 500-540  ~600 kB sent by 10.0.0.6 to 10.0.0.9:443 (exfiltration-like)

    Benign background: 10.0.0.1 -> 10.0.0.2:80 with irregular (exponential) request gaps.
    Synthetic plumbing for tests and demos only: not evidence of real APT detection.
    """
    rng = random.Random(seed)
    interval = 5.0
    start_time = 1_800_000_000.0
    duration = 700.0
    mac = lambda host: f"00:00:00:00:00:{host:02x}"  # noqa: E731
    flows: list[dict] = []

    def add(src, dst, sport, dport, start, length, total_bytes, total_packets):
        flows.append({"src": src, "dst": dst, "sport": sport, "dport": dport,
                      "start": start, "length": max(length, interval),
                      "bytes": total_bytes, "packets": total_packets})

    # Benign: irregular short HTTP requests plus one long-lived keep-alive flow.
    add("10.0.0.1", "10.0.0.2", 40100, 80, 0.0, duration, 60_000, 600)
    add("10.0.0.2", "10.0.0.1", 80, 40100, 0.0, duration, 240_000, 900)
    clock, port = 10.0, 41000
    while clock < duration - 40:
        slot = round(clock / interval) * interval
        add("10.0.0.1", "10.0.0.2", port, 80, slot, 5, rng.randint(800, 4000), rng.randint(6, 20))
        add("10.0.0.2", "10.0.0.1", 80, port, slot, 5, rng.randint(6000, 40000), rng.randint(8, 30))
        port += 1
        clock += rng.expovariate(1 / 40.0)

    # Stage 1: slow discovery from the compromised host.
    for index, (target, dport) in enumerate(
            [(4, 8080), (5, 80), (6, 443), (7, 8080), (8, 80)]):
        add("10.0.0.3", f"10.0.0.{target}", 45000 + index, dport, index * 40.0, 5, 180, 3)

    # Stage 2: beaconing with at most one poll of jitter.
    when = 60.0
    for index in range(8):
        add("10.0.0.3", "10.0.0.9", 46000 + index, 443, when, 5, 420, 6)
        add("10.0.0.9", "10.0.0.3", 443, 46000 + index, when, 5, 300, 4)
        when += 30.0 + rng.choice([-interval, 0.0, 0.0, interval])

    # Stage 3: lateral chain on SMB.
    add("10.0.0.3", "10.0.0.5", 47000, 445, 400.0, 20, 4_000, 30)
    add("10.0.0.5", "10.0.0.6", 47001, 445, 430.0, 20, 4_000, 30)

    # Stage 4: asymmetric bulk transfer.
    add("10.0.0.6", "10.0.0.9", 48000, 443, 500.0, 40, 600_000, 420)
    add("10.0.0.9", "10.0.0.6", 443, 48000, 500.0, 40, 2_000, 30)

    records = []
    for poll in range(int(duration / interval) + 1):
        offset = poll * interval
        for flow in flows:
            if offset < flow["start"] or offset > flow["start"] + flow["length"] + interval:
                continue
            progress = min(1.0, (offset - flow["start"] + interval) / flow["length"])
            records.append({
                "timestamp": start_time + offset, "datapath_id": 1, "in_port": 1,
                "eth_src": mac(int(flow["src"].rsplit(".", 1)[1])),
                "eth_dst": mac(int(flow["dst"].rsplit(".", 1)[1])),
                "ip_src": flow["src"], "ip_dst": flow["dst"], "ip_proto": 6,
                "src_port": flow["sport"], "dst_port": flow["dport"],
                "packet_count": int(flow["packets"] * progress),
                "byte_count": int(flow["bytes"] * progress),
                "duration_sec": min(offset - flow["start"] + interval, flow["length"] + interval),
            })

    raw_file, annotation_file = Path(raw_path), Path(labels_path)
    raw_file.parent.mkdir(parents=True, exist_ok=True)
    annotation_file.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(records, columns=RAW_COLUMNS).to_csv(raw_file, index=False)
    stages = [
        ("10.0.0.1", 0, duration, 0, "apt_demo_normal"),
        ("10.0.0.3", 0, 170, 1, "apt_stage1_slow_discovery"),
        ("10.0.0.3", 60, 300, 1, "apt_stage2_c2_beacon"),
        ("10.0.0.3", 400, 430, 1, "apt_stage3_lateral_movement"),
        ("10.0.0.5", 430, 455, 1, "apt_stage3_lateral_movement"),
        ("10.0.0.6", 500, 550, 1, "apt_stage4_exfiltration"),
    ]
    pd.DataFrame([
        {"timestamp_start": start_time + a - 1, "timestamp_end": start_time + b + 1,
         "src_ip": src, "dst_ip": "", "label": label, "scenario": name}
        for src, a, b, label, name in stages
    ], columns=LABEL_COLUMNS).to_csv(annotation_file, index=False)
    return {
        "raw_file": str(raw_file), "labels_file": str(annotation_file),
        "rows": len(records), "stages": 4,
        "note": "Synthetic multi-stage data for software tests only; not real attack evidence.",
    }
