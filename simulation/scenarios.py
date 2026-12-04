"""Reproducible, annotated traffic scenarios for the isolated Mininet topology."""
from __future__ import annotations

import csv
import os
import random
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
LABELS_PATH = ROOT / "data" / "raw" / "scenario_labels.csv"
CLIENT_SCRIPT = Path(__file__).resolve().parent / "scenario_client.py"


def _append_label(start: float, end: float, src_ip: str, dst_ip: str, label: int, scenario: str) -> None:
    LABELS_PATH.parent.mkdir(parents=True, exist_ok=True)
    exists = LABELS_PATH.exists() and LABELS_PATH.stat().st_size > 0
    with LABELS_PATH.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["timestamp_start", "timestamp_end", "src_ip", "dst_ip", "label", "scenario"],
        )
        if not exists:
            writer.writeheader()
        writer.writerow({
            "timestamp_start": start,
            "timestamp_end": end,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "label": label,
            "scenario": scenario,
        })


def run_scenario(net: Any, name: str) -> str:
    """Run a named bounded scenario and record labels around the observation window."""
    normalized = name.strip().lower()
    addresses = {host.name: host.IP() for host in net.hosts}
    script = str(CLIENT_SCRIPT)
    start = time.time()

    if normalized == "normal":
        net.get("h1").cmd(f"ping -c 3 -W 1 {addresses['h2']}")
        net.get("h2").cmd(f"ping -c 3 -W 1 {addresses['h3']}")
        _append_label(start - 1, time.time() + 7, addresses["h1"], addresses["h2"], 0, "normal_ping")
        _append_label(start - 1, time.time() + 7, addresses["h2"], addresses["h3"], 0, "normal_ping")
        return "Normal ping scenario completed and labeled."

    if normalized == "recon":
        src = net.get("h1")
        targets = ",".join(addresses[name] for name in ("h2", "h3", "h4", "h5"))
        src.cmd(f"python3 {script} scan --targets {targets} --ports 21,22,23,80,443,445,8080")
        _append_label(start - 1, time.time() + 7, addresses["h1"], "", 1, "controlled_reconnaissance")
        return "Bounded TCP connection-attempt scenario completed and labeled."

    if normalized == "lateral":
        src = net.get("h2")
        targets = ",".join(addresses[name] for name in ("h3", "h4", "h5"))
        src.cmd(f"python3 {script} scan --targets {targets} --ports 22,80,443,445,9001")
        _append_label(start - 1, time.time() + 7, addresses["h2"], "", 1, "simulated_lateral_movement")
        return "Internal host-to-host connection scenario completed and labeled."

    if normalized == "exfil":
        receiver = net.get("h5")
        sender = net.get("h4")
        receiver.cmd(
            f"python3 {script} listen --port 9001 --seconds 15 "
            "--output /tmp/gnn-sdn-received-bytes.txt >/tmp/gnn-sdn-listener.log 2>&1 &"
        )
        time.sleep(0.5)
        sender.cmd(f"python3 {script} send --target {addresses['h5']} --port 9001 --bytes 131072")
        _append_label(start - 1, time.time() + 7, addresses["h4"], addresses["h5"], 1, "simulated_data_transfer")
        return "Fixed-size dummy transfer to the lab sink completed and labeled."

    if normalized == "apt_slow":
        return _run_apt_slow(net, addresses, script)

    if normalized == "benign_mix":
        return _run_benign_mix(net, addresses, script)

    return "Unknown scenario. Use: normal, recon, lateral, exfil, apt_slow, benign_mix."


def _stage_gap() -> float:
    """Seconds between slow-scan targets; override with GNN_SDN_APT_GAP (min 1, max 120)."""
    try:
        return min(120.0, max(1.0, float(os.environ.get("GNN_SDN_APT_GAP", "30"))))
    except ValueError:
        return 30.0


def _run_apt_slow(net: Any, addresses: dict[str, str], script: str) -> str:
    """Multi-stage "low and slow" scenario kept inside the lab (ATT&CK-aligned labels).

    1. discovery  : h1 probes one new host every ``gap`` seconds (never a burst)
    2. C2 beacon  : h1 -> h5:9001, eight regular connections with small jitter
    3. lateral    : h1 -> h2:445 then h2 -> h3:445 (administrative-port chain)
    4. exfil      : h3 sends a fixed 262144-byte dummy transfer to the h5 sink
    Every stage is bounded and carries only dummy data.
    """
    gap = _stage_gap()
    h1, h2, h3, h5 = (net.get(name) for name in ("h1", "h2", "h3", "h5"))

    t0 = time.time()
    for name in ("h2", "h3", "h4", "h5"):
        h1.cmd(f"python3 {script} scan --targets {addresses[name]} --ports 8080 --timeout 0.3")
        time.sleep(gap)
    _append_label(t0 - 1, time.time(), addresses["h1"], "", 1, "apt_stage1_slow_discovery")

    t1 = time.time()
    beacon_count, beacon_interval = 8, max(5.0, gap / 3)
    h5.cmd(
        f"python3 {script} listen --port 9001 "
        f"--seconds {int(beacon_count * beacon_interval * 1.3 + 90)} "
        "--output /tmp/gnn-sdn-received-bytes.txt >/tmp/gnn-sdn-listener.log 2>&1 &"
    )
    time.sleep(0.5)
    h1.cmd(
        f"python3 {script} beacon --target {addresses['h5']} --port 9001 "
        f"--count {beacon_count} --interval {beacon_interval}"
    )
    _append_label(t1 - 1, time.time(), addresses["h1"], addresses["h5"], 1, "apt_stage2_c2_beacon")

    t2 = time.time()
    h1.cmd(f"python3 {script} scan --targets {addresses['h2']} --ports 445 --timeout 0.3")
    time.sleep(min(gap, 10.0))
    h2.cmd(f"python3 {script} scan --targets {addresses['h3']} --ports 445 --timeout 0.3")
    _append_label(t2 - 1, time.time(), addresses["h1"], addresses["h2"], 1, "apt_stage3_lateral_movement")
    _append_label(t2 - 1, time.time(), addresses["h2"], addresses["h3"], 1, "apt_stage3_lateral_movement")

    t3 = time.time()
    h3.cmd(f"python3 {script} send --target {addresses['h5']} --port 9001 --bytes 262144")
    _append_label(t3 - 1, time.time() + 5, addresses["h3"], addresses["h5"], 1, "apt_stage4_exfiltration")
    return "Slow multi-stage APT-like scenario completed and labeled (4 stages)."



def _run_benign_mix(net: Any, addresses: dict[str, str], script: str) -> str:
    """Irregular, bounded benign traffic used to calibrate false positives of the rules.

    h1 sends small requests of random size to the h2 service at exponentially
    distributed intervals (mean ``GNN_SDN_BENIGN_GAP`` seconds, default 20), and h3
    pings h4 now and then. Fixed seed: the sequence is reproducible across runs.
    """
    try:
        mean_gap = min(120.0, max(1.0, float(os.environ.get("GNN_SDN_BENIGN_GAP", "20"))))
    except ValueError:
        mean_gap = 20.0
    requests = 12
    rng = random.Random(42)
    h1, h2, h3 = net.get("h1"), net.get("h2"), net.get("h3")
    start = time.time()
    h2.cmd(f"python3 {script} listen --port 9001 --seconds {int(requests * mean_gap * 2 + 60)} "
           "--output /tmp/gnn-sdn-benign-received.txt >/tmp/gnn-sdn-benign-listener.log 2>&1 &")
    time.sleep(0.5)
    for index in range(requests):
        h1.cmd(f"python3 {script} send --target {addresses['h2']} --port 9001 "
               f"--bytes {rng.randint(2_000, 20_000)}")
        if index % 4 == 3:
            h3.cmd(f"ping -c 2 -W 1 {addresses['h4']}")
        time.sleep(rng.expovariate(1.0 / mean_gap))
    end = time.time() + 5
    _append_label(start - 1, end, addresses["h1"], addresses["h2"], 0, "benign_mix")
    _append_label(start - 1, end, addresses["h3"], addresses["h4"], 0, "benign_mix")
    return "Irregular benign traffic completed and labeled (12 requests)."
