#!/usr/bin/env python3
"""Replay a synthetic multi-stage APT-like capture through the SIEM correlation rules.

No Mininet, Ryu or ML dependency: it exercises ingestion, ATT&CK-tagged
correlation and incident persistence only. The data is synthetic and proves that
the software works, not that real APTs are detected.
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from gnn_sdn_apt.demo_data import generate_apt_capture
from gnn_sdn_apt.siem import SQLiteSiemStore
from gnn_sdn_apt.siem_stream import ingest_ryu_csv_incremental

APT_RULES = {"enabled": True, "history_window_seconds": 3600}


def run_apt_demo(output_dir: Path) -> dict:
    """Generate the capture, ingest it, and return the persisted incidents."""
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    database = output_dir / "siem.db"
    if database.exists():
        database.unlink()  # a demo run always starts from a clean database
    generated = generate_apt_capture(output_dir / "flow_stats.csv", output_dir / "scenario_labels.csv")
    ingestion = ingest_ryu_csv_incremental(
        output_dir / "flow_stats.csv", database, apt_rules=APT_RULES)
    incidents = sorted(SQLiteSiemStore(database).list_incidents(), key=lambda i: i["first_seen"])
    return {
        "synthetic_data": generated,
        "ingestion": ingestion,
        "incidents": [
            {
                "rule_id": i["rule_id"], "host": i["host"], "severity": i["severity"],
                "confidence": round(i["confidence"], 2),
                "attack": (i["attack"] or {}).get("technique_id") or (i["attack"] or {}).get("tactic_id"),
                "summary": i["summary"],
            }
            for i in incidents
        ],
        "disclaimer": "Synthetic data: validates the software, not real-world APT detection.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("data/apt_demo"))
    parser.add_argument("--clean", action="store_true", help="delete the output directory first")
    args = parser.parse_args()
    if args.clean and args.output_dir.exists():
        shutil.rmtree(args.output_dir)
    print(json.dumps(run_apt_demo(args.output_dir), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
