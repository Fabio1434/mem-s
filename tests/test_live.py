import pandas as pd

from gnn_sdn_apt.live import _build_recent_graphs
from gnn_sdn_apt.siem import SQLiteSiemStore


def test_live_graph_builder_reads_recent_siem_events_without_raw_csv(tmp_path):
    database = tmp_path / "siem.db"
    store = SQLiteSiemStore(database)
    events = [
        {
            "event_id": "event-1",
            "timestamp": 1700000000.0,
            "source_component": "ryu_openflow",
            "event_type": "flow_stats",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 40000,
            "dst_port": 80,
            "protocol": 6,
            "datapath_id": 1,
            "label": -1,
            "payload": {
                "in_port": 1, "packet_count": 10,
                "byte_count": 1000, "duration_sec": 1,
            },
        },
        {
            "event_id": "event-2",
            "timestamp": 1700000010.0,
            "source_component": "ryu_openflow",
            "event_type": "flow_stats",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.3",
            "src_port": 40001,
            "dst_port": 443,
            "protocol": 6,
            "datapath_id": 1,
            "label": -1,
            "payload": {
                "in_port": 1, "packet_count": 15,
                "byte_count": 1500, "duration_sec": 2,
            },
        },
    ]
    store.add_events(events)

    graphs = _build_recent_graphs(
        database,
        annotations_path=None,
        window_seconds=10,
        lookback_seconds=30,
        max_events=100,
    )

    assert len(graphs) == 2
    assert graphs[-1]["timestamp"] == 1700000010.0
    source = next(node for node in graphs[-1]["nodes"] if node["id"] == "10.0.0.1")
    assert len(source["features"]) == 16
    assert source["label"] == -1
