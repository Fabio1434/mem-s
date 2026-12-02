import sqlite3

import pandas as pd
import pytest

from gnn_sdn_apt.apt_rules import AptRuleConfig, correlate_apt_chain, correlate_apt_patterns
from gnn_sdn_apt.demo_data import generate_apt_capture
from gnn_sdn_apt.siem import SQLiteSiemStore, correlate_events
from gnn_sdn_apt.siem_stream import ingest_ryu_csv_incremental

T0 = 1_800_000_000


def _flow(ts, src, dst, sport, dport, nbytes=100):
    return {"timestamp": ts, "src_ip": src, "dst_ip": dst, "src_port": sport,
            "dst_port": dport, "protocol": 6, "payload": {"byte_count": nbytes}}


def _events_from_csv(path):
    rows = pd.read_csv(path).to_dict("records")
    return [{"timestamp": r["timestamp"], "src_ip": r["ip_src"], "dst_ip": r["ip_dst"],
             "src_port": r["src_port"], "dst_port": r["dst_port"], "protocol": r["ip_proto"],
             "payload": {"byte_count": r["byte_count"]}} for r in rows]


@pytest.fixture()
def apt_events(tmp_path):
    generate_apt_capture(tmp_path / "raw.csv", tmp_path / "labels.csv")
    return tmp_path / "raw.csv", _events_from_csv(tmp_path / "raw.csv")


def test_full_apt_capture_triggers_every_stage_and_the_chain(apt_events):
    _, events = apt_events
    findings = correlate_apt_patterns(events)
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding["rule_id"], []).append(finding)
    assert {"SDN-RECON-SLOW-001", "SDN-C2-BEACON-001", "SDN-LATERAL-CHAIN-001",
            "SDN-EXFIL-VOLUME-001", "SDN-APT-CHAIN-001"} <= set(by_rule)
    chain = next(f for f in by_rule["SDN-APT-CHAIN-001"] if f["host"] == "10.0.0.3")
    assert chain["severity"] == "critical"
    assert len(chain["evidence"]["tactics"]) == 3
    assert by_rule["SDN-LATERAL-CHAIN-001"][0]["evidence"]["chain"] == [
        "10.0.0.3", "10.0.0.5", "10.0.0.6"]
    assert by_rule["SDN-EXFIL-VOLUME-001"][0]["host"] == "10.0.0.6"
    assert all(f["attack"] for f in findings)


def test_slow_scan_evades_classic_fanout_but_is_caught_by_slow_rule(apt_events):
    _, events = apt_events
    assert correlate_events(events, window_seconds=60, min_distinct_destinations=5) == []
    assert any(f["rule_id"] == "SDN-RECON-SLOW-001" for f in correlate_apt_patterns(events))


def test_benign_irregular_traffic_raises_nothing(apt_events):
    _, events = apt_events
    benign = [e for e in events if e["src_ip"] in ("10.0.0.1", "10.0.0.2")]
    assert correlate_apt_patterns(benign) == []


def test_fast_scan_is_left_to_the_fanout_rule():
    events = [_flow(T0 + i, "10.0.0.1", f"10.0.0.{i + 2}", 40000 + i, 80) for i in range(6)]
    rules = {f["rule_id"] for f in correlate_apt_patterns(events)}
    assert rules == {"SDN-RECON-FANOUT-001"}


def test_repolling_one_persistent_flow_is_not_beaconing():
    events = [_flow(T0 + 10 * i, "10.0.0.1", "10.0.0.2", 40000, 443) for i in range(30)]
    assert correlate_apt_patterns(events) == []


def test_jittery_connections_are_not_beaconing():
    gaps = [5, 60, 9, 120, 15, 70, 8]
    times = [T0]
    for gap in gaps:
        times.append(times[-1] + gap)
    events = [_flow(t, "10.0.0.1", "10.0.0.2", 40000 + i, 443) for i, t in enumerate(times)]
    assert correlate_apt_patterns(events) == []


def test_allowlisted_host_is_ignored():
    events = [_flow(T0 + 30 * i, "10.0.0.7", "10.0.0.9", 40000 + i, 443) for i in range(8)]
    assert correlate_apt_patterns(events)
    assert correlate_apt_patterns(events, AptRuleConfig(allowlist_hosts=("10.0.0.7",))) == []


def test_chain_needs_two_distinct_tactics():
    one = [{"rule_id": "SDN-C2-BEACON-001", "host": "h", "first_seen": "2027-01-01T00:00:00.000Z",
            "last_seen": "2027-01-01T00:01:00.000Z", "event_ids": ["a"]}]
    assert correlate_apt_chain(one) == []


def test_config_validation_and_mapping():
    with pytest.raises(ValueError):
        AptRuleConfig(beacon_min_occurrences=2)
    cfg = AptRuleConfig.from_mapping({"admin_ports": [22, 445], "unknown": 1})
    assert cfg.admin_ports == (22, 445)


def test_store_roundtrips_attack_and_preserves_status(apt_events, tmp_path):
    _, events = apt_events
    store = SQLiteSiemStore(tmp_path / "siem.db")
    findings = correlate_apt_patterns(events)
    store.upsert_findings(findings)
    chain = next(i for i in store.list_incidents() if i["rule_id"] == "SDN-APT-CHAIN-001")
    assert chain["attack"]["tactic_id"].startswith("TA")
    store.transition_incident(chain["incident_id"], "investigating")
    store.upsert_findings(findings)
    again = next(i for i in store.list_incidents() if i["incident_id"] == chain["incident_id"])
    assert again["status"] == "investigating"
    assert len(store.list_incidents()) == len(findings)


def test_legacy_database_is_migrated(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE incidents (incident_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL,
        host TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL, confidence REAL NOT NULL,
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, event_ids_json TEXT NOT NULL,
        summary TEXT NOT NULL)""")
    db.execute("INSERT INTO incidents VALUES ('i','r','h','open','low',0.5,'a','b','[]','s')")
    db.commit()
    db.close()
    store = SQLiteSiemStore(path)
    assert store.list_incidents()[0]["attack"] is None


def test_incremental_ingestion_persists_apt_incidents_idempotently(apt_events, tmp_path):
    raw, _ = apt_events
    database = tmp_path / "siem.db"
    settings = {"enabled": True, "history_window_seconds": 3600}
    first = ingest_ryu_csv_incremental(raw, database, apt_rules=settings)
    assert first["apt_findings"] >= 5
    count = len(SQLiteSiemStore(database).list_incidents())
    second = ingest_ryu_csv_incremental(raw, database, apt_rules=settings)
    assert second["events_read"] == 0
    assert len(SQLiteSiemStore(database).list_incidents()) == count
    disabled = ingest_ryu_csv_incremental(raw, tmp_path / "other.db")
    assert disabled["apt_findings"] == 0


def test_exfil_is_measured_per_window_not_over_the_whole_history():
    # 30 x 10 kB spread over 3 hours: 300 kB in total but never 100 kB in 5 minutes.
    events = [_flow(T0 + 360 * i, "10.0.0.1", "10.0.0.2", 40000 + i, 80, 10_000)
              for i in range(30)]
    assert not any(f["rule_id"] == "SDN-EXFIL-VOLUME-001" for f in correlate_apt_patterns(events))
    burst = [_flow(T0 + 10 * i, "10.0.0.1", "10.0.0.2", 40000 + i, 80, 20_000) for i in range(6)]
    assert any(f["rule_id"] == "SDN-EXFIL-VOLUME-001" for f in correlate_apt_patterns(burst))


def test_large_server_responses_are_not_exfiltration():
    events = [_flow(T0 + 10 * i, "10.0.0.2", "10.0.0.1", 80, 41000 + i, 80_000) for i in range(6)]
    assert not any(f["rule_id"] == "SDN-EXFIL-VOLUME-001" for f in correlate_apt_patterns(events))
