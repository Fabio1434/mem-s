import itertools
import json
from pathlib import Path

import pytest

from gnn_sdn_apt import dashboard_data as dd
from gnn_sdn_apt.demo_data import generate_apt_capture
from gnn_sdn_apt.siem import SQLiteSiemStore
from gnn_sdn_apt.siem_stream import ingest_ryu_csv_incremental


@pytest.fixture()
def lab(tmp_path):
    """A database filled by the real ingestion path from the synthetic APT capture."""
    generate_apt_capture(tmp_path / "raw.csv", tmp_path / "labels.csv")
    database = tmp_path / "siem.db"
    ingest_ryu_csv_incremental(tmp_path / "raw.csv", database,
                               apt_rules={"enabled": True, "history_window_seconds": 3600})
    return SQLiteSiemStore(database), tmp_path


def _incident(store, incident_id, host="10.0.0.1", severity="high", status="open",
              confidence=0.8, **extra):
    store.upsert_incident({
        "incident_id": incident_id, "rule_id": "SDN-TEST-001", "host": host, "status": status,
        "severity": severity, "confidence": confidence, "first_seen": "2027-01-01T00:00:00.000Z",
        "last_seen": "2027-01-01T00:05:00.000Z", "event_ids": [], "summary": "test", **extra})


def test_overview_reports_the_campaign(lab):
    store, _tmp = lab
    data = dd.overview(store, 0)
    k = data["kpis"]
    assert k["incidents_active"] >= 5 and k["high_critical_active"] >= 4
    assert k["events_total"] == k["events_in_window"] > 100
    assert data["severity"]["critical"] >= 1
    assert {t["tactic"] for t in data["tactics"]} >= {"Discovery", "Command and Control",
                                                      "Lateral Movement", "Exfiltration"}
    assert any(s["ip"] == "10.0.0.3" and s["risk"] > 0 and s["incidents"] >= 2
               for s in data["top_sources"])
    assert data["recent_incidents"] and data["timeline"]["events"]


def test_timeline_is_zero_filled_and_conserves_the_event_count(lab):
    store, _ = lab
    tl = dd.timeline(store, 0)
    assert sum(b["n"] for b in tl["events"]) == store.event_stats()["total"]
    assert tl["bucket_seconds"] in dd.NICE_BUCKETS and len(tl["events"]) <= 401
    assert len(tl["events"]) > 1 and all(b["n"] >= 0 for b in tl["events"])
    starts = [dd.epoch_of(b["t"]) for b in tl["events"]]
    assert all(b - a == tl["bucket_seconds"] for a, b in itertools.pairwise(starts)), "buckets must be contiguous"
    assert dd.timeline(store, 0, bucket=30)["bucket_seconds"] == 30


def test_window_is_measured_from_the_newest_data_not_the_wall_clock(lab):
    store, _ = lab
    narrow = dd.overview(store, 120)["kpis"]["events_in_window"]
    wide = dd.overview(store, 0)["kpis"]["events_in_window"]
    assert 0 < narrow < wide  # a 2-minute window of a 2027-era capture still has data


def test_empty_database_is_handled(tmp_path):
    store = SQLiteSiemStore(tmp_path / "empty.db")
    data = dd.overview(store, 3600)
    assert data["kpis"]["incidents_active"] == 0 and data["timeline"]["events"] == []
    assert dd.host_table(store)["hosts"] == []
    assert dd.network_graph(store)["nodes"] == []
    assert dd.attack_matrix(store)["tagged_incidents"] == 0
    assert dd.incident_detail(store, "nope") is None


def test_risk_score_weights_severity_and_ignores_closed():
    mk = lambda sev, conf, st="open": {"severity": sev, "confidence": conf, "status": st}
    assert dd.risk_score([mk("critical", 1.0)]) == 40
    assert dd.risk_score([mk("high", 0.8), mk("low", 1.0)]) == 25
    assert dd.risk_score([mk("critical", 1.0, "closed")]) == 0
    assert dd.risk_score([mk("critical", 1.0)] * 5) == 100  # capped


def test_attack_pairs_split_chain_tags_and_keep_single_techniques():
    single = dd.attack_pairs({"tactic": "Discovery", "tactic_id": "TA0007", "technique_id": "T1046",
                              "technique": "Network Service Discovery"})
    assert single == [{"tactic_id": "TA0007", "tactic": "Discovery", "technique_id": "T1046",
                       "technique": "Network Service Discovery"}]
    chain = dd.attack_pairs({"tactic": "Discovery -> Command and Control",
                             "tactic_id": "TA0007,TA0011", "technique_id": ""})
    assert [p["tactic_id"] for p in chain] == ["TA0007", "TA0011"]
    assert all(p["technique_id"] == "" for p in chain)
    assert dd.attack_pairs(None) == []


def test_attack_matrix_covers_all_tactics_and_counts_campaigns(lab):
    store, _ = lab
    matrix = dd.attack_matrix(store)
    assert [t["id"] for t in matrix["tactics"][:3]] == ["TA0043", "TA0042", "TA0001"]
    by_id = {t["id"]: t for t in matrix["tactics"]}
    assert by_id["TA0007"]["count"] >= 2  # slow recon + the campaign chain
    assert any(c["technique_id"] == "T1046" for c in by_id["TA0007"]["cells"])
    assert any(c["technique_id"] == "" for c in by_id["TA0011"]["cells"])  # chain cell
    assert by_id["TA0040"]["count"] == 0
    assert matrix["tagged_incidents"] >= 5


def test_host_table_ranks_by_risk(lab):
    store, _ = lab
    hosts = dd.host_table(store, 0)["hosts"]
    assert hosts[0]["risk"] >= hosts[-1]["risk"]
    top = next(h for h in hosts if h["ip"] == "10.0.0.3")
    assert top["incidents_active"] >= 2 and top["severity"] == "critical" and top["events_sent"] > 0
    quiet = next(h for h in hosts if h["ip"] == "10.0.0.1")
    assert quiet["risk"] == 0 and quiet["severity"] is None


def test_network_graph_links_hosts_and_respects_limits(lab):
    store, _ = lab
    graph = dd.network_graph(store, 0)
    ids = {n["id"] for n in graph["nodes"]}
    assert {"10.0.0.3", "10.0.0.9"} <= ids
    edge = next(e for e in graph["edges"] if e["source"] == "10.0.0.3" and e["target"] == "10.0.0.9")
    assert 443 in edge["ports"] and edge["events"] > 0
    assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])
    small = dd.network_graph(store, 0, max_nodes=3, max_edges=2)
    assert len(small["nodes"]) == 3 and len(small["edges"]) <= 2 and small["truncated"]
    assert small["nodes"][0]["risk"] >= small["nodes"][-1]["risk"]


def test_incident_detail_has_evidence_history_events_and_related(lab):
    store, _ = lab
    chain = next(i for i in store.list_incidents() if i["rule_id"] == "SDN-APT-CHAIN-001")
    store.transition_incident(chain["incident_id"], "investigating", changed_by="t", note="triage")
    detail = dd.incident_detail(store, chain["incident_id"])
    assert detail["incident"]["evidence"]["tactics"], "evidence must survive persistence"
    assert detail["history"][0]["new_status"] == "investigating"
    assert detail["events"] and detail["events_total"] >= len(detail["events"])
    assert detail["next_statuses"] == ["open", "contained", "closed"]
    assert len(detail["attack"]) == 3 and detail["related_incidents"]
    beacon = next(i for i in store.list_incidents() if i["rule_id"] == "SDN-C2-BEACON-001")
    d2 = dd.incident_detail(store, beacon["incident_id"])
    assert any(p["dst_ip"] == "10.0.0.9" and p["dst_port"] in ("443", "443.0") for p in d2["top_peers"])
    assert "10.0.0.9" in d2["incident"]["related_hosts"]


def test_closed_incidents_are_excluded_from_active_views(lab):
    store, _ = lab
    before = dd.overview(store, 0)["kpis"]["incidents_active"]
    victim = store.list_incidents()[0]
    store.transition_incident(victim["incident_id"], "closed")
    assert dd.overview(store, 0)["kpis"]["incidents_active"] == before - 1
    assert dd.incident_detail(store, victim["incident_id"])["next_statuses"] == []


def test_alerts_loader_is_tolerant_and_newest_first(tmp_path):
    path = tmp_path / "alerts.jsonl"
    path.write_text("\n".join([
        json.dumps({"source_ip": "10.0.0.3", "score": 0.97, "timestamp": 1_800_000_100, "model": "rf"}),
        "not json at all",
        json.dumps({"src_ip": "10.0.0.4", "score": "bad", "timestamp": "2027-01-01T00:00:00Z"}),
        json.dumps(["not", "a", "dict"]),
        json.dumps({"host": "10.0.0.3", "score": 0.91, "timestamp": 1_800_000_200, "model": "rf"}),
        "",
    ]))
    data = dd.load_alerts(path)
    assert data["available"] and data["summary"]["total"] == 3
    assert data["alerts"][0]["score"] == 0.91 and data["summary"]["max_score"] == 0.97
    assert data["summary"]["by_model"] == {"rf": 2, "inconnu": 1}
    assert data["summary"]["top_sources"][0] == {"ip": "10.0.0.3", "count": 2}
    assert not dd.load_alerts(tmp_path / "none.jsonl")["available"]
    assert not dd.load_alerts(None)["available"]


def test_alerts_loader_reads_only_the_tail_of_huge_files(tmp_path):
    path = tmp_path / "alerts.jsonl"
    line = json.dumps({"source_ip": "10.0.0.5", "score": 0.9, "timestamp": 1_800_000_000, "model": "m"})
    path.write_text((line + "\n") * 60_000)  # about 5 MB
    data = dd.load_alerts(path, limit=10)
    assert 0 < data["summary"]["total"] < 60_000 and len(data["alerts"]) == 10


def test_csv_export_neutralises_formula_injection():
    rows = [{"incident_id": "=cmd|' /C calc'!A0", "status": "open", "severity": "high", "confidence": 0.5,
             "host": "@evil", "rule_id": "+SUM(1)", "attack": {"tactic_id": "TA0007", "technique_id": "T1046"},
             "first_seen": "a", "last_seen": "b", "summary": "-2+3, \"quoted\"\nnewline"}]
    text = dd.incidents_to_csv(rows)
    assert "'=cmd" in text and "'@evil" in text and "'+SUM" in text and "'-2+3" in text
    import csv
    import io
    parsed = list(csv.reader(io.StringIO(text)))
    assert parsed[0][0] == "incident_id" and parsed[1][8:10] == ["a", "b"]


def test_window_resolution():
    assert dd.resolve_window("900") == 900 and dd.resolve_window("0") == 0
    assert dd.resolve_window("5") == 60 and dd.resolve_window("x") == 3600
    assert dd.resolve_window(10**12) == dd.MAX_WINDOW_SECONDS


def test_store_filters_sort_and_pagination(tmp_path):
    store = SQLiteSiemStore(tmp_path / "f.db")
    for index in range(7):
        _incident(store, f"i{index}", host=f"10.0.0.{index}", severity=dd.SEVERITIES[index % 4],
                  confidence=0.1 * (index + 1),
                  attack={"technique_id": "T1046", "tactic_id": "TA0007"} if index % 2 else None)
    page, total = store.query_incidents(limit=3, offset=0, sort="confidence", order="desc")
    assert total == 7 and [r["incident_id"] for r in page] == ["i6", "i5", "i4"]
    assert [r["incident_id"] for r in store.query_incidents(limit=3, offset=3, sort="confidence")[0]] \
        == ["i3", "i2", "i1"]
    assert store.query_incidents(severity="critical")[1] == 2
    assert store.query_incidents(attack="T1046")[1] == 3
    assert store.query_incidents(host="10.0.0.2")[1] == 1
    assert store.query_incidents(text="0.0.0.4")[0][0]["incident_id"] == "i4"
    with pytest.raises(ValueError):
        store.query_incidents(sort="summary; DROP TABLE incidents")
    with pytest.raises(ValueError):
        store.query_incidents(order="sideways")
    with pytest.raises(ValueError):
        store.query_incidents(limit=0)


def test_store_event_queries(tmp_path):
    store = SQLiteSiemStore(tmp_path / "e.db")
    for i in range(5):
        store.add_event({"event_id": f"e{i}", "timestamp": 1_800_000_000 + i, "src_ip": "10.0.0.1",
                         "dst_ip": f"10.0.0.{i + 2}", "dst_port": 80 + i})
    events, total = store.query_events(host="10.0.0.3")
    assert total == 1 and events[0]["event_id"] == "e1"
    assert store.query_events(text="dst_port\": 83")[1] == 1
    assert store.query_events(limit=2, offset=3)[0][0]["event_id"] == "e1"
    assert [e["event_id"] for e in store.events_by_ids(["e3", "e0", "missing"])] == ["e0", "e3"]
    assert store.top_by("src_ip", None) == [("10.0.0.1", 5)]
    with pytest.raises(ValueError):
        store.top_by("payload_json", None)
    with pytest.raises(ValueError):
        store.time_counts(None, precision=7)
    assert Path(tmp_path / "e.db").exists()


def test_model_incident_shows_its_evidence_and_nearby_activity_as_context(lab):
    from gnn_sdn_apt.siem_ingest import persist_model_findings

    store, tmp = lab
    stamp = dd.epoch_of(store.event_stats()["first"]) + 150  # while 10.0.0.3 is beaconing
    persist_model_findings(tmp / "siem.db", [{"source_ip": "10.0.0.3", "score": 0.97, "timestamp": stamp}],
                           model_name="baseline", threshold=0.9)
    incident = next(i for i in store.list_incidents() if i["rule_id"] == "MODEL-BASELINE-THRESHOLD")
    assert incident["evidence"]["model"] == "baseline" and incident["evidence"]["score"] == 0.97
    detail = dd.incident_detail(store, incident["incident_id"])
    assert detail["events_are_context"] is True and detail["events"]
    assert all("10.0.0.3" in (e["src_ip"], e["dst_ip"]) for e in detail["events"])
    assert all(dd.epoch_of(e["timestamp"]) <= stamp + dd.CONTEXT_SECONDS for e in detail["events"])
    rule_based = next(i for i in store.list_incidents() if i["rule_id"] == "SDN-C2-BEACON-001")
    assert dd.incident_detail(store, rule_based["incident_id"])["events_are_context"] is False
