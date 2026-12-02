from gnn_sdn_apt.dashboard import render_dashboard_html
from gnn_sdn_apt.siem import SQLiteSiemStore


def test_dashboard_renders_incidents_and_events_as_escaped_read_only_html(tmp_path):
    store = SQLiteSiemStore(tmp_path / "siem.db")
    store.add_event({
        "timestamp": 1700000000,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "source_component": "ryu",
    })
    store.upsert_incident({
        "incident_id": "inc-1",
        "rule_id": "test",
        "host": "10.0.0.1",
        "status": "open",
        "severity": "medium",
        "confidence": 0.8,
        "first_seen": "2023-11-14T22:13:20Z",
        "last_seen": "2023-11-14T22:13:20Z",
        "event_ids": [],
        "summary": "<script>alert(1)</script>",
    })

    html = render_dashboard_html(store)

    assert "SIEM léger" in html
    assert "10.0.0.1" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "lecture seule" in html


# --------------------------------------------------------------------------- #
# ATT&CK column, mitigation panel and the authenticated status API            #
# --------------------------------------------------------------------------- #
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from gnn_sdn_apt.dashboard import _is_loopback, create_handler, load_mitigation_view

TOKEN = "t" * 24


def _incident(store, incident_id="inc-1", attack=None):
    store.upsert_incident({
        "incident_id": incident_id, "rule_id": "SDN-C2-BEACON-001", "host": "10.0.0.3",
        "status": "open", "severity": "high", "confidence": 0.8,
        "first_seen": "2027-01-01T00:00:00.000Z", "last_seen": "2027-01-01T00:01:00.000Z",
        "event_ids": [], "summary": "beacon", "attack": attack,
    })


@pytest.fixture()
def server(tmp_path):
    database = tmp_path / "siem.db"
    store = SQLiteSiemStore(database)
    _incident(store, attack={"tactic": "Command and Control", "tactic_id": "TA0011",
                             "technique": "Application Layer Protocol", "technique_id": "T1071"})
    events = tmp_path / "mitigation.jsonl"
    events.write_text(
        json.dumps({"source_ip": "10.0.0.3", "decision_action_latency_seconds": 0.25}) + "\n")

    def start(write_token=None):
        httpd = ThreadingHTTPServer(
            ("127.0.0.1", 0), create_handler(str(database), str(events), write_token=write_token))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        started.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    started = []
    yield start, store
    for httpd in started:
        httpd.shutdown()
        httpd.server_close()


def _request(url, method="GET", body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def _post(base, body, *, token=TOKEN, content_type="application/json", incident="inc-1"):
    headers = {"Content-Type": content_type}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return _request(f"{base}/api/incidents/{incident}/status", "POST", body, headers)


def test_html_shows_attack_tag_and_mitigation_latencies(tmp_path):
    store = SQLiteSiemStore(tmp_path / "siem.db")
    _incident(store, attack={"tactic": "Command and Control", "tactic_id": "TA0011",
                             "technique_id": "T1071"})
    mitigation = {"summary": {"events": 1, "unique_sources": 1,
                              "mean_decision_action_latency_seconds": 0.25,
                              "max_decision_action_latency_seconds": 0.25},
                  "recent": [{"source_ip": "10.0.0.3", "decision_action_latency_seconds": 0.25}]}
    page = render_dashboard_html(store, mitigation=mitigation)
    assert "T1071 Command and Control" in page
    assert "0.250 s" in page
    assert "Aucun journal de mitigation" in render_dashboard_html(store)


def test_mitigation_view_handles_missing_and_corrupt_logs(tmp_path):
    assert load_mitigation_view(tmp_path / "none.jsonl") is None
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json\n")
    assert load_mitigation_view(bad) is None


def test_api_mitigation_and_incident_attack_are_exposed(server):
    start, _ = server
    base = start()
    status, payload = _request(f"{base}/api/mitigation")
    assert status == 200 and payload["summary"]["events"] == 1
    _, incidents = _request(f"{base}/api/incidents")
    assert incidents[0]["attack"]["technique_id"] == "T1071"


def test_posts_are_rejected_when_no_token_is_configured(server):
    start, store = server
    status, payload = _post(start(), {"status": "investigating"})
    assert status == 405 and payload["error"] == "read_only"
    assert store.list_incidents()[0]["status"] == "open"


@pytest.mark.parametrize("token", [None, "wrong" * 6, ""])
def test_status_api_requires_the_exact_bearer_token(server, token):
    start, store = server
    status, _ = _post(start(TOKEN), {"status": "investigating"}, token=token)
    assert status == 401
    assert store.list_incidents()[0]["status"] == "open"


def test_status_api_transitions_and_audits(server):
    start, store = server
    base = start(TOKEN)
    status, updated = _post(base, {"status": "investigating", "note": "triage"})
    assert status == 200 and updated["status"] == "investigating"
    history = store.list_incident_history("inc-1")
    assert history[-1]["changed_by"] == "dashboard-api" and history[-1]["note"] == "triage"
    assert _post(base, {"status": "closed"})[0] == 200
    status, payload = _post(base, {"status": "open"})  # closed is terminal
    assert status == 409 and payload["error"] == "transition_rejected"


def test_status_api_validates_input(server):
    start, _ = server
    base = start(TOKEN)
    assert _post(base, {"status": "investigating"}, content_type="text/plain")[0] == 415
    assert _post(base, {"nope": 1})[0] == 400
    assert _post(base, {"status": "bogus"})[0] == 409
    assert _post(base, {"status": "closed"}, incident="missing")[0] == 404
    assert _post(base, {"status": "x", "pad": "a" * 5000})[0] == 413


def test_weak_token_and_remote_hosts_are_refused():
    with pytest.raises(ValueError):
        create_handler("db", write_token="short")
    assert _is_loopback("127.0.0.1") and _is_loopback("::1") and _is_loopback("localhost")
    assert not _is_loopback("0.0.0.0") and not _is_loopback("192.168.1.5")
