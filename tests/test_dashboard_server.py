import json
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from gnn_sdn_apt import dashboard_ui
from gnn_sdn_apt.dashboard import create_handler
from gnn_sdn_apt.demo_data import generate_apt_capture
from gnn_sdn_apt.siem import SQLiteSiemStore
from gnn_sdn_apt.siem_stream import ingest_ryu_csv_incremental

TOKEN = "t" * 24


@pytest.fixture(scope="module")
def dataset(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("dash")
    generate_apt_capture(tmp_path / "raw.csv", tmp_path / "labels.csv")
    database = tmp_path / "siem.db"
    ingest_ryu_csv_incremental(tmp_path / "raw.csv", database,
                               apt_rules={"enabled": True, "history_window_seconds": 3600})
    (tmp_path / "alerts.jsonl").write_text(json.dumps(
        {"source_ip": "10.0.0.3", "score": 0.97, "timestamp": 1_800_000_100, "model": "baseline"}) + "\n")
    (tmp_path / "mit.jsonl").write_text(
        json.dumps({"source_ip": "10.0.0.3", "decision_action_latency_seconds": 0.2}) + "\n")
    return tmp_path


@pytest.fixture()
def lab(dataset):
    tmp_path, database = dataset, dataset / "siem.db"
    servers = []

    def start(*, token=None, alerts=True):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(
            str(database), str(tmp_path / "mit.jsonl"), write_token=token,
            alerts_path=str(tmp_path / "alerts.jsonl") if alerts else None))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start, SQLiteSiemStore(database), tmp_path
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def get(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(), error.headers


def get_json(url):
    status, body, headers = get(url)
    return status, json.loads(body), headers


def test_root_serves_the_app_shell_with_a_strict_csp(lab):
    start, _, _ = lab
    status, body, headers = get(start() + "/")
    page = body.decode()
    assert status == 200 and headers["Content-Type"].startswith("text/html")
    assert '<script src="/static/app.js"' in page and "/static/app.css" in page
    assert "<script>" not in page and "onclick=" not in page and "style=" not in page.split("<body>")[1]
    policy = headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "script-src 'self'" in policy
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
    assert "frame-ancestors 'none'" in policy and "connect-src 'self'" in policy


def test_static_assets_have_the_right_types_and_no_path_traversal(lab):
    start, _, _ = lab
    base = start()
    status, body, headers = get(base + "/static/app.js")
    assert status == 200 and headers["Content-Type"].startswith("text/javascript")
    assert body.decode() == dashboard_ui.APP_JS
    assert get(base + "/static/app.css")[2]["Content-Type"].startswith("text/css")
    for path in ("/static/../siem.db", "/static/app.js.map", "/static/%2e%2e/secret", "/nope", "/api/nope"):
        assert get(base + path)[0] == 404


@pytest.mark.parametrize("path", ["/", "/lite", "/api/health", "/api/overview", "/api/incidents"])
def test_every_response_carries_the_hardening_headers(lab, path):
    start, _, _ = lab
    headers = get(start() + path)[2]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "Access-Control-Allow-Origin" not in headers  # no cross-origin reads


def test_health_reports_capabilities(lab):
    start, _, _ = lab
    _, health, _ = get_json(start() + "/api/health")
    assert health["status"] == "ok" and health["write_enabled"] is False
    assert health["events_total"] > 100 and health["incidents_active"] >= 5
    assert health["alerts_available"] and health["mitigation_available"]
    assert get_json(start(token=TOKEN, alerts=False) + "/api/health")[1]["write_enabled"] is True
    assert get_json(start(alerts=False) + "/api/health")[1]["alerts_available"] is False


def test_overview_and_timeline_endpoints(lab):
    start, _, _ = lab
    base = start()
    status, data, _ = get_json(base + "/api/overview?window=0")
    assert status == 200 and data["kpis"]["incidents_active"] >= 5 and data["kpis"]["mitigations"] == 1
    assert data["kpis"]["model_alerts_in_window"] >= 0 and data["timeline"]["events"]
    assert get_json(base + "/api/overview?window=garbage")[0] == 200  # falls back to the default
    assert get_json(base + "/api/timeline?window=0&bucket=60")[1]["bucket_seconds"] == 60
    assert get_json(base + "/api/timeline?bucket=abc")[0] == 400
    assert get_json(base + "/api/timeline?bucket=99999999")[0] == 400


def test_incident_list_filters_pagination_and_total_header(lab):
    start, _store, _ = lab
    base = start()
    status, rows, headers = get_json(base + "/api/incidents?limit=2&offset=0&sort=severity&order=desc")
    total = int(headers["X-Total-Count"])
    assert status == 200 and isinstance(rows, list) and len(rows) == 2 and total >= 5
    assert rows[0]["severity"] == "critical"
    assert get_json(base + f"/api/incidents?limit=2&offset={total}")[1] == []
    assert int(get_json(base + "/api/incidents?severity=high")[2]["X-Total-Count"]) >= 3
    assert all(r["host"] == "10.0.0.6" for r in get_json(base + "/api/incidents?host=10.0.0.6")[1])
    assert get_json(base + "/api/incidents?attack=T1046")[1]
    assert get_json(base + "/api/incidents?rule=SDN-C2-BEACON-001")[1][0]["attack"]["technique_id"] == "T1071"
    assert len(get_json(base + "/api/incidents?limit=99999")[1]) <= 200


@pytest.mark.parametrize("query", [
    "status=bogus", "severity=urgent", "sort=summary", "order=sideways", "offset=-1", "offset=abc",
    "host=not%20an%20ip!", "rule=a%20b", "attack=T99", "format=xml", "q=" + "x" * 200,
])
def test_invalid_parameters_are_rejected_with_400(lab, query):
    start, _, _ = lab
    status, body, _ = get_json(start() + "/api/incidents?" + query)
    assert status == 400 and body["error"] == "bad_request"


def test_a_non_numeric_or_huge_limit_is_clamped_not_fatal(lab):
    start, _, _ = lab
    base = start()
    assert len(get_json(base + "/api/incidents?limit=abc")[1]) <= 50  # falls back to the default page size
    assert len(get_json(base + "/api/incidents?limit=0")[1]) == 1       # clamped to the minimum
    assert len(get_json(base + "/api/events?limit=10000000")[1]) <= 200


def test_sql_injection_attempts_are_inert(lab):
    start, store, _ = lab
    base = start()
    before = store.query_incidents()[1]
    for payload in ("'%20OR%201=1%20--", "%25", "_", "%27%3B%20DROP%20TABLE%20incidents%3B--", "%5C"):
        status, rows, headers = get_json(base + "/api/incidents?q=" + payload)
        assert status == 200 and int(headers["X-Total-Count"]) == len(rows) <= before
        assert get_json(base + "/api/events?q=" + payload)[0] == 200
    assert store.query_incidents()[1] == before, "table must be intact"
    assert get_json(base + "/api/incidents?q=%27%20OR%201=1%20--")[2]["X-Total-Count"] == "0"


def test_csv_export_is_safe_and_downloadable(lab):
    start, store, _ = lab
    store.upsert_incident({
        "incident_id": "csv-1", "rule_id": "SDN-T-1", "host": "10.0.0.77", "status": "open",
        "severity": "low", "confidence": 0.5, "first_seen": "2027-02-01T00:00:00.000Z",
        "last_seen": "2027-02-01T00:00:01.000Z", "event_ids": [], "summary": "=HYPERLINK(\"http://evil\")"})
    status, body, headers = get(start() + "/api/incidents?format=csv&q=HYPERLINK")
    text = body.decode()
    assert status == 200 and headers["Content-Type"].startswith("text/csv")
    assert 'attachment; filename="incidents.csv"' == headers["Content-Disposition"]
    assert text.splitlines()[0].startswith("incident_id,status,severity")
    assert "'=HYPERLINK" in text and ",=HYPERLINK" not in text and '"=HYPERLINK' not in text


def test_incident_detail_history_and_unknown_ids(lab):
    start, store, _ = lab
    base = start()
    chain = next(i for i in store.list_incidents() if i["rule_id"] == "SDN-APT-CHAIN-001")
    status, detail, _ = get_json(base + f"/api/incidents/{chain['incident_id']}")
    assert status == 200 and detail["incident"]["evidence"]["tactics"] and detail["events"]
    assert get_json(base + f"/api/incidents/{chain['incident_id']}/history")[0] == 200
    for bad in ("does-not-exist", "../../etc/passwd", "%2e%2e%2fsiem.db", "a" * 200, "x;y"):
        assert get(base + "/api/incidents/" + bad)[0] == 404


def test_events_hosts_graph_attack_alerts_and_mitigation_endpoints(lab):
    start, _, _ = lab
    base = start()
    rows, headers = get_json(base + "/api/events?host=10.0.0.9&limit=5")[1:]
    assert 0 < len(rows) <= 5 and int(headers["X-Total-Count"]) > 5
    assert all("10.0.0.9" in (r["src_ip"], r["dst_ip"]) for r in rows)
    assert get_json(base + "/api/events?host=zzz")[0] == 400
    assert get_json(base + "/api/hosts?window=0")[1]["hosts"][0]["risk"] > 0
    graph = get_json(base + "/api/graph?window=0")[1]
    assert graph["nodes"] and graph["edges"]
    assert len(get_json(base + "/api/attack")[1]["tactics"]) == 14
    alerts = get_json(base + "/api/alerts")[1]
    assert alerts["available"] and alerts["alerts"][0]["source_ip"] == "10.0.0.3"
    assert get_json(base + "/api/mitigation")[1]["summary"]["events"] == 1
    assert get_json(start(alerts=False) + "/api/alerts")[1]["available"] is False


def test_legacy_pages_and_post_policy_are_unchanged(lab):
    start, _, _ = lab
    base = start()
    status, body, headers = get(base + "/lite")
    assert status == 200 and "lecture seule" in body.decode() and "unsafe-inline" in headers["Content-Security-Policy"]
    request = urllib.request.Request(base + "/api/incidents/x/status", data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=10)
    assert error.value.code == 405


def test_ui_javascript_is_syntactically_valid(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = tmp_path / "app.js"
    script.write_text(dashboard_ui.APP_JS)
    result = subprocess.run([node, "--check", str(script)], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_ui_never_writes_untrusted_text_as_html():
    js = dashboard_ui.APP_JS
    for forbidden in (".innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert forbidden not in js, forbidden
    assert "localStorage" not in js and "sessionStorage" not in js, "the token must stay in memory"
