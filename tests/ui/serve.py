"""Start the real dashboard on a synthetic lab database (APT campaign + hostile content).

Usage: python3 serve.py PORT [WRITE_TOKEN]. Used by ui.test.js; type 'add' on stdin to insert an incident."""
import json
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from gnn_sdn_apt.dashboard import create_handler
from gnn_sdn_apt.demo_data import generate_apt_capture
from gnn_sdn_apt.siem import SQLiteSiemStore
from gnn_sdn_apt.siem_stream import ingest_ryu_csv_incremental

port, token = int(sys.argv[1]), (sys.argv[2] if len(sys.argv) > 2 else None)
d = Path(tempfile.mkdtemp())
generate_apt_capture(d / "raw.csv", d / "labels.csv")
ingest_ryu_csv_incremental(d / "raw.csv", d / "siem.db", apt_rules={"enabled": True, "history_window_seconds": 3600})
store = SQLiteSiemStore(d / "siem.db")
# hostile content that must be rendered as inert text
evil = "<img src=x onerror=\"window.__pwned=1\"><script>window.__pwned=1</script>"
store.upsert_incident({"incident_id": "evil-1", "rule_id": "SDN-EVIL-001", "host": "10.0.0.66", "status": "open",
    "severity": "low", "confidence": 0.5, "first_seen": "2027-01-15T08:00:00.000Z", "last_seen": "2027-01-15T08:01:00.000Z",
    "event_ids": [], "summary": evil, "evidence": {"payload": evil, "list": [evil]}, "related_hosts": [evil],
    "attack": {"tactic": evil, "tactic_id": "TA0007", "technique_id": "T1046", "technique": evil}})
(d / "alerts.jsonl").write_text("\n".join(json.dumps(a) for a in [
    {"source_ip": "10.0.0.3", "score": 0.99, "timestamp": 1_800_000_100, "model": "baseline", "threshold": 0.9, "action": "alert"},
    {"source_ip": "10.0.0.5", "score": 0.93, "timestamp": 1_800_000_300, "model": "gcn", "threshold": 0.9, "action": "alert"}]))
(d / "mit.jsonl").write_text(json.dumps({"source_ip": "10.0.0.3", "decision_action_latency_seconds": 0.21, "applied_at": "2027-01-01T00:00:00Z"}) + "\n")
srv = ThreadingHTTPServer(("127.0.0.1", port), create_handler(str(d / "siem.db"), str(d / "mit.jsonl"), write_token=token, alerts_path=str(d / "alerts.jsonl")))
threading.Thread(target=srv.serve_forever, daemon=True).start()
print("READY", d, flush=True)
for line in sys.stdin:   # stay alive until stdin closes; 'add' inserts a new incident
    if line.strip() == "add":
        store.upsert_incident({"incident_id": "live-1", "rule_id": "SDN-LIVE-001", "host": "10.0.0.7", "status": "open", "severity": "critical",
            "confidence": 0.9, "first_seen": "2027-01-15T09:00:00.000Z", "last_seen": "2027-01-15T09:01:00.000Z", "event_ids": [], "summary": "arrivé en direct"})
        print("ADDED", flush=True)
