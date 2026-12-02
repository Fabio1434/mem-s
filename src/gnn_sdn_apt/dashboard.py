"""Read-only local dashboard for the lightweight SIEM (standard library only)."""
from __future__ import annotations

import argparse
import hmac
import html
import ipaddress
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .config import load_config
from .evaluation import summarize_mitigation_events
from .siem import SQLiteSiemStore


def _limit(query: str, default: int = 50) -> int:
    try:
        value = int(parse_qs(query).get("limit", [str(default)])[0])
    except (TypeError, ValueError):
        return default
    return max(1, min(value, 200))


TOKEN_ENV = "GNN_SDN_DASHBOARD_TOKEN"
MIN_TOKEN_LENGTH = 16
MAX_BODY_BYTES = 4096
LOOPBACK_NAMES = {"localhost"}


def _is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_mitigation_view(path: str | Path | None, *, limit: int = 20) -> dict[str, Any] | None:
    """Summarise Ryu mitigation events and return the latest ones; None if no log exists."""
    if not path or not Path(path).exists():
        return None
    try:
        summary = summarize_mitigation_events(path)
    except (ValueError, OSError):
        return None
    recent: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                try:
                    recent.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return {"summary": summary, "recent": recent[-limit:][::-1]}


def _attack_label(item: dict[str, Any]) -> str:
    attack = item.get("attack") or {}
    ident = attack.get("technique_id") or attack.get("tactic_id") or ""
    name = attack.get("tactic") or ""
    return f"{ident} {name}".strip()


def _seconds(value: Any) -> str:
    return "n/a" if value is None else f"{float(value):.3f} s"


def render_dashboard_html(
    store: SQLiteSiemStore,
    *,
    limit: int = 50,
    mitigation: dict[str, Any] | None = None,
) -> str:
    """Render escaped, read-only incident, mitigation and event tables."""
    incidents = store.list_incidents()[:limit]
    events = store.list_events(limit=limit)
    incident_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item['status']))}</td>"
        f"<td>{html.escape(str(item['severity']))}</td>"
        f"<td>{html.escape(str(item['host']))}</td>"
        f"<td>{html.escape(str(item['rule_id']))}</td>"
        f"<td>{html.escape(_attack_label(item))}</td>"
        f"<td>{float(item['confidence']):.3f}</td>"
        f"<td>{html.escape(str(item['summary']))}</td>"
        f"<td>{html.escape(str(item['last_seen']))}</td>"
        "</tr>"
        for item in incidents
    ) or '<tr><td colspan="8">Aucun incident enregistré</td></tr>'
    event_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('timestamp', '')))}</td>"
        f"<td>{html.escape(str(item.get('src_ip') or ''))}</td>"
        f"<td>{html.escape(str(item.get('dst_ip') or ''))}</td>"
        f"<td>{html.escape(str(item.get('event_type') or ''))}</td>"
        f"<td>{html.escape(str(item.get('source_component') or ''))}</td>"
        "</tr>"
        for item in events
    ) or '<tr><td colspan="5">Aucun événement enregistré</td></tr>'
    if mitigation is None:
        mitigation_html = (
            "<p class=\"note\">Aucun journal de mitigation : la mitigation est désactivée "
            "par défaut ou n'a pas encore été exercée.</p>"
        )
    else:
        info = mitigation["summary"]
        rows = "".join(
            "<tr>"
            f"<td>{html.escape(str(e.get('source_ip', '')))}</td>"
            f"<td>{html.escape(_seconds(e.get('decision_action_latency_seconds')))}</td>"
            f"<td>{html.escape(str(e.get('applied_at', e.get('timestamp', ''))))}</td>"
            "</tr>"
            for e in mitigation["recent"]
        ) or '<tr><td colspan="3">Aucun événement</td></tr>'
        mitigation_html = (
            f"<p>{int(info['events'])} événement(s) · {int(info['unique_sources'])} source(s) · "
            f"latence décision→action moyenne {html.escape(_seconds(info['mean_decision_action_latency_seconds']))}"
            f" · max {html.escape(_seconds(info['max_decision_action_latency_seconds']))}</p>"
            "<table><thead><tr><th>Source bloquée</th><th>Latence décision→action</th>"
            f"<th>Appliqué</th></tr></thead><tbody>{rows}</tbody></table>"
        )
    return f"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="15">
<title>GNN-SDN-APT — SIEM léger</title>
<style>
body{{font:15px system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;background:#f6f7f9;color:#17202a}}
h1,h2{{color:#17202a}}.note{{color:#52606d}}section{{background:white;padding:1rem;margin:1rem 0;border-radius:10px;overflow:auto}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{text-align:left;padding:.6rem;border-bottom:1px solid #e5e7eb}}
th{{background:#f0f2f5}}code{{background:#eef;padding:.15rem .3rem;border-radius:4px}}
</style></head><body>
<h1>SIEM léger — supervision SDN</h1>
<p class="note">Vue locale en lecture seule · actualisation toutes les 15 secondes · aucun contrôle de mitigation depuis cette interface.</p>
<section><h2>Incidents ({len(incidents)})</h2>
<table><thead><tr><th>Statut</th><th>Gravité</th><th>Hôte</th><th>Règle</th><th>ATT&amp;CK</th><th>Confiance</th><th>Résumé</th><th>Dernière observation</th></tr></thead>
<tbody>{incident_rows}</tbody></table></section>
<section><h2>Mitigation SDN</h2>{mitigation_html}</section>
<section><h2>Événements récents ({len(events)})</h2>
<table><thead><tr><th>Horodatage</th><th>Source</th><th>Destination</th><th>Type</th><th>Composant</th></tr></thead>
<tbody>{event_rows}</tbody></table></section>
<p class="note">API en lecture seule : <code>/api/incidents</code> · <code>/api/events</code> · <code>/api/mitigation</code></p>
</body></html>"""


def create_handler(
    database_path: str,
    mitigation_path: str | None = None,
    *,
    write_token: str | None = None,
):
    """Build the request handler.

    Incident status changes (POST /api/incidents/<id>/status) are available only
    when ``write_token`` is set; otherwise every POST is rejected as read-only.
    """
    if write_token is not None and len(write_token) < MIN_TOKEN_LENGTH:
        raise ValueError(f"write token must be at least {MIN_TOKEN_LENGTH} characters")

    class DashboardHandler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            store = SQLiteSiemStore(database_path)
            limit = _limit(parsed.query)
            if parsed.path == "/":
                view = load_mitigation_view(mitigation_path)
                body = render_dashboard_html(store, limit=limit, mitigation=view).encode("utf-8")
                self._send(200, body, "text/html; charset=utf-8")
            elif parsed.path == "/api/incidents":
                body = json.dumps(store.list_incidents()[:limit], ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif parsed.path == "/api/events":
                body = json.dumps(store.list_events(limit=limit), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif parsed.path == "/api/mitigation":
                view = load_mitigation_view(mitigation_path, limit=limit)
                body = json.dumps(view or {"summary": None, "recent": []}, ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            elif parsed.path.startswith("/api/incidents/") and parsed.path.endswith("/history"):
                incident_id = unquote(parsed.path[len("/api/incidents/"):-len("/history")].strip("/"))
                body = json.dumps(
                    store.list_incident_history(incident_id), ensure_ascii=False
                ).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            else:
                self._send(404, b'{"error":"not_found"}', "application/json; charset=utf-8")

        def _json(self, status: int, payload: dict[str, Any]) -> None:
            self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")

        def do_POST(self):
            parsed = urlparse(self.path)
            prefix, suffix = "/api/incidents/", "/status"
            if write_token is None:
                return self._json(405, {"error": "read_only"})
            if not (parsed.path.startswith(prefix) and parsed.path.endswith(suffix)):
                return self._json(404, {"error": "not_found"})
            supplied = self.headers.get("Authorization", "")
            expected = f"Bearer {write_token}"
            if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                return self._json(401, {"error": "unauthorized"})
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                return self._json(415, {"error": "json_required"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._json(400, {"error": "bad_length"})
            if not 0 < length <= MAX_BODY_BYTES:
                return self._json(413 if length > MAX_BODY_BYTES else 400, {"error": "bad_body_size"})
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                new_status, note = str(body["status"]), str(body.get("note", ""))[:500]
            except (ValueError, KeyError, TypeError):
                return self._json(400, {"error": "invalid_body"})
            incident_id = unquote(parsed.path[len(prefix):-len(suffix)].strip("/"))
            try:
                updated = SQLiteSiemStore(database_path).transition_incident(
                    incident_id, new_status, changed_by="dashboard-api", note=note)
            except KeyError:
                return self._json(404, {"error": "incident_not_found"})
            except ValueError as exc:
                return self._json(409, {"error": "transition_rejected", "detail": str(exc)})
            self._json(200, updated)

        def log_message(self, format, *args):
            # Keep routine polling quiet; the server remains local by default.
            return

    return DashboardHandler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config/config.yaml")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--enable-status-api", action="store_true",
        help=f"allow authenticated incident status changes; requires {TOKEN_ENV} "
             f"(>= {MIN_TOKEN_LENGTH} chars) and a loopback --host",
    )
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    config = load_config(args.config)
    database_path = config["paths"].get("siem_db", "data/siem/siem.db")
    write_token = None
    if args.enable_status_api:
        write_token = os.environ.get(TOKEN_ENV, "")
        if len(write_token) < MIN_TOKEN_LENGTH:
            parser.error(f"--enable-status-api requires {TOKEN_ENV} with >= {MIN_TOKEN_LENGTH} characters")
        if not _is_loopback(args.host):
            parser.error("--enable-status-api is only allowed on a loopback --host (no TLS here)")
    mitigation_path = config["paths"].get("mitigation_events")
    server = ThreadingHTTPServer(
        (args.host, args.port), create_handler(database_path, mitigation_path, write_token=write_token))
    mode = "status API enabled" if write_token else "read-only"
    print(f"SIEM dashboard ({mode}): http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
