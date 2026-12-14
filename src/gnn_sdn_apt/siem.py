"""Lightweight SIEM primitives for the isolated SDN research lab.

This module is intentionally independent from Ryu/Mininet so ingestion,
normalization, correlation and incident persistence can be tested offline.
It does not execute network mitigation.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, ClassVar

from .attack_mapping import attack_for_rule


def _utc_timestamp(value: Any = None) -> str:
    """Return an ISO-8601 UTC timestamp; accept epoch seconds or ISO strings."""
    if value is None or value == "":
        dt = datetime.now(timezone.utc)
    elif isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    else:
        raw = str(value).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def normalize_event(raw: Mapping[str, Any], *, source_component: str = "unknown") -> dict[str, Any]:
    """Normalize a raw observation into the project's canonical SIEM event."""
    if not isinstance(raw, Mapping):
        raise TypeError("raw event must be a mapping")
    event = {
        "event_id": str(raw.get("event_id") or uuid.uuid4()),
        "timestamp": _utc_timestamp(raw.get("timestamp")),
        "source_component": str(raw.get("source_component") or source_component),
        "event_type": str(raw.get("event_type") or "flow_observation"),
        "src_ip": raw.get("src_ip") or raw.get("ip_src"),
        "dst_ip": raw.get("dst_ip") or raw.get("ip_dst"),
        "src_port": raw.get("src_port"),
        "dst_port": raw.get("dst_port"),
        "protocol": raw.get("protocol", raw.get("ip_proto")),
        "datapath_id": raw.get("datapath_id"),
        "host": raw.get("host") or raw.get("src_ip") or raw.get("ip_src"),
        "label": raw.get("label", -1),
        "payload": dict(raw.get("payload") or {}),
    }
    # Keep additional source fields without overwriting canonical keys.
    reserved = set(event)
    event["payload"].update({k: v for k, v in raw.items() if k not in reserved and k != "payload"})
    return event


class JsonlEventStore:
    """Append-only JSONL event store; each event is one UTF-8 JSON record."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, event: Mapping[str, Any]) -> None:
        normalized = normalize_event(event)
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(normalized, ensure_ascii=False, sort_keys=True) + "\n")

    def read(self) -> Iterable[dict[str, Any]]:
        if not self.path.exists():
            return []
        def records():
            with self.path.open("r", encoding="utf-8") as stream:
                for line_number, line in enumerate(stream, 1):
                    if not line.strip():
                        continue
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"invalid JSONL at line {line_number}") from exc
                    yield item
        return records()


class SQLiteSiemStore:
    """Small SQLite backend for events and incident lifecycle."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_component TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    label INTEGER NOT NULL DEFAULT -1,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_src_time ON events(src_ip, timestamp);
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    host TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    event_ids_json TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    attack_json TEXT NOT NULL DEFAULT '',
                    evidence_json TEXT NOT NULL DEFAULT '',
                    related_json TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
                CREATE TABLE IF NOT EXISTS incident_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    changed_at TEXT NOT NULL,
                    old_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    changed_by TEXT NOT NULL,
                    note TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incident_history_id ON incident_history(incident_id, history_id);
            """)
            # Forward-compatible migration for databases created before ATT&CK tagging.
            columns = {row[1] for row in db.execute("PRAGMA table_info(incidents)")}
            for column in ("attack_json", "evidence_json", "related_json"):
                if column not in columns:
                    db.execute(f"ALTER TABLE incidents ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")

    def _connect(self):
        # A longer busy timeout prevents transient reader/writer collisions from
        # failing immediately while a bounded ingestion batch is committing.
        db = sqlite3.connect(self.path, timeout=30.0)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout = 30000")
        return db

    def add_events(
        self,
        raw_events: Iterable[Mapping[str, Any]],
        *,
        batch_size: int = 10000,
    ) -> int:
        """Insert many events with one connection and bounded transactions.

        Replayed CSV rows remain safe because event_id is a primary key and
        INSERT OR IGNORE preserves the existing idempotent ingestion contract.
        Returns the number of newly inserted rows.
        """
        if batch_size < 1:
            raise ValueError("batch_size must be positive")

        insert_sql = """INSERT OR IGNORE INTO events
            (event_id,timestamp,source_component,event_type,src_ip,dst_ip,label,payload_json)
            VALUES (?,?,?,?,?,?,?,?)"""
        connection = self._connect()
        inserted = 0
        batch: list[tuple[Any, ...]] = []

        def flush() -> None:
            nonlocal inserted
            if not batch:
                return
            before = connection.total_changes
            connection.executemany(insert_sql, batch)
            connection.commit()
            inserted += connection.total_changes - before
            batch.clear()

        try:
            for raw in raw_events:
                event = normalize_event(raw)
                batch.append((
                    event["event_id"],
                    event["timestamp"],
                    event["source_component"],
                    event["event_type"],
                    event["src_ip"],
                    event["dst_ip"],
                    int(event["label"] if event["label"] is not None else -1),
                    json.dumps(event, ensure_ascii=False, sort_keys=True),
                ))
                if len(batch) >= batch_size:
                    flush()
            flush()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
        return inserted

    def add_event(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        event = normalize_event(raw)
        with self._connect() as db:
            db.execute(
                """INSERT OR IGNORE INTO events
                (event_id,timestamp,source_component,event_type,src_ip,dst_ip,label,payload_json)
                VALUES (?,?,?,?,?,?,?,?)""",
                (event["event_id"], event["timestamp"], event["source_component"],
                 event["event_type"], event["src_ip"], event["dst_ip"],
                 int(event["label"] if event["label"] is not None else -1),
                 json.dumps(event, ensure_ascii=False, sort_keys=True)),
            )
        return event

    def list_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit must be positive")
        with self._connect() as db:
            rows = db.execute(
                "SELECT payload_json FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def list_events_since(self, since_epoch: float, *, limit: int = 50000) -> list[dict[str, Any]]:
        """Return events at or after ``since_epoch`` in chronological order."""
        if limit < 1:
            raise ValueError("limit must be positive")
        since = _utc_timestamp(float(since_epoch))
        with self._connect() as db:
            rows = db.execute(
                "SELECT payload_json FROM events WHERE timestamp >= ? ORDER BY timestamp ASC LIMIT ?",
                (since, limit),
            ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def upsert_findings(self, findings: Iterable[Mapping[str, Any]]) -> int:
        """Persist correlation findings, keeping the analyst-set status of known incidents."""
        previous = {item["incident_id"]: item for item in self.list_incidents()}
        count = 0
        for finding in findings:
            record = dict(finding)
            existing = previous.get(record["incident_id"])
            if existing:
                record["status"] = existing["status"]
            self.upsert_incident(record)
            count += 1
        return count

    def upsert_incident(self, incident: Mapping[str, Any]) -> dict[str, Any]:
        required = ("incident_id", "rule_id", "host", "status", "severity",
                    "confidence", "first_seen", "last_seen", "summary")
        missing = [key for key in required if key not in incident]
        if missing:
            raise ValueError("missing incident fields: " + ", ".join(missing))
        record = dict(incident)
        record.setdefault("event_ids", [])
        attack = record.get("attack")
        attack_json = json.dumps(attack, ensure_ascii=False, sort_keys=True) if attack else ""
        evidence = record.get("evidence")
        evidence_json = json.dumps(evidence, ensure_ascii=False, sort_keys=True) if evidence else ""
        related = record.get("related_hosts")
        related_json = json.dumps(sorted(set(map(str, related)))) if related else ""
        with self._connect() as db:
            db.execute(
                """INSERT INTO incidents
                (incident_id,rule_id,host,status,severity,confidence,first_seen,last_seen,
                 event_ids_json,summary,attack_json,evidence_json,related_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(incident_id) DO UPDATE SET
                  status=excluded.status, severity=excluded.severity,
                  confidence=excluded.confidence, last_seen=excluded.last_seen,
                  event_ids_json=excluded.event_ids_json, summary=excluded.summary,
                  attack_json=excluded.attack_json, evidence_json=excluded.evidence_json,
                  related_json=excluded.related_json""",
                (record["incident_id"], record["rule_id"], record["host"], record["status"],
                 record["severity"], float(record["confidence"]), record["first_seen"],
                 record["last_seen"], json.dumps(record["event_ids"]), record["summary"],
                 attack_json, evidence_json, related_json),
            )
        return record

    def list_incidents(self, *, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as db:
            if status:
                rows = db.execute("SELECT * FROM incidents WHERE status=? ORDER BY last_seen DESC",
                                  (status,)).fetchall()
            else:
                rows = db.execute("SELECT * FROM incidents ORDER BY last_seen DESC").fetchall()
        return [self._incident_row(row) for row in rows]


    # ------------------------------------------------------------------ #
    # Read-only query helpers for the dashboard (parameterised, whitelisted) #
    # ------------------------------------------------------------------ #
    _SORT_SQL: ClassVar[dict[str, str]] = {
        "last_seen": "last_seen", "first_seen": "first_seen", "confidence": "confidence",
        "host": "host", "status": "status",
        "severity": ("CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                     "WHEN 'medium' THEN 2 ELSE 1 END"),
    }

    @staticmethod
    def _like(text: str) -> str:
        escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    def query_incidents(
        self, *, status: str | None = None, severity: str | None = None,
        host: str | None = None, rule_id: str | None = None, attack: str | None = None,
        text: str | None = None, since: str | None = None, sort: str = "last_seen",
        order: str = "desc", limit: int = 50, offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Filtered, sorted, paginated incidents plus the total number of matches."""
        if sort not in self._SORT_SQL:
            raise ValueError(f"unsupported sort field: {sort}")
        if order not in ("asc", "desc"):
            raise ValueError("order must be asc or desc")
        if limit < 1 or offset < 0:
            raise ValueError("limit must be positive and offset non-negative")
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (("status", status), ("severity", severity),
                              ("host", host), ("rule_id", rule_id)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if attack:
            clauses.append("attack_json LIKE ? ESCAPE '\\'")
            params.append(self._like(attack))
        if text:
            clauses.append("(host LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' "
                           "OR rule_id LIKE ? ESCAPE '\\')")
            params.extend([self._like(text)] * 3)
        if since:
            clauses.append("last_seen >= ?")
            params.append(since)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        order_sql = f"{self._SORT_SQL[sort]} {order.upper()}, last_seen DESC, incident_id"
        with self._connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM incidents{where}", params).fetchone()[0]
            rows = db.execute(
                f"SELECT * FROM incidents{where} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._incident_row(row) for row in rows], int(total)

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        return self._incident_row(row) if row else None

    def query_events(
        self, *, since: str | None = None, host: str | None = None, text: str | None = None,
        limit: int = 100, offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Newest-first events with optional time, host and free-text filters."""
        if limit < 1 or offset < 0:
            raise ValueError("limit must be positive and offset non-negative")
        clauses: list[str] = []
        params: list[Any] = []
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        if host:
            clauses.append("(src_ip = ? OR dst_ip = ?)")
            params.extend([host, host])
        if text:
            clauses.append("payload_json LIKE ? ESCAPE '\\'")
            params.append(self._like(text))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._connect() as db:
            total = db.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]
            rows = db.execute(
                f"SELECT payload_json FROM events{where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows], int(total)

    def events_by_ids(self, event_ids: Iterable[str], *, limit: int = 200) -> list[dict[str, Any]]:
        """Events for the given ids (chronological), capped at ``limit``."""
        ids = list(dict.fromkeys(map(str, event_ids)))[:limit]
        found: list[dict[str, Any]] = []
        with self._connect() as db:
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                marks = ",".join("?" * len(chunk))
                found.extend(
                    json.loads(row["payload_json"]) for row in db.execute(
                        f"SELECT payload_json FROM events WHERE event_id IN ({marks})", chunk))
        return sorted(found, key=lambda e: e.get("timestamp", ""))

    def event_stats(self) -> dict[str, Any]:
        with self._connect() as db:
            row = db.execute("SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM events").fetchone()
        return {"total": int(row[0]), "first": row[1], "last": row[2]}

    def time_counts(self, since: str | None, *, precision: int = 16) -> list[tuple[str, int]]:
        """Event counts grouped by timestamp prefix (16 = minute, 19 = second)."""
        if precision not in (16, 19):
            raise ValueError("precision must be 16 (minute) or 19 (second)")
        where, params = ("WHERE timestamp >= ?", [since]) if since else ("", [])
        with self._connect() as db:
            rows = db.execute(
                f"SELECT substr(timestamp,1,{precision}) AS bucket, COUNT(*) FROM events "
                f"{where} GROUP BY bucket ORDER BY bucket", params).fetchall()
        return [(row[0], int(row[1])) for row in rows]

    def top_by(self, column: str, since: str | None, *, limit: int = 10) -> list[tuple[str, int]]:
        """Most frequent src_ip or dst_ip values in the window."""
        if column not in ("src_ip", "dst_ip"):
            raise ValueError("column must be src_ip or dst_ip")
        clause = f"WHERE {column} IS NOT NULL" + (" AND timestamp >= ?" if since else "")
        params: list[Any] = ([since] if since else []) + [limit]
        with self._connect() as db:
            rows = db.execute(
                f"SELECT {column}, COUNT(*) AS n FROM events {clause} "
                f"GROUP BY {column} ORDER BY n DESC, {column} LIMIT ?", params).fetchall()
        return [(row[0], int(row[1])) for row in rows]

    def host_activity(self, since: str | None) -> dict[str, dict[str, Any]]:
        """Per-IP event counts (as source / destination), distinct peers and last activity."""
        where, params = ("WHERE timestamp >= ?", [since]) if since else ("", [])
        activity: dict[str, dict[str, Any]] = {}
        with self._connect() as db:
            sent = db.execute(
                f"SELECT src_ip, COUNT(*), COUNT(DISTINCT dst_ip), MAX(timestamp) FROM events "
                f"{where} {'AND' if where else 'WHERE'} src_ip IS NOT NULL GROUP BY src_ip",
                params).fetchall()
            received = db.execute(
                f"SELECT dst_ip, COUNT(*), COUNT(DISTINCT src_ip), MAX(timestamp) FROM events "
                f"{where} {'AND' if where else 'WHERE'} dst_ip IS NOT NULL GROUP BY dst_ip",
                params).fetchall()
        for ip, count, peers, last in sent:
            item = activity.setdefault(ip, {"sent": 0, "received": 0, "peers_out": 0,
                                            "peers_in": 0, "last_seen": None})
            item.update(sent=int(count), peers_out=int(peers))
            item["last_seen"] = max(filter(None, [item["last_seen"], last]), default=None)
        for ip, count, peers, last in received:
            item = activity.setdefault(ip, {"sent": 0, "received": 0, "peers_out": 0,
                                            "peers_in": 0, "last_seen": None})
            item.update(received=int(count), peers_in=int(peers))
            item["last_seen"] = max(filter(None, [item["last_seen"], last]), default=None)
        return activity

    def recent_flow_events(self, since: str | None, *, limit: int = 20000) -> list[dict[str, Any]]:
        """Newest events in the window with a source and a destination (for the graph)."""
        clause = "WHERE src_ip IS NOT NULL AND dst_ip IS NOT NULL" + (
            " AND timestamp >= ?" if since else "")
        params: list[Any] = ([since] if since else []) + [limit]
        with self._connect() as db:
            rows = db.execute(
                f"SELECT payload_json FROM events {clause} ORDER BY timestamp DESC LIMIT ?",
                params).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def transition_incident(
        self,
        incident_id: str,
        new_status: str,
        *,
        changed_by: str = "system",
        note: str = "",
    ) -> dict[str, Any]:
        """Apply an allowed incident-state transition and append an audit record."""
        transitions = {
            "open": {"investigating", "contained", "closed"},
            "investigating": {"open", "contained", "closed"},
            "contained": {"investigating", "closed"},
            "closed": set(),
        }
        if new_status not in transitions:
            raise ValueError(f"unknown incident status: {new_status}")
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"incident not found: {incident_id}")
            old_status = row["status"]
            if new_status == old_status:
                return self._incident_row(row)
            if new_status not in transitions.get(old_status, set()):
                raise ValueError(f"transition not allowed: {old_status} -> {new_status}")
            changed_at = _utc_timestamp()
            db.execute(
                "UPDATE incidents SET status=? WHERE incident_id=?",
                (new_status, incident_id),
            )
            db.execute(
                """INSERT INTO incident_history
                (incident_id,changed_at,old_status,new_status,changed_by,note)
                VALUES (?,?,?,?,?,?)""",
                (incident_id, changed_at, old_status, new_status,
                 str(changed_by), str(note)),
            )
            updated = db.execute(
                "SELECT * FROM incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
        return self._incident_row(updated)

    @staticmethod
    def _incident_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["event_ids"] = json.loads(item.pop("event_ids_json"))
        attack_json = item.pop("attack_json", "") or ""
        item["attack"] = json.loads(attack_json) if attack_json else None
        evidence_json = item.pop("evidence_json", "") or ""
        item["evidence"] = json.loads(evidence_json) if evidence_json else {}
        related_json = item.pop("related_json", "") or ""
        item["related_hosts"] = json.loads(related_json) if related_json else []
        return item

    def list_incident_history(self, incident_id: str) -> list[dict[str, Any]]:
        """Return the append-only status-transition audit trail for one incident."""
        with self._connect() as db:
            rows = db.execute(
                """SELECT changed_at,old_status,new_status,changed_by,note
                FROM incident_history WHERE incident_id=? ORDER BY history_id""",
                (incident_id,),
            ).fetchall()
        return [dict(row) for row in rows]


def sliding_distinct_windows(
    items: list[tuple[float, str]], window_seconds: float, minimum: int,
) -> list[tuple[int, int, int]]:
    """Episodes where >= ``minimum`` distinct values occur within one sliding window.

    ``items`` are (epoch, value) pairs sorted by epoch. A window starts at each item
    and covers ``[t, t + window_seconds)``; overlapping qualifying windows merge into
    one episode. Returns (start_index, end_index_exclusive, peak_distinct) per episode.
    Unlike fixed clock-aligned buckets, a burst is never split by a bucket boundary.
    """
    counts: dict[str, int] = {}
    right = 0
    episodes: list[list[int]] = []
    for left, (start, _value) in enumerate(items):
        while right < len(items) and items[right][0] < start + window_seconds:
            counts[items[right][1]] = counts.get(items[right][1], 0) + 1
            right += 1
        distinct = len(counts)
        if distinct >= minimum:
            if episodes and left < episodes[-1][1]:
                episodes[-1][1] = max(episodes[-1][1], right)
                episodes[-1][2] = max(episodes[-1][2], distinct)
            else:
                episodes.append([left, right, distinct])
        counts[items[left][1]] -= 1
        if counts[items[left][1]] == 0:
            del counts[items[left][1]]
    return [(a, b, c) for a, b, c in episodes]


def correlate_events(
    events: Iterable[Mapping[str, Any]], *, window_seconds: int = 60,
    min_distinct_destinations: int = 5,
) -> list[dict[str, Any]]:
    """Detect explainable fan-out/reconnaissance patterns per source host.

    A source is flagged when it contacts at least ``min_distinct_destinations``
    distinct hosts within any sliding ``window_seconds`` window. Only explicit
    observations are used. Unknown labels remain unknown (-1); this rule output is
    an analytic finding, not proof of an APT.
    """
    if window_seconds < 1 or min_distinct_destinations < 2:
        raise ValueError("window_seconds must be >= 1 and min_distinct_destinations >= 2")
    by_host: dict[str, list[tuple[float, dict[str, Any]]]] = defaultdict(list)
    for raw in events:
        event = normalize_event(raw)
        host = event.get("src_ip") or event.get("host")
        destination = event.get("dst_ip")
        if not host or not destination:
            continue
        epoch = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")).timestamp()
        by_host[str(host)].append((epoch, event))

    findings = []
    for host, entries in by_host.items():
        entries.sort(key=lambda item: item[0])
        series = [(epoch, str(event["dst_ip"])) for epoch, event in entries]
        for begin, finish, peak in sliding_distinct_windows(
                series, window_seconds, min_distinct_destinations):
            observations = [event for _epoch, event in entries[begin:finish]]
            # Destinations of the busiest window: the evidence for the stated count.
            peak_destinations: list[str] = []
            for left in range(begin, finish):
                window = {v for t, v in series[left:finish] if t < series[left][0] + window_seconds}
                if len(window) == peak:
                    peak_destinations = sorted(window)
                    break
            timestamps = [e["timestamp"] for e in observations]
            bucket = int(entries[begin][0] // window_seconds)
            findings.append({
                "incident_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"sdn-recon:{host}:{bucket}")),
                "rule_id": "SDN-RECON-FANOUT-001",
                "host": host,
                "status": "open",
                "severity": "medium" if peak < min_distinct_destinations * 2 else "high",
                "confidence": min(0.99, 0.55 + 0.05 * (peak - min_distinct_destinations)),
                "first_seen": min(timestamps),
                "last_seen": max(timestamps),
                "event_ids": sorted({e["event_id"] for e in observations}),
                "summary": f"{host} contacted {peak} distinct destinations in a {window_seconds}s window.",
                "evidence": {"distinct_destinations": peak_destinations,
                             "observation_count": len(observations)},
                "attack": attack_for_rule("SDN-RECON-FANOUT-001"),
            })
    return sorted(findings, key=lambda item: (item["first_seen"], item["host"]))
