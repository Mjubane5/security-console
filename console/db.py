"""SQLite storage for events, scans and known devices (survives restarts)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    source       TEXT NOT NULL,          -- integrity | network | system
    kind         TEXT NOT NULL,          -- MODIFIED, NEW_DEVICE, SCAN_FAILED ...
    severity     TEXT NOT NULL,          -- info | warning | critical
    subject      TEXT NOT NULL,
    detail       TEXT NOT NULL DEFAULT '{}',
    acknowledged INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS scans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    started    TEXT NOT NULL,
    finished   TEXT,
    target     TEXT NOT NULL,
    trigger    TEXT NOT NULL,
    status     TEXT NOT NULL,            -- running | completed | failed
    host_count INTEGER,
    error      TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    mac        TEXT PRIMARY KEY,
    ip         TEXT NOT NULL,
    vendor     TEXT NOT NULL DEFAULT 'Unknown',
    hostname   TEXT NOT NULL DEFAULT '',
    open_ports TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    last_scan  INTEGER
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._lock = threading.Lock()
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with self._lock:
                yield conn
                conn.commit()
        finally:
            conn.close()

    def ping(self) -> bool:
        with self.connect() as conn:
            return conn.execute("SELECT 1").fetchone()[0] == 1

    # ------------------------------------------------------------------ events
    def add_event(self, source: str, kind: str, severity: str, subject: str, detail: Optional[dict] = None) -> dict:
        row = {
            "ts": utcnow(), "source": source, "kind": kind, "severity": severity,
            "subject": subject, "detail": detail or {}, "acknowledged": False,
        }
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO events (ts, source, kind, severity, subject, detail) VALUES (?,?,?,?,?,?)",
                (row["ts"], source, kind, severity, subject, json.dumps(row["detail"])),
            )
            row["id"] = cur.lastrowid
        return row

    def events(self, source: Optional[str] = None, limit: int = 100, unacked_only: bool = False) -> List[dict]:
        sql, args = "SELECT * FROM events WHERE 1=1", []
        if source:
            sql += " AND source = ?"
            args.append(source)
        if unacked_only:
            sql += " AND acknowledged = 0"
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(limit, 1000)))
        with self.connect() as conn:
            return [self._event(r) for r in conn.execute(sql, args)]

    def acknowledge(self, source: Optional[str] = None) -> int:
        sql, args = "UPDATE events SET acknowledged = 1 WHERE acknowledged = 0", []
        if source:
            sql += " AND source = ?"
            args.append(source)
        with self.connect() as conn:
            return conn.execute(sql, args).rowcount

    def unacked_counts(self) -> Dict[str, int]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT source, COUNT(*) n FROM events WHERE acknowledged = 0 AND severity != 'info' GROUP BY source"
            )
            return {r["source"]: r["n"] for r in rows}

    def events_per_hour(self, hours: int = 24) -> Dict[str, List[int]]:
        """Event counts per source for each of the last *hours* hours (oldest first)."""
        now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        start = now - timedelta(hours=hours - 1)
        buckets = {s: [0] * hours for s in ("integrity", "network", "system")}
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT source, substr(ts, 1, 13) hr, COUNT(*) n FROM events WHERE ts >= ? GROUP BY source, hr",
                (start.isoformat(timespec="seconds"),),
            )
            for r in rows:
                hour = datetime.fromisoformat(r["hr"] + ":00:00+00:00")
                idx = int((hour - start).total_seconds() // 3600)
                if 0 <= idx < hours and r["source"] in buckets:
                    buckets[r["source"]][idx] += r["n"]
        # ISO hour starts (UTC); the browser formats them in the viewer's local time.
        buckets["labels"] = [(start + timedelta(hours=i)).isoformat() for i in range(hours)]
        return buckets

    @staticmethod
    def _event(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["detail"] = json.loads(d["detail"] or "{}")
        d["acknowledged"] = bool(d["acknowledged"])
        return d

    # ------------------------------------------------------------------- scans
    def start_scan(self, target: str, trigger: str) -> int:
        with self.connect() as conn:
            return conn.execute(
                "INSERT INTO scans (started, target, trigger, status) VALUES (?,?,?, 'running')",
                (utcnow(), target, trigger),
            ).lastrowid

    def finish_scan(self, scan_id: int, status: str, host_count: Optional[int] = None, error: Optional[str] = None) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET finished = ?, status = ?, host_count = ?, error = ? WHERE id = ?",
                (utcnow(), status, host_count, error, scan_id),
            )

    def scans(self, limit: int = 50) -> List[dict]:
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))]

    def last_completed_scan(self) -> Optional[dict]:
        with self.connect() as conn:
            r = conn.execute("SELECT * FROM scans WHERE status = 'completed' ORDER BY id DESC LIMIT 1").fetchone()
            return dict(r) if r else None

    def fail_running_scans(self) -> None:
        """Scans left 'running' by a crash or restart can never finish."""
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET status = 'failed', finished = ?, error = 'interrupted by restart' WHERE status = 'running'",
                (utcnow(),),
            )

    # ----------------------------------------------------------------- devices
    def devices(self) -> List[dict]:
        last = self.last_completed_scan()
        last_id = last["id"] if last else None
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC")
            out = []
            for r in rows:
                d = dict(r)
                d["open_ports"] = json.loads(d["open_ports"])
                d["online"] = last_id is not None and d["last_scan"] == last_id
                out.append(d)
        return out

    def device_map(self) -> Dict[str, dict]:
        return {d["mac"]: d for d in self.devices()}

    def upsert_devices(self, scan_id: int, hosts: Iterable) -> None:
        now = utcnow()
        with self.connect() as conn:
            for h in hosts:
                conn.execute(
                    """INSERT INTO devices (mac, ip, vendor, hostname, open_ports, first_seen, last_seen, last_scan)
                       VALUES (?,?,?,?,?,?,?,?)
                       ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, vendor=excluded.vendor,
                         hostname=CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE devices.hostname END,
                         open_ports=excluded.open_ports, last_seen=excluded.last_seen, last_scan=excluded.last_scan""",
                    (h.mac, h.ip, h.vendor, h.hostname, json.dumps(h.open_ports), now, now, scan_id),
                )

    def device_history(self, limit: int = 48) -> List[dict]:
        """Hosts found per completed scan, oldest first (for the trend chart)."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT id, started, host_count FROM scans WHERE status = 'completed' ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]
