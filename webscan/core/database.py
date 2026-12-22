"""SQLite persistence — standard library only.

Stores finished scans (with their rendered report blobs) and scheduled scans.
A single file, WAL mode, safe for the app's handful of worker threads.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_LOCK = threading.Lock()
_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    kind TEXT, tool_id TEXT, tool_name TEXT, target TEXT,
    status TEXT, overall_risk TEXT, findings_count INTEGER,
    rating_counts TEXT, created_at TEXT, finished_at TEXT, duration INTEGER,
    html TEXT, json TEXT, sarif TEXT, options_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);

CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    tool_id TEXT, tool_name TEXT, target TEXT,
    interval_seconds INTEGER, options TEXT,
    enabled INTEGER DEFAULT 1,
    last_run TEXT, next_run TEXT, last_scan_id TEXT,
    created_at TEXT
);
"""


def data_dir() -> Path:
    override = os.environ.get("WEBSCAN_DATA_DIR")
    path = Path(override) if override else Path.home() / ".local" / "share" / "webscan-light"
    path.mkdir(parents=True, exist_ok=True)
    return path


def db_path() -> Path:
    override = os.environ.get("WEBSCAN_DB")
    return Path(override) if override else data_dir() / "webscan.db"


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    """A connection that commits on success, rolls back on error, and is closed."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        with conn:
            yield conn
    finally:
        conn.close()


_INITIALISED: set[str] = set()


def init_db() -> None:
    path = str(db_path())
    if path in _INITIALISED:
        return
    with _LOCK, connect() as conn:
        conn.executescript(_SCHEMA)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        if "options_key" not in columns:  # databases created before 1.1
            conn.execute("ALTER TABLE scans ADD COLUMN options_key TEXT")
    _INITIALISED.add(path)


# ---- scans ---------------------------------------------------------------
def save_scan(entry: dict) -> None:
    init_db()
    columns = ("id", "kind", "tool_id", "tool_name", "target", "status", "overall_risk",
               "findings_count", "rating_counts", "created_at", "finished_at", "duration",
               "html", "json", "sarif", "options_key")
    placeholders = ",".join("?" for _ in columns)
    values = [entry.get(c) for c in columns]
    with _LOCK, connect() as conn:
        conn.execute(
            f"INSERT OR REPLACE INTO scans ({','.join(columns)}) VALUES ({placeholders})", values)


def list_scans(limit: int = 100, target: str | None = None, tool_id: str | None = None) -> list[dict]:
    init_db()
    query = ("SELECT id, kind, tool_id, tool_name, target, status, overall_risk, "
             "findings_count, rating_counts, created_at, duration FROM scans")
    clauses, params = [], []
    if target:
        escaped = target.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("target LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")
    if tool_id:
        clauses.append("tool_id = ?")
        params.append(tool_id)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        return [dict(row) for row in conn.execute(query, params)]


def recent_scan(tool_id: str, target: str, within_seconds: int, options_key: str) -> dict | None:
    """Most recent finished scan of this (tool, target, options) newer than the cutoff."""
    init_db()
    from datetime import datetime, timedelta, timezone
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=within_seconds)).isoformat()
    with connect() as conn:
        row = conn.execute(
            "SELECT id, created_at FROM scans WHERE tool_id=? AND target=? AND status='Finished' "
            "AND options_key=? AND created_at >= ? ORDER BY created_at DESC LIMIT 1",
            (tool_id, target, options_key, cutoff)).fetchone()
    return dict(row) if row else None


def get_scan(scan_id: str) -> dict | None:
    init_db()
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None


def delete_scan(scan_id: str) -> None:
    init_db()
    with _LOCK, connect() as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))


# ---- schedules -----------------------------------------------------------
def save_schedule(entry: dict) -> None:
    init_db()
    columns = ("id", "tool_id", "tool_name", "target", "interval_seconds", "options",
               "enabled", "last_run", "next_run", "last_scan_id", "created_at")
    placeholders = ",".join("?" for _ in columns)
    with _LOCK, connect() as conn:
        conn.execute(f"INSERT OR REPLACE INTO schedules ({','.join(columns)}) VALUES ({placeholders})",
                     [entry.get(c) for c in columns])


def list_schedules(enabled_only: bool = False) -> list[dict]:
    init_db()
    query = "SELECT * FROM schedules"
    if enabled_only:
        query += " WHERE enabled = 1"
    query += " ORDER BY created_at DESC"
    with connect() as conn:
        return [dict(row) for row in conn.execute(query)]


def get_schedule(schedule_id: str) -> dict | None:
    init_db()
    with connect() as conn:
        row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
    return dict(row) if row else None


def delete_schedule(schedule_id: str) -> None:
    init_db()
    with _LOCK, connect() as conn:
        conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))


def claim_schedule(schedule_id: str, expected_next_run: str | None, next_run: str, now: str) -> bool:
    """Move ``next_run`` forward before running; False if another runner got there first."""
    init_db()
    with _LOCK, connect() as conn:
        cursor = conn.execute(
            "UPDATE schedules SET next_run=?, last_run=? WHERE id=? AND next_run IS ?",
            (next_run, now, schedule_id, expected_next_run))
        return cursor.rowcount == 1


def set_schedule_scan(schedule_id: str, scan_id: str) -> None:
    """Record the scan the next run's findings are compared against."""
    init_db()
    with _LOCK, connect() as conn:
        conn.execute("UPDATE schedules SET last_scan_id=? WHERE id=?", (scan_id, schedule_id))
