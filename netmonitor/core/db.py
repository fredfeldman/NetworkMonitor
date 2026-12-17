"""SQLite storage (data/netmon.db).

Every process (scheduled scan, traffic watcher, dashboard, command line) opens short
connections in WAL mode, so readers never block the writer and edits made in one
process are never overwritten by another: each writer only touches its own rows
and columns.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from . import config

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
-- Small JSON documents: network baseline, scan times, watcher status, router status.
CREATE TABLE IF NOT EXISTS kv (
    key     TEXT PRIMARY KEY,
    value   TEXT NOT NULL,
    updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    mac        TEXT PRIMARY KEY,
    -- set by you
    name       TEXT NOT NULL DEFAULT '',
    category   TEXT NOT NULL DEFAULT '',
    notes      TEXT NOT NULL DEFAULT '',
    trusted    INTEGER NOT NULL DEFAULT 0,
    blocked    INTEGER NOT NULL DEFAULT 0,
    edited     TEXT,
    -- set by scans
    hostname   TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL DEFAULT '',
    last_seen  TEXT NOT NULL DEFAULT '',
    last_ip    TEXT NOT NULL DEFAULT '',
    ips        TEXT NOT NULL DEFAULT '[]',   -- JSON list, last 5
    ident      TEXT                          -- JSON from identify, NULL until identified
);
-- Devices removed with `forget`, so a scan already in progress doesn't bring them back.
CREATE TABLE IF NOT EXISTS forgotten (
    mac TEXT PRIMARY KEY,
    at  TEXT NOT NULL
);
-- Programs accepting connections on this PC.
CREATE TABLE IF NOT EXISTS listeners (
    key        TEXT PRIMARY KEY,             -- tcp/<port>/<program>
    port       INTEGER NOT NULL,
    proc       TEXT NOT NULL,
    trusted    INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL DEFAULT '',
    last_seen  TEXT NOT NULL DEFAULT ''
);
-- Keyed alerts that already fired. scope: 'scan' or 'traffic'.
CREATE TABLE IF NOT EXISTS flags (
    scope TEXT NOT NULL,
    key   TEXT NOT NULL,
    at    TEXT NOT NULL,
    PRIMARY KEY (scope, key)
);
CREATE TABLE IF NOT EXISTS alerts (
    id     INTEGER PRIMARY KEY,
    ts     TEXT NOT NULL,
    sev    TEXT NOT NULL,                    -- HIGH / MEDIUM / INFO
    source TEXT NOT NULL,                    -- Network / Traffic
    msg    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
-- Programs the traffic watcher has seen talking to the internet.
CREATE TABLE IF NOT EXISTS programs (
    key       TEXT PRIMARY KEY,              -- full path, or name if the path is unreadable
    data      TEXT NOT NULL,                 -- JSON record
    last_seen TEXT
);
-- Programs you told the traffic watcher to ignore.
CREATE TABLE IF NOT EXISTS ignored (
    name  TEXT PRIMARY KEY COLLATE NOCASE,
    added TEXT NOT NULL
);
"""

_ready: set[Path] = set()
_ready_lock = threading.Lock()


def db_path() -> Path:
    return config.data_dir() / "netmon.db"


def _open(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


def init(path: Path | None = None) -> None:
    """Create the database if needed and import the old JSON files once."""
    path = path or db_path()
    with _ready_lock:
        if path in _ready:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = _open(path)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("BEGIN IMMEDIATE")
            # executescript() would commit the open transaction, so run statements one by one.
            for stmt in SCHEMA.split(";"):
                if stmt.strip():
                    conn.execute(stmt)
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            if row is None:
                conn.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            elif int(row["value"]) > SCHEMA_VERSION:
                raise RuntimeError(f"{path} was written by a newer netmon (schema {row['value']}).")
            imported = conn.execute("SELECT 1 FROM meta WHERE key = 'legacy_import'").fetchone()
            renames = []
            if not imported:
                from . import legacy
                renames = legacy.import_all(conn, path.parent)
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        if renames:
            from . import legacy
            legacy.retire_files(renames)
        _ready.add(path)


@contextmanager
def session(write: bool = False):
    """A connection for one unit of work. write=True wraps it in a transaction."""
    path = db_path()
    init(path)
    conn = _open(path)
    try:
        if write:
            conn.execute("BEGIN IMMEDIATE")
        yield conn
        if write:
            conn.execute("COMMIT")
    except BaseException:
        if write and conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def forget_ready() -> None:
    """Tests: let init() run again for a fresh data folder."""
    with _ready_lock:
        _ready.clear()
