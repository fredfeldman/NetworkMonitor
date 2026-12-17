"""One-time import of the JSON files netmon used before SQLite.

state.json   -> devices, forgotten, listeners, scan flags, network baseline, scan times
traffic.json -> programs, traffic flags, ignore list, watcher start time
router.json  -> router status
alerts.log   -> alerts (the file itself stays, and new alerts are still appended to it)

After a successful import the JSON files are renamed to *.pre-sqlite, so it is obvious
they are no longer used. Nothing is deleted.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from .util import now_iso

LOG_RE = re.compile(r"^(\S+) \[(HIGH|MEDIUM|INFO)\] (.*)$")


def _read_json(path: Path) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _kv(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute("INSERT OR REPLACE INTO kv VALUES (?, ?, ?)", (key, json.dumps(value, sort_keys=True), now_iso()))


def import_state(conn: sqlite3.Connection, state: dict) -> int:
    devices = state.get("devices") or {}
    for mac, d in devices.items():
        conn.execute(
            "INSERT OR REPLACE INTO devices (mac, name, category, notes, trusted, blocked, edited, hostname, "
            "first_seen, last_seen, last_ip, ips, ident) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (mac, d.get("name") or "", d.get("category") or "", d.get("notes") or "",
             int(bool(d.get("trusted"))), int(bool(d.get("blocked"))), d.get("edited"),
             d.get("hostname") or "", d.get("first_seen") or "", d.get("last_seen") or "",
             d.get("last_ip") or "", json.dumps(d.get("ips") or []),
             json.dumps(d["ident"]) if d.get("ident") is not None else None))
    for mac, at in (state.get("forgotten") or {}).items():
        conn.execute("INSERT OR REPLACE INTO forgotten VALUES (?, ?)", (mac, at))
    for key, l in (state.get("listeners") or {}).items():
        conn.execute("INSERT OR REPLACE INTO listeners VALUES (?,?,?,?,?,?)",
                     (key, int(l.get("port") or 0), str(l.get("proc") or ""), int(bool(l.get("trusted"))),
                      l.get("first_seen") or "", l.get("last_seen") or ""))
    for key, at in (state.get("flags") or {}).items():
        conn.execute("INSERT OR REPLACE INTO flags VALUES ('scan', ?, ?)", (key, str(at)))
    _kv(conn, "network", state.get("network") or {})
    _kv(conn, "scan", {k: state.get(k) for k in ("last_scan", "scan_started", "last_logon_check")})
    return len(devices)


def import_traffic(conn: sqlite3.Connection, t: dict) -> int:
    programs = t.get("programs") or {}
    for key, p in programs.items():
        conn.execute("INSERT OR REPLACE INTO programs VALUES (?, ?, ?)", (key, json.dumps(p), p.get("last_seen")))
    for key, at in (t.get("flags") or {}).items():
        conn.execute("INSERT OR REPLACE INTO flags VALUES ('traffic', ?, ?)", (key, str(at)))
    for i, name in enumerate(t.get("ignore") or []):
        # Keep the original order: older entries get earlier timestamps.
        conn.execute("INSERT OR IGNORE INTO ignored VALUES (?, ?)", (name, f"0000-00-00T00:00:{i:02d}"))
    if t.get("first_start"):
        _kv(conn, "traffic", {"first_start": t["first_start"]})
    # Last heartbeat, stats and threat-list summary, so the dashboard has them until the
    # watcher next saves.
    status = {k: t[k] for k in ("heartbeat", "pid", "interval", "stats", "lists", "dns_status", "elevated",
                                "first_start") if k in t}
    if status:
        _kv(conn, "traffic_status", status)
    return len(programs)


def import_alerts(conn: sqlite3.Connection, path: Path) -> int:
    n = 0
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return 0
    with f:
        for line in f:
            m = LOG_RE.match(line.rstrip("\n"))
            if not m:
                continue
            ts, sev, msg = m.groups()
            source = "Traffic" if msg.startswith(("Traffic: ", "Traffic watcher")) else "Network"
            conn.execute("INSERT INTO alerts (ts, sev, source, msg) VALUES (?,?,?,?)",
                         (ts, sev, source, msg.removeprefix("Traffic: ")))
            n += 1
    return n


def import_all(conn: sqlite3.Connection, data_dir: Path) -> list[Path]:
    """Runs inside init()'s transaction. Returns the JSON files to rename once it commits."""
    summary = {}
    retire = []
    state = _read_json(data_dir / "state.json")
    if state is not None:
        summary["devices"] = import_state(conn, state)
        retire.append(data_dir / "state.json")
    traffic = _read_json(data_dir / "traffic.json")
    if traffic is not None:
        summary["programs"] = import_traffic(conn, traffic)
        retire.append(data_dir / "traffic.json")
    router = _read_json(data_dir / "router.json")
    if router is not None:
        _kv(conn, "router_status", router)
        retire.append(data_dir / "router.json")
    summary["alerts"] = import_alerts(conn, data_dir / "alerts.log")
    conn.execute("INSERT OR REPLACE INTO meta VALUES ('legacy_import', ?)",
                 (json.dumps({"at": now_iso(), **summary}),))
    return retire


def retire_files(paths: list[Path]) -> None:
    for p in paths:
        try:
            p.replace(p.with_name(p.name + ".pre-sqlite"))
        except OSError:
            pass  # harmless: the import is recorded, so the file is never read again
