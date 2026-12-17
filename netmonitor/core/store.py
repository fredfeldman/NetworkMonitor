"""Reading and writing netmon's data. All SQL lives here."""
from __future__ import annotations

import json
import sqlite3

from . import config
from .db import session
from .util import now_iso

DEVICE_USER_FIELDS = ("name", "category", "notes", "trusted", "blocked", "edited")
DEVICE_SCAN_FIELDS = ("hostname", "last_seen", "last_ip", "ips", "ident")


# --------------------------------------------------------------------------- key/value documents

def get_kv(key: str, default=None):
    with session() as c:
        row = c.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def _set_kv(c: sqlite3.Connection, key: str, value) -> None:
    c.execute("INSERT INTO kv (key, value, updated) VALUES (?, ?, ?) "
              "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated = excluded.updated",
              (key, json.dumps(value, sort_keys=True), now_iso()))


def set_kv(key: str, value) -> None:
    with session(write=True) as c:
        _set_kv(c, key, value)


def delete_kv(key: str) -> None:
    with session(write=True) as c:
        c.execute("DELETE FROM kv WHERE key = ?", (key,))


# --------------------------------------------------------------------------- devices

def _device_from_row(r: sqlite3.Row) -> dict:
    d = {"name": r["name"], "category": r["category"], "notes": r["notes"],
         "trusted": bool(r["trusted"]), "blocked": bool(r["blocked"]),
         "hostname": r["hostname"], "first_seen": r["first_seen"], "last_seen": r["last_seen"],
         "last_ip": r["last_ip"], "ips": json.loads(r["ips"] or "[]")}
    if r["edited"]:
        d["edited"] = r["edited"]
    if r["ident"]:
        d["ident"] = json.loads(r["ident"])  # absent key = never identified
    return d


def load_devices() -> dict[str, dict]:
    with session() as c:
        return {r["mac"]: _device_from_row(r) for r in c.execute("SELECT * FROM devices")}


def get_device(mac: str) -> dict | None:
    with session() as c:
        r = c.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
    return _device_from_row(r) if r else None


def save_scan_devices(devices: dict[str, dict], loaded_at: str) -> None:
    """Write what a scan learned. Existing devices get only the scan's own columns, so
    names, notes and trust you set while the scan ran are kept. Devices forgotten since
    the scan loaded its data are not brought back."""
    with session(write=True) as c:
        forgotten = {r["mac"] for r in c.execute("SELECT mac FROM forgotten WHERE at >= ?", (loaded_at,))}
        for mac, d in devices.items():
            if mac in forgotten:
                continue
            ident = json.dumps(d["ident"]) if "ident" in d else None
            c.execute(
                "INSERT INTO devices (mac, name, category, notes, trusted, blocked, edited, hostname, "
                "first_seen, last_seen, last_ip, ips, ident) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT (mac) DO UPDATE SET hostname = excluded.hostname, last_seen = excluded.last_seen, "
                "last_ip = excluded.last_ip, ips = excluded.ips, ident = COALESCE(excluded.ident, devices.ident)",
                (mac, d.get("name", ""), d.get("category", ""), d.get("notes", ""), int(bool(d.get("trusted"))),
                 int(bool(d.get("blocked"))), d.get("edited"), d.get("hostname", ""), d.get("first_seen", ""),
                 d.get("last_seen", ""), d.get("last_ip", ""), json.dumps(d.get("ips", [])), ident))


def update_device(mac: str, **fields) -> bool:
    """Change fields you set (name, category, notes, trusted, blocked). False if unknown."""
    bad = set(fields) - set(DEVICE_USER_FIELDS)
    if bad:
        raise ValueError(f"not editable: {', '.join(sorted(bad))}")
    fields = {k: int(v) if isinstance(v, bool) else v for k, v in fields.items()}
    fields["edited"] = now_iso()
    cols = ", ".join(f"{k} = ?" for k in fields)
    with session(write=True) as c:
        return c.execute(f"UPDATE devices SET {cols} WHERE mac = ?", (*fields.values(), mac)).rowcount > 0


def set_ident(mac: str, ident: dict, hostname_if_blank: str = "") -> bool:
    with session(write=True) as c:
        n = c.execute("UPDATE devices SET ident = ? WHERE mac = ?", (json.dumps(ident), mac)).rowcount
        if n and hostname_if_blank:
            c.execute("UPDATE devices SET hostname = ? WHERE mac = ? AND hostname = ''", (hostname_if_blank, mac))
    return n > 0


def trust_unblocked_devices() -> None:
    """Baseline: every device not marked 'not mine' becomes trusted."""
    with session(write=True) as c:
        c.execute("UPDATE devices SET trusted = 1 WHERE blocked = 0")


def forget_device(mac: str) -> bool:
    with session(write=True) as c:
        if c.execute("DELETE FROM devices WHERE mac = ?", (mac,)).rowcount == 0:
            return False
        c.execute("INSERT INTO forgotten (mac, at) VALUES (?, ?) ON CONFLICT (mac) DO UPDATE SET at = excluded.at",
                  (mac, now_iso()))
        return True


def import_devices(path, overwrite: bool = False) -> tuple[int, int]:
    """Copy devices from another netmon database: names, categories, notes, trust/blocked
    and identification. Scan data (IPs, last seen) is copied only for devices new here.
    Returns (added, updated)."""
    src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    src.row_factory = sqlite3.Row
    try:
        rows = src.execute("SELECT * FROM devices").fetchall()
    finally:
        src.close()
    added = updated = 0
    with session(write=True) as c:
        for r in rows:
            mine = c.execute("SELECT * FROM devices WHERE mac = ?", (r["mac"],)).fetchone()
            if mine is None:
                c.execute("INSERT INTO devices (mac, name, category, notes, trusted, blocked, edited, hostname, "
                          "first_seen, last_seen, last_ip, ips, ident) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          tuple(r[k] for k in ("mac", "name", "category", "notes", "trusted", "blocked", "edited",
                                               "hostname", "first_seen", "last_seen", "last_ip", "ips", "ident")))
                added += 1
                continue
            undecided = not (mine["name"] or mine["notes"] or mine["category"] or mine["edited"])
            if overwrite or undecided:
                c.execute("UPDATE devices SET name = ?, category = ?, notes = ?, trusted = ?, blocked = ?, edited = ?, "
                          "ident = COALESCE(ident, ?) WHERE mac = ?",
                          (r["name"], r["category"], r["notes"], r["trusted"], r["blocked"], r["edited"] or now_iso(),
                           r["ident"], r["mac"]))
                updated += 1
    return added, updated


# --------------------------------------------------------------------------- listeners

def load_listeners() -> dict[str, dict]:
    with session() as c:
        return {r["key"]: {"port": r["port"], "proc": r["proc"], "trusted": bool(r["trusted"]),
                           "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
                for r in c.execute("SELECT * FROM listeners")}


def _replace_listeners(c: sqlite3.Connection, listeners: dict[str, dict]) -> None:
    c.execute("DELETE FROM listeners")
    c.executemany("INSERT INTO listeners VALUES (?,?,?,?,?,?)",
                  [(k, l["port"], l["proc"], int(bool(l.get("trusted"))), l.get("first_seen", ""),
                    l.get("last_seen", "")) for k, l in listeners.items()])


def trust_all_listeners() -> None:
    with session(write=True) as c:
        c.execute("UPDATE listeners SET trusted = 1")


# --------------------------------------------------------------------------- keyed-alert flags

def load_flags(scope: str) -> dict[str, str]:
    with session() as c:
        return {r["key"]: r["at"] for r in c.execute("SELECT key, at FROM flags WHERE scope = ?", (scope,))}


def _replace_flags(c: sqlite3.Connection, scope: str, flags: dict[str, str]) -> None:
    c.execute("DELETE FROM flags WHERE scope = ?", (scope,))
    c.executemany("INSERT INTO flags VALUES (?,?,?)", [(scope, k, v) for k, v in flags.items()])


def replace_flags(scope: str, flags: dict[str, str]) -> None:
    with session(write=True) as c:
        _replace_flags(c, scope, flags)


# --------------------------------------------------------------------------- whole-scan state

def load_scan_state() -> dict:
    """Everything a scan reads, in the shape the checks work on."""
    loaded_at = now_iso()
    scan = get_kv("scan", {})
    return {"loaded_at": loaded_at, "network": get_kv("network", {}), "devices": load_devices(),
            "listeners": load_listeners(), "flags": load_flags("scan"),
            "last_logon_check": scan.get("last_logon_check"), "last_scan": scan.get("last_scan", ""),
            "scan_started": scan.get("scan_started", "")}


def save_scan_state(state: dict) -> None:
    save_scan_devices(state["devices"], state["loaded_at"])
    with session(write=True) as c:
        _set_kv(c, "network", state["network"])
        _set_kv(c, "scan", {k: state.get(k) for k in ("last_scan", "scan_started", "last_logon_check")})
        _replace_listeners(c, state["listeners"])
        _replace_flags(c, "scan", state["flags"])
        if "health" in state:
            _set_kv(c, "health", state["health"])


def scan_info() -> dict:
    return get_kv("scan", {})


def network() -> dict:
    return get_kv("network", {})


# --------------------------------------------------------------------------- alerts

def add_alert(sev: str, source: str, msg: str, ts: str | None = None) -> None:
    ts = ts or now_iso()
    with session(write=True) as c:
        c.execute("INSERT INTO alerts (ts, sev, source, msg) VALUES (?,?,?,?)", (ts, sev, source, msg))
    # Plain-text copy for people who like to tail a log.
    prefix = "Traffic: " if source == "Traffic" else ""
    try:
        with open(config.data_dir() / "alerts.log", "a", encoding="utf-8") as f:
            f.write(f"{ts} [{sev}] {prefix}{msg}\n")
    except OSError:
        pass


def read_alerts(limit: int = 1000) -> list[dict]:
    """Newest first."""
    with session() as c:
        return [dict(r) for r in c.execute("SELECT ts, sev, msg, source FROM alerts ORDER BY id DESC LIMIT ?",
                                           (limit,))]


# --------------------------------------------------------------------------- traffic watcher

def load_programs() -> dict[str, dict]:
    with session() as c:
        return {r["key"]: json.loads(r["data"]) for r in c.execute("SELECT key, data FROM programs")}


def get_program(key: str) -> dict | None:
    with session() as c:
        r = c.execute("SELECT data FROM programs WHERE key = ?", (key,)).fetchone()
    return json.loads(r["data"]) if r else None


def save_traffic(programs: dict[str, dict], flags: dict[str, str], status: dict) -> None:
    """The watcher's periodic save: its program records, alert flags and heartbeat."""
    with session(write=True) as c:
        c.execute("DELETE FROM programs")
        c.executemany("INSERT INTO programs VALUES (?,?,?)",
                      [(k, json.dumps(p), p.get("last_seen")) for k, p in programs.items()])
        _replace_flags(c, "traffic", flags)
        _set_kv(c, "traffic_status", status)


def ignored() -> list[str]:
    with session() as c:
        return [r["name"] for r in c.execute("SELECT name FROM ignored ORDER BY added, rowid")]


def set_ignored(name: str, on: bool) -> None:
    with session(write=True) as c:
        c.execute("DELETE FROM ignored WHERE name = ?", (name,))
        if on:
            c.execute("INSERT INTO ignored VALUES (?, ?)", (name, now_iso()))
