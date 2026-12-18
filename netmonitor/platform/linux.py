"""Linux (Raspberry Pi OS): iproute2, ss, journald, systemd and procfs.

The Pi runs the network scan and the dashboard. The per-program traffic watcher is
Windows-only: on the Pi, network-wide traffic comes from Suricata (Phase 4), so the
functions it needs raise NotImplementedError.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import webbrowser
from datetime import datetime
from pathlib import Path

from ..core.util import plain_ip

NAME = "linux"
SELF_NAME = "this Pi"              # used in alert messages
HOST_LABEL = "This Pi"             # dashboard tab
LOGON_KIND = "SSH login"
TRAFFIC_WATCHER = False            # the per-program watcher is Windows-only
SYSTEM_PIDS: dict[int, str] = {}
ELEVATION_TIP = "add the netmon account to the systemd-journal group to also watch for failed SSH logins"
UNKNOWN_PROGRAM = "unknown program"  # sockets of other accounts' programs (needs root to see)
JOURNAL_GROUPS = ("systemd-journal", "adm")


def _todo(what: str):
    raise NotImplementedError(f"{what} isn't available on Linux: the Pi watches the whole network instead "
                              "(Suricata, Phase 4 of PLAN.md)")


def run(cmd: list[str], timeout: int = 60) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def is_admin() -> bool:
    return os.geteuid() == 0


_locks: list = []


def single_instance(name: str) -> bool:
    """An abstract-namespace socket name, released automatically when the process exits."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.bind("\0" + name)
    except OSError:
        s.close()
        return False
    _locks.append(s)
    return True


def toast(title: str, message: str) -> None:
    pass  # a headless Pi has no desktop; phone notifications come in Phase 6


def open_app_window(url: str) -> None:
    webbrowser.open(url)


# --------------------------------------------------------------------------- network configuration

def parse_default_route(text: str) -> dict | None:
    """`ip -j route show default` -> {gateway, dev} of the lowest-metric route."""
    try:
        routes = json.loads(text or "[]")
    except json.JSONDecodeError:
        return None
    routes = [r for r in routes if r.get("gateway")]
    if not routes:
        return None
    best = min(routes, key=lambda r: r.get("metric", 0))
    return {"gateway": best["gateway"], "dev": best["dev"]}


def parse_addr(text: str, dev: str) -> dict | None:
    """`ip -j addr show dev X` -> {ip, prefix, mac}."""
    try:
        links = json.loads(text or "[]")
    except json.JSONDecodeError:
        return None
    for link in links:
        if link.get("ifname") != dev:
            continue
        for a in link.get("addr_info", []):
            if a.get("family") == "inet":
                return {"ip": a["local"], "prefix": int(a["prefixlen"]), "mac": (link.get("address") or "").lower()}
    return None


def parse_all_addresses(text: str) -> list[str]:
    """`ip -j addr` -> every local IPv4/IPv6 address."""
    try:
        links = json.loads(text or "[]")
    except json.JSONDecodeError:
        return []
    return [a["local"] for link in links for a in link.get("addr_info", []) if a.get("local")]


def local_addresses() -> list[str]:
    return parse_all_addresses(run(["ip", "-j", "addr"]))


def parse_resolv_conf(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                if ipaddress.ip_address(parts[1]).version == 4:
                    out.append(parts[1])
            except ValueError:
                pass
    return sorted(set(out))


def _dns_servers() -> list[str]:
    # systemd-resolved points resolv.conf at a 127.0.0.53 stub; the real servers are here.
    for p in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        try:
            servers = parse_resolv_conf(Path(p).read_text())
        except OSError:
            continue
        if servers:
            return servers
    return []


def get_network() -> dict | None:
    route = parse_default_route(run(["ip", "-j", "route", "show", "default"]))
    if not route:
        return None
    addr = parse_addr(run(["ip", "-j", "addr", "show", "dev", route["dev"]]), route["dev"])
    if not addr:
        return None
    return {"alias": route["dev"], "ip": addr["ip"], "prefix": addr["prefix"], "gateway": route["gateway"],
            "mac": addr["mac"], "dns": _dns_servers()}


def capture_interfaces() -> list[str]:
    """The interface with the default route, for the packet sensor."""
    net = get_network()
    return [net["alias"]] if net else []


def ping_cmd(ip: str, timeout_ms: int = 500) -> list[str]:
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]


def parse_ip_neigh(text: str) -> list[tuple[str, str]]:
    """`ip -j neigh` -> [(ip, mac)] for IPv4 neighbours with a usable MAC."""
    try:
        rows = json.loads(text or "[]")
    except json.JSONDecodeError:
        return []
    out = []
    for r in rows:
        mac, ip = (r.get("lladdr") or "").lower(), r.get("dst", "")
        if not mac or ":" in ip or "FAILED" in r.get("state", []) or "INCOMPLETE" in r.get("state", []):
            continue
        out.append((ip, mac))
    return out


def read_neighbors() -> list[tuple[str, str]]:
    return parse_ip_neigh(run(["ip", "-j", "neigh"]))


# --------------------------------------------------------------------------- this machine's sockets

SS_STATES = {"LISTEN": "Listen", "ESTAB": "Established"}
SS_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def _split_endpoint(s: str) -> tuple[str, int]:
    host, _, port = s.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host in ("*", ""):
        host = "::"
    try:
        host = plain_ip(host)
    except ValueError:
        pass
    return host, int(port) if port.isdigit() else 0


def parse_ss(text: str) -> list[dict]:
    """`ss -H -t -a -n -p` -> listening and established sockets, shaped like Windows' get_tcp()."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in SS_STATES:
            continue
        la, lp = _split_endpoint(parts[3])
        ra, rp = _split_endpoint(parts[4])
        m = SS_PROC_RE.search(" ".join(parts[5:]))
        out.append({"state": SS_STATES[parts[0]], "la": la, "lp": lp, "ra": ra, "rp": rp,
                    "pid": int(m.group(2)) if m else None, "proc": m.group(1) if m else UNKNOWN_PROGRAM})
    return out


def get_tcp() -> list[dict]:
    return parse_ss(run(["ss", "-H", "-t", "-a", "-n", "-p"]))


# --------------------------------------------------------------------------- failed logins (sshd)

FAILED_RE = re.compile(r"Failed (?:password|keyboard-interactive/pam) for (invalid user )?(\S*) from (\S+) port")
INVALID_RE = re.compile(r"Invalid user (\S*) from (\S+) port")


def parse_sshd_journal(text: str) -> list[dict]:
    """`journalctl -o json` lines from sshd -> failed logins as {t, user, ip, type}."""
    failed, invalid = [], []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg = entry.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        try:
            t = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6).isoformat(timespec="seconds")
        except (KeyError, ValueError):
            t = ""
        if m := FAILED_RE.search(msg):
            failed.append({"t": t, "user": m.group(2), "ip": m.group(3), "type": "ssh"})
        elif m := INVALID_RE.search(msg):
            invalid.append({"t": t, "user": m.group(1), "ip": m.group(2), "type": "ssh"})
    # Password logins log both lines for an unknown user; count those once. Key-only servers
    # only log "Invalid user", so those still count.
    tried = {(e["user"], e["ip"]) for e in failed}
    return failed + [e for e in invalid if (e["user"], e["ip"]) not in tried]


def can_read_journal() -> bool:
    if is_admin():
        return True
    import grp  # Unix-only module; imported here so tests can load this file on Windows
    gids = set(os.getgroups())
    for name in JOURNAL_GROUPS:
        try:
            if grp.getgrnam(name).gr_gid in gids:
                return True
        except KeyError:
            pass
    return False


def failed_logons(since: datetime) -> list[dict] | None:
    """Failed SSH logins since `since`. None if this account can't read the system journal."""
    if not can_read_journal():
        return None
    out = run(["journalctl", "-q", "--no-pager", "-o", "json", "-t", "sshd", "-t", "sshd-session",
               "--since", since.strftime("%Y-%m-%d %H:%M:%S")], timeout=60)
    return parse_sshd_journal(out)


# --------------------------------------------------------------------------- services (systemd)

# (name shown in the dashboard, timer or service unit, service unit that does the work, description)
UNITS = [("netmon", "netmon-scan.timer", "netmon-scan.service", "network scan, every 15 min"),
         ("netmon-web", "netmon-web.service", "netmon-web.service", "dashboard, always on")]
SHOW_PROPS = "Id,LoadState,ActiveState,SubState,Result,NextElapseUSecRealtime,LastTriggerUSec,ActiveEnterTimestamp"


def parse_systemctl_show(text: str) -> dict[str, dict[str, str]]:
    """`systemctl show A B -p ...` (blank-line separated blocks) -> {Id: {prop: value}}."""
    units, cur = {}, {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur.get("Id"):
                units[cur["Id"]] = cur
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    return units


def _unix_ts(v: str) -> str | None:
    """'@1765999488' (systemctl --timestamp=unix) -> ISO time; '' or 'n/a' -> None."""
    v = (v or "").strip()
    if v.startswith("@") and v[1:].isdigit() and int(v[1:]) > 0:
        return datetime.fromtimestamp(int(v[1:])).isoformat(timespec="seconds")
    return None


def tasks_from_units(units: dict[str, dict[str, str]]) -> list[dict]:
    """Shape systemd units like Windows' scheduled tasks for the dashboard."""
    out = []
    for name, trigger, worker, desc in UNITS:
        t, w = units.get(trigger, {}), units.get(worker, {})
        if t.get("LoadState") != "loaded":
            out.append({"name": name, "missing": True, "desc": desc})
            continue
        running = w.get("ActiveState") == "activating" or (trigger == worker and t.get("ActiveState") == "active")
        if t.get("ActiveState") in ("inactive", "failed") and trigger != worker:
            state = "Disabled"
        elif running:
            state = "Running"
        else:
            state = "Ready"
        failed = w.get("Result", "success") != "success" or w.get("ActiveState") == "failed"
        out.append({"name": name, "desc": desc, "state": state, "result": 1 if failed else 0,
                    "last": _unix_ts(t.get("LastTriggerUSec", "")) or _unix_ts(t.get("ActiveEnterTimestamp", "")),
                    "next": _unix_ts(t.get("NextElapseUSecRealtime", "")), "elevated": False})
    return out


def scheduled_tasks() -> list[dict] | None:
    if not shutil.which("systemctl"):
        return None
    names = sorted({u for _, a, b, _ in UNITS for u in (a, b)})
    text = run(["systemctl", "show", "--timestamp=unix", "-p", SHOW_PROPS, *names], timeout=20)
    return tasks_from_units(parse_systemctl_show(text)) if text else None


# --------------------------------------------------------------------------- health of the Pi itself

THROTTLE_BITS = {0x1: "under-voltage now", 0x2: "CPU speed capped now", 0x4: "throttled now",
                 0x8: "temperature limit now", 0x10000: "under-voltage since boot",
                 0x20000: "CPU speed capped since boot", 0x40000: "throttled since boot",
                 0x80000: "temperature limit since boot"}


def parse_throttled(text: str) -> int | None:
    m = re.search(r"throttled=(0x[0-9a-fA-F]+)", text or "")
    return int(m.group(1), 16) if m else None


def describe_throttled(bits: int) -> list[str]:
    return [why for bit, why in THROTTLE_BITS.items() if bits & bit]


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip("\x00\n ")
    except OSError:
        return ""


def health(data_dir: Path) -> dict:
    """Temperature, power, memory and disk of this machine."""
    h: dict = {"model": _read("/proc/device-tree/model") or None}
    t = _read("/sys/class/thermal/thermal_zone0/temp")
    h["temp_c"] = round(int(t) / 1000, 1) if t.lstrip("-").isdigit() else None
    bits = parse_throttled(run(["vcgencmd", "get_throttled"], timeout=5)) if shutil.which("vcgencmd") else None
    h["throttled"] = bits
    h["throttle_notes"] = describe_throttled(bits) if bits else []
    mem = dict(re.findall(r"^(\w+):\s+(\d+) kB", _read("/proc/meminfo"), re.M))
    if mem.get("MemTotal"):
        h["mem_used_pct"] = round(100 * (1 - int(mem.get("MemAvailable", 0)) / int(mem["MemTotal"])), 1)
    try:
        du = shutil.disk_usage(data_dir)
        h["disk_used_pct"] = round(100 * du.used / du.total, 1)
        h["disk_free_gb"] = round(du.free / 1e9, 1)
    except OSError:
        pass
    up = _read("/proc/uptime").split()
    h["uptime_h"] = round(float(up[0]) / 3600, 1) if up else None
    return h


# --------------------------------------------------------------------------- not on Linux

def connections() -> list[dict]:
    _todo("The per-program traffic watcher")


def process_path(pid: int) -> str:
    _todo("The per-program traffic watcher")


def process_names() -> dict[int, str]:
    _todo("The per-program traffic watcher")


def service_path(pid: int, name: str) -> str:
    return ""


def program_name(path: str) -> str:
    return Path(path).name


def display_name(path: str, name: str) -> str:
    return name


def risky_location(path: str) -> bool:
    return path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))


def check_signatures(paths: list[str]) -> dict[str, dict]:
    return {}


def dns_cache() -> tuple[str, list[tuple[str, str]]]:
    return "comes from Pi-hole (Phase 3)", []


# --------------------------------------------------------------------------- secrets

def protect(data: bytes, purpose: str) -> bytes:
    """Linux has no per-user encryption service like DPAPI in the standard library. Secrets
    are protected by file permissions instead: netmon writes them mode 600, readable only
    by the netmon service account (and root)."""
    return data


def unprotect(data: bytes, purpose: str) -> bytes:
    return data
