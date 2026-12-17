"""Linux (Raspberry Pi OS): iproute2 and procfs.

Phase 1 provides the network basics (interface, gateway, DNS, neighbour table, ping)
so they can be tested now. The rest is filled in during Phase 2 (see PLAN.md); those
functions raise NotImplementedError so nothing silently pretends to work.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import subprocess
import webbrowser
from datetime import datetime
from pathlib import Path

NAME = "linux"
SYSTEM_PIDS: dict[int, str] = {}
ELEVATION_TIP = "run as root to also watch for failed SSH logins"


def _todo(what: str):
    raise NotImplementedError(f"{what} on Linux arrives in Phase 2 (see PLAN.md)")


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


def scheduled_tasks(names: list[str]) -> list[dict] | None:
    return None  # systemd units arrive in Phase 2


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


# --------------------------------------------------------------------------- Phase 2

def get_tcp() -> list[dict]:
    _todo("Listing this machine's sockets")


def connections() -> list[dict]:
    _todo("The per-program traffic watcher")


def process_path(pid: int) -> str:
    _todo("Process lookup")


def process_names() -> dict[int, str]:
    _todo("Process lookup")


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


def failed_logons(since: datetime) -> list[dict] | None:
    return None


def protect(data: bytes, purpose: str) -> bytes:
    _todo("Encrypted secret storage")


def unprotect(data: bytes, purpose: str) -> bytes:
    _todo("Encrypted secret storage")
