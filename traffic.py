#!/usr/bin/env python3
"""
traffic - continuous watcher for suspicious network traffic on this PC.

Every few seconds it reads Windows' TCP connection table (with the owning program)
and looks for:

  * connections to known botnet / criminal servers (abuse.ch Feodo Tracker, Spamhaus DROP)
  * DNS lookups of known malware domains (abuse.ch URLhaus, needs a free Auth-Key)
  * connections to ports malware favours, and remote-access sessions from the internet
  * services on this PC that people on the internet are connecting to (port forwarding / UPnP)
  * "beaconing": an unsigned program calling the same server at a steady rhythm
  * unsigned programs, or programs running from Temp/Downloads, talking to the internet
  * this PC suddenly contacting many machines (worm or scanner behaviour)
  * another machine probing several services on this PC (port scan)

Alerts go to data/alerts.log (shown in the Network Devices app) and Windows notifications.

    python traffic.py                 run the watcher (normally started hidden at logon)
    python traffic.py status          show what it's seeing
    python traffic.py update-lists    refresh threat lists now
    python traffic.py ignore NAME     stop program alerts for a program (name or full path)
    python traffic.py unignore NAME
"""
from __future__ import annotations

import argparse
import bisect
import ctypes
import ctypes.wintypes as wt
import ipaddress
import json
import os
import re
import socket
import statistics
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

import netmon

DATA_DIR = netmon.DATA_DIR
THREAT_DIR = DATA_DIR / "threat"
STATE_FILE = DATA_DIR / "traffic.json"
KEY_FILE = THREAT_DIR / "abusech-auth-key.txt"

INTERVAL = 5                 # seconds between connection-table reads
SAVE_EVERY = 30              # seconds between state saves (also the app's heartbeat)
DNS_EVERY = 60
LIST_REFRESH = 24 * 3600     # threat lists: at most daily
LEARNING_SECS = 600          # first 10 minutes: learn which unsigned programs are normal
ALERT_REPEAT = 24 * 3600     # an identical alert repeats at most daily

FEODO = ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", THREAT_DIR / "feodo.txt")
DROP = ("https://www.spamhaus.org/drop/drop_v4.json", THREAT_DIR / "drop_v4.json")
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
URLHAUS_FILE = THREAT_DIR / "urlhaus_recent.csv"

WEB_PORTS = {53, 80, 123, 443, 853, 8080, 8443, 5228, 3478, 19302}
FANOUT_LIMIT = 30            # distinct internet hosts on one non-web port within a minute
LAN_SWEEP_LIMIT = 40         # distinct LAN hosts within a minute
INSCAN_PORTS = 6             # distinct services on this PC touched by one host within a minute
# netmon's own scans and device probes run in Python. Store Python's process is named
# like "pythonw3.13", so match the prefix.
SELF_SCANNER_PREFIX = "python"


def is_self_scanner(name: str) -> bool:
    return name.lower().startswith(SELF_SCANNER_PREFIX)

TCP_STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1",
              7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}
ACTIVE = {"SYN_SENT", "SYN_RCVD", "ESTABLISHED"}

iphlpapi = ctypes.WinDLL("iphlpapi")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
iphlpapi.GetExtendedTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG,
                                         ctypes.c_int, wt.ULONG]
iphlpapi.GetExtendedTcpTable.restype = wt.DWORD
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.LPCWSTR]
kernel32.CreateMutexW.restype = wt.HANDLE


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


# ----------------------------------------------------------------------------- connection table

def _raw_table(family: int) -> bytes:
    size = wt.DWORD(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, 5, 0)  # 5 = OWNER_PID_ALL
    for _ in range(5):
        buf = ctypes.create_string_buffer(size.value + 8192)
        size = wt.DWORD(len(buf))
        rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, 5, 0)
        if rc == 0:
            return buf.raw
        if rc != 122:  # ERROR_INSUFFICIENT_BUFFER: table grew, try again
            return b""
    return b""


def _plain(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    return str(addr.ipv4_mapped) if addr.version == 6 and addr.ipv4_mapped else str(addr)


def connections() -> list[dict]:
    out = []
    raw = _raw_table(socket.AF_INET)
    if raw:
        for i in range(struct.unpack_from("<I", raw)[0]):
            st, la, lp, ra, rp, pid = struct.unpack_from("<6I", raw, 4 + i * 24)
            out.append({"state": TCP_STATES.get(st, "?"), "pid": pid,
                        "la": socket.inet_ntoa(struct.pack("<I", la)), "lp": socket.ntohs(lp & 0xFFFF),
                        "ra": socket.inet_ntoa(struct.pack("<I", ra)), "rp": socket.ntohs(rp & 0xFFFF)})
    raw = _raw_table(socket.AF_INET6)
    if raw:
        for i in range(struct.unpack_from("<I", raw)[0]):
            off = 4 + i * 56
            lp, = struct.unpack_from("<I", raw, off + 20)
            rp, st, pid = struct.unpack_from("<3I", raw, off + 44)
            out.append({"state": TCP_STATES.get(st, "?"), "pid": pid,
                        "la": _plain(socket.inet_ntop(socket.AF_INET6, raw[off:off + 16])),
                        "lp": socket.ntohs(lp & 0xFFFF),
                        "ra": _plain(socket.inet_ntop(socket.AF_INET6, raw[off + 24:off + 40])),
                        "rp": socket.ntohs(rp & 0xFFFF)})
    return out


# ----------------------------------------------------------------------------- programs

def process_path(pid: int) -> str:
    h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = wt.DWORD(len(buf))
        return buf.value if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""
    finally:
        kernel32.CloseHandle(h)


def tasklist_names() -> dict[int, str]:
    out = netmon.run(["tasklist", "/FO", "CSV", "/NH"], timeout=20)
    names = {}
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) > 1 and parts[1].isdigit():
            names[int(parts[1])] = parts[0]
    return names


_services: dict = {"paths": {}, "at": 0.0}


def service_paths() -> dict[int, str]:
    """PID -> program file for running Windows services, cached for a minute.

    Services often run as protected processes we can't open without admin, but the
    service list (with each service's program file) is readable by anyone.
    """
    if time.time() - _services["at"] > 60:
        data = netmon.powershell(
            "ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Service | "
            "Where-Object { $_.ProcessId -gt 4 -and $_.PathName } | Select-Object ProcessId, PathName)",
            timeout=30) or []
        paths = {}
        for row in data if isinstance(data, list) else [data]:
            exe = _exe_from_command(str(row.get("PathName") or ""))
            if exe:
                paths[int(row["ProcessId"])] = exe
        _services.update(paths=paths, at=time.time())
    return _services["paths"]


def _exe_from_command(cmd: str) -> str:
    cmd = os.path.expandvars(cmd.strip())
    if cmd.startswith('"'):
        exe = cmd[1:].split('"', 1)[0]
    else:
        i = cmd.lower().find(".exe")
        exe = cmd[:i + 4] if i >= 0 else ""
    return exe if exe.lower().endswith(".exe") and os.path.isabs(exe) else ""


def service_path(pid: int, name: str) -> str:
    """The program file of service process `pid`, if it matches the running process's name
    (guards against a reused process ID)."""
    exe = service_paths().get(pid, "")
    return exe if exe and name and Path(exe).stem.lower() == name.lower() else ""


def risky_location(path: str) -> bool:
    p = path.lower()
    temp = os.environ.get("TEMP", "").lower().rstrip("\\")
    return bool((temp and p.startswith(temp + "\\")) or any(s in p for s in (
        "\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\", "\\windows\\temp\\")))


def check_signatures(paths: list[str]) -> dict[str, dict]:
    """Authenticode status for each file, in one PowerShell call."""
    if not paths:
        return {}
    quoted = ",".join("'" + p.replace("'", "''") + "'" for p in paths)
    data = netmon.powershell(rf"""
$rows = @({quoted}) | ForEach-Object {{
  $s = Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue
  [pscustomobject]@{{ p = $_; status = [string]$s.Status;
    signer = $(if ($s.SignerCertificate) {{ $s.SignerCertificate.GetNameInfo('SimpleName', $false) }} else {{ '' }}) }} }}
ConvertTo-Json -Compress -InputObject @($rows)""", timeout=120) or []
    return {d["p"]: {"status": d.get("status") or "Unknown", "signer": d.get("signer") or ""} for d in data}


# ----------------------------------------------------------------------------- threat lists

def _download(url: str, dest: Path, validate) -> str:
    THREAT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".download")
    req = urllib.request.Request(url, headers={"User-Agent": "netmon"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        f.write(r.read(100_000_000))
    text = tmp.read_text(encoding="utf-8", errors="replace")
    if not validate(text):
        tmp.unlink()
        raise ValueError("downloaded file doesn't look right; kept the previous copy")
    tmp.replace(dest)
    return "ok"


def abusech_key() -> str:
    try:
        return KEY_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def refresh_lists(force: bool = False) -> dict[str, str]:
    """Re-download any list older than a day. Returns {list: result}."""
    jobs = [("feodo", FEODO[0], FEODO[1], lambda t: t.lstrip().startswith("#") or re.search(r"^\d+\.\d+", t, re.M)),
            ("drop", DROP[0], DROP[1], lambda t: '"cidr"' in t)]
    key = abusech_key()
    if key:
        jobs.append(("urlhaus", URLHAUS_URL.format(key=urllib.parse.quote(key, safe="")), URLHAUS_FILE,
                     lambda t: "http" in t))
    results = {}
    for name, url, dest, ok in jobs:
        if not force and dest.exists() and time.time() - dest.stat().st_mtime < LIST_REFRESH:
            continue
        try:
            results[name] = _download(url, dest, ok)
        except Exception as e:
            results[name] = f"failed: {e}"
    return results


class Threats:
    def __init__(self):
        self.feodo: set[str] = set()
        self.drop_starts: list[int] = []
        self.drop: list[tuple[int, int, str]] = []
        self.domains: set[str] = set()
        self.loaded_at = 0.0

    def load(self) -> None:
        feodo = set()
        if FEODO[1].exists():
            for line in FEODO[1].read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        feodo.add(str(ipaddress.ip_address(line)))
                    except ValueError:
                        pass
        drop = []
        if DROP[1].exists():
            for line in DROP[1].read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                    net = ipaddress.ip_network(row["cidr"])
                    drop.append((int(net.network_address), int(net.broadcast_address), row.get("sblid", "")))
                except (ValueError, KeyError, TypeError):
                    pass
        drop.sort()
        domains = set()
        if URLHAUS_FILE.exists():
            text = URLHAUS_FILE.read_text(encoding="utf-8", errors="replace")
            for host in re.findall(r"https?://([^/:\s\"',]+)", text):
                host = host.lower().strip(".")
                try:
                    ipaddress.ip_address(host)  # bare IPs in URLs are checked as IPs elsewhere
                except ValueError:
                    domains.add(host)
        self.feodo, self.drop, self.domains = feodo, drop, domains
        self.drop_starts = [d[0] for d in drop]
        self.loaded_at = time.time()

    def ip_hit(self, ip: str) -> str:
        if ip in self.feodo:
            return "Feodo Tracker botnet command server"
        try:
            n = int(ipaddress.ip_address(ip))
        except ValueError:
            return ""
        i = bisect.bisect_right(self.drop_starts, n) - 1
        if i >= 0 and self.drop[i][0] <= n <= self.drop[i][1]:
            return f"Spamhaus DROP criminal network ({self.drop[i][2]})"
        return ""

    def domain_hit(self, name: str) -> str:
        labels = name.lower().strip(".").split(".")
        for i in range(len(labels) - 1):
            if ".".join(labels[i:]) in self.domains:
                return ".".join(labels[i:])
        return ""

    def summary(self) -> dict:
        def age(p: Path):
            return datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds") if p.exists() else None
        return {"feodo_ips": len(self.feodo), "drop_ranges": len(self.drop), "malware_domains": len(self.domains),
                "feodo_updated": age(FEODO[1]), "drop_updated": age(DROP[1]),
                "urlhaus_updated": age(URLHAUS_FILE), "urlhaus_key": bool(abusech_key())}


# ----------------------------------------------------------------------------- state

def load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, json.JSONDecodeError):
        state = {}
    state.setdefault("first_start", now_iso())
    state.setdefault("programs", {})
    state.setdefault("flags", {})
    state.setdefault("ignore", [])
    return state


def save_state(state: dict) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    tmp = DATA_DIR / f"traffic.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")
    for _ in range(50):
        try:
            os.replace(tmp, STATE_FILE)
            return
        except PermissionError:
            time.sleep(0.1)
    tmp.unlink(missing_ok=True)


# ----------------------------------------------------------------------------- watcher

class Watcher:
    def __init__(self, toasts: bool = True):
        self.state = load_state()
        self.toasts = toasts
        self.threats = Threats()
        self.pids: dict[int, tuple[str, str]] = {}     # pid -> (path, name)
        self.task_names: dict[int, str] = {}
        self.task_names_at = 0.0
        self.seen: dict[tuple, float] = {}              # connection tuple -> first seen
        self.beacons: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=12))
        self.fanout: dict[tuple, dict[str, float]] = defaultdict(dict)
        self.fanout_prog: dict[str, tuple[str, str]] = {}
        self.lan: dict[str, dict[str, float]] = defaultdict(dict)
        self.inbound: dict[str, dict[int, float]] = defaultdict(dict)
        self.pending_toasts: list[tuple[str, str]] = []
        self.last_toast = 0.0
        self.local_ips = set()
        self.subnet = None
        self.stats = {}
        self.dns_status = "starting"

    # --- helpers
    def alert(self, sev: str, msg: str, key: str) -> None:
        flags = self.state["flags"]
        last = flags.get(key)
        if last and time.time() - datetime.fromisoformat(last).timestamp() < ALERT_REPEAT:
            return
        flags[key] = now_iso()
        DATA_DIR.mkdir(exist_ok=True)
        with open(netmon.LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"{now_iso()} [{sev}] Traffic: {msg}\n")
        if sys.stdout:
            print(f"{netmon.SEV_COLOR.get(sev, '')}[{sev}]{netmon.RESET} {msg}", flush=True)
        if sev in ("HIGH", "MEDIUM"):
            self.pending_toasts.append((sev, msg))

    def flush_toasts(self) -> None:
        if not self.pending_toasts or not self.toasts or time.time() - self.last_toast < 60:
            return
        worst = next((m for s, m in self.pending_toasts if s == "HIGH"), self.pending_toasts[0][1])
        n = len(self.pending_toasts)
        netmon.toast(f"netmon: suspicious traffic{f' ({n} alerts)' if n > 1 else ''}", worst)
        self.pending_toasts.clear()
        self.last_toast = time.time()

    def proc(self, pid: int) -> tuple[str, str]:
        if pid not in self.pids:
            path = process_path(pid) if pid > 4 else ""
            name = Path(path).stem if path else {0: "Idle", 4: "System"}.get(pid, "")
            if not name:  # protected process we can't open without admin: get its name from tasklist
                if pid not in self.task_names and time.time() - self.task_names_at > 30:
                    self.task_names, self.task_names_at = tasklist_names(), time.time()
                name = self.task_names.get(pid, "").removesuffix(".exe")
                path = service_path(pid, name)
            self.pids[pid] = (path, name)
        return self.pids[pid]

    def ignored(self, path: str, name: str) -> bool:
        ig = {i.lower() for i in self.state["ignore"]}
        return path.lower() in ig or name.lower() in ig or (name + ".exe").lower() in ig

    def is_public(self, ip: str) -> bool:
        return netmon.is_public(ip)

    def in_lan(self, ip: str) -> bool:
        try:
            return self.subnet is not None and ipaddress.ip_address(ip) in self.subnet
        except ValueError:
            return False

    def program_record(self, path: str, name: str) -> dict:
        key = path or name
        progs = self.state["programs"]
        if key not in progs:
            progs[key] = {"name": name, "path": path, "first_seen": now_iso(), "signature": None,
                          "risky": bool(path) and risky_location(path), "remotes": []}
        return progs[key]

    def verified_signed(self, path: str, name: str) -> bool:
        """Has a valid digital signature that we actually checked (not just 'unreadable')."""
        if not path:
            return False
        rec = self.program_record(path, name)
        return not rec["risky"] and (rec.get("signature") or {}).get("status") == "Valid"

    def trusted(self, rec: dict) -> bool | None:
        """True: signed and in a normal place. None: not checked yet / unreadable."""
        if not rec["path"]:
            return True  # protected system process (we can't open it without admin)
        if rec["risky"]:
            return False
        sig = rec.get("signature")
        return None if sig is None else sig.get("status") == "Valid"

    # --- network context
    def refresh_context(self) -> None:
        netstate = netmon.load_state().get("network", {})
        try:
            self.subnet = ipaddress.ip_network(netstate["subnet"]) if netstate.get("subnet") else None
        except ValueError:
            self.subnet = None
        self.local_ips = {netstate.get("local_ip", ""), "127.0.0.1", "::1", "0.0.0.0", "::"}

    # --- one pass over the connection table
    def tick(self) -> None:
        now = time.time()
        conns = connections()
        alive_pids = {c["pid"] for c in conns}
        for pid in list(self.pids):
            if pid not in alive_pids:
                del self.pids[pid]
        listen_ports = {c["lp"] for c in conns if c["state"] == "LISTEN"}
        current = set()
        internet = 0
        new_programs: list[dict] = []

        for c in conns:
            if c["state"] not in ACTIVE:
                continue
            path, name = self.proc(c["pid"])
            if not name:
                continue
            tup = (c["la"], c["lp"], c["ra"], c["rp"])
            current.add(tup)
            is_new = tup not in self.seen
            if is_new:
                self.seen[tup] = now
            ra, rp, lp = c["ra"], c["rp"], c["lp"]
            if ra in self.local_ips or netmon.is_loopback(ra):
                continue
            inbound = lp in listen_ports and c["state"] != "SYN_SENT"
            public = self.is_public(ra)
            internet += public
            who = f"{name}.exe" if path else name

            # Known-bad destinations.
            if public:
                hit = self.threats.ip_hit(ra)
                if hit:
                    self.alert("HIGH", f"{who} is {'receiving a connection from' if inbound else 'connected to'} "
                                       f"{ra}:{rp if not inbound else lp}, a {hit}. If you don't recognise this, "
                                       "disconnect the PC from the network and run a malware scan.",
                               f"threat:{name}:{ra}")

            if not inbound:
                # Device identification probes ports like Telnet on your own devices: only
                # skip that for Python on the LAN; Python reaching them on the internet still alerts.
                if rp in netmon.SUSPICIOUS_REMOTE_PORTS and not (is_self_scanner(name) and self.in_lan(ra)):
                    self.alert("HIGH", f"{who} opened a connection to {ra}:{rp} "
                                       f"({netmon.SUSPICIOUS_REMOTE_PORTS[rp]}); legitimate software rarely uses it.",
                               f"port:{name}:{ra}:{rp}")
                if is_new and not is_self_scanner(name):
                    if public and rp not in WEB_PORTS:
                        self.fanout[(who, rp)][ra] = now
                        self.fanout_prog[who] = (path, name)
                    if self.in_lan(ra):
                        self.lan[who][ra] = now
                if public:
                    rec = self.program_record(path, name)
                    rec["last_seen"] = now_iso()
                    if ra not in rec["remotes"]:
                        rec["remotes"] = (rec["remotes"] + [ra])[-20:]
                    if not rec.get("checked_alert"):
                        new_programs.append(rec)
                    if is_new and self.trusted(rec) is False and not self.ignored(path, name):
                        self.beacons[(who, ra, rp)].append(now)
            else:
                if public and c["state"] == "ESTABLISHED":
                    if lp in netmon.REMOTE_ADMIN_PORTS:
                        self.alert("HIGH", f"{ra} on the internet is connected to remote-access port {lp} "
                                           f"({who}) on this PC. If this isn't you, disconnect now.",
                                   f"inadmin:{ra}:{lp}")
                    else:
                        self.alert("MEDIUM", f"Someone on the internet ({ra}) connected to {who} on port {lp}. "
                                             "This service is reachable from outside your home, usually through "
                                             "port forwarding or UPnP on the router. Close it there if you "
                                             "didn't mean to share it.", f"exposed:{lp}")
                if ra not in self.local_ips:
                    self.inbound[ra][lp] = now

        for tup in [t for t in self.seen if t not in current]:
            del self.seen[tup]

        self.check_programs(new_programs)
        self.evaluate_patterns(now)
        self.stats = {"connections": len(current), "internet": internet,
                      "programs_online": len({self.pids[c['pid']][1] for c in conns
                                              if c["state"] == "ESTABLISHED" and c["pid"] in self.pids
                                              and self.is_public(c["ra"])})}

    def check_programs(self, recs: list[dict]) -> None:
        todo = {r["path"] for r in recs if r["path"] and r.get("signature") is None}
        if todo:
            for path, sig in check_signatures(sorted(todo)).items():
                for r in recs:
                    if r["path"] == path:
                        r["signature"] = sig
        learning = (time.time() - datetime.fromisoformat(self.state["first_start"]).timestamp()) < LEARNING_SECS
        for rec in recs:
            ok = self.trusted(rec)
            if ok is None or rec.get("checked_alert"):
                continue
            rec["checked_alert"] = True
            if ok or self.ignored(rec["path"], rec["name"]):
                continue
            where = rec["path"] or rec["name"]
            remote = rec["remotes"][-1] if rec["remotes"] else "?"
            if rec["risky"]:
                self.alert("HIGH", f"A program running from a temporary/download folder is talking to the "
                                   f"internet: {where} (to {remote}). Malware often runs from these folders.",
                           f"risky:{where}")
            elif not learning:
                status = (rec.get("signature") or {}).get("status", "Unknown")
                self.alert("MEDIUM", f"Unsigned program started talking to the internet: {where} (to {remote}; "
                                     f"signature: {status}). If you installed it, you can ignore it with: "
                                     f"python traffic.py ignore \"{rec['name']}\"", f"unsigned:{where}")

    def evaluate_patterns(self, now: float) -> None:
        for (who, rp), hosts in list(self.fanout.items()):
            for ip in [ip for ip, t in hosts.items() if now - t > 60]:
                del hosts[ip]
            if not hosts:
                del self.fanout[(who, rp)]
            elif (len(hosts) >= FANOUT_LIMIT and not self.ignored("", who.removesuffix(".exe"))
                  # Signed software (VPNs testing servers, game launchers, P2P updaters) fans out
                  # legitimately; worms are almost never validly signed.
                  and not self.verified_signed(*self.fanout_prog.get(who, ("", "")))):
                self.alert("HIGH", f"{who} contacted {len(hosts)} different internet hosts on port {rp} in the "
                                   "last minute. Worms and botnets spread this way.", f"fanout:{who}:{rp}")
        for who, hosts in list(self.lan.items()):
            for ip in [ip for ip, t in hosts.items() if now - t > 60]:
                del hosts[ip]
            if not hosts:
                del self.lan[who]
            elif len(hosts) >= LAN_SWEEP_LIMIT and not self.ignored("", who.removesuffix(".exe")):
                self.alert("MEDIUM", f"{who} contacted {len(hosts)} devices on your home network in the last "
                                     "minute (a network sweep). Fine if it's a tool you ran; otherwise suspicious.",
                           f"lansweep:{who}")
        for ra, ports in list(self.inbound.items()):
            for p in [p for p, t in ports.items() if now - t > 60]:
                del ports[p]
            if not ports:
                del self.inbound[ra]
            elif len(ports) >= INSCAN_PORTS:
                where = "a device on your network" if self.in_lan(ra) else "the internet"
                self.alert("MEDIUM", f"{ra} ({where}) probed {len(ports)} different services on this PC within a "
                                     f"minute ({', '.join(map(str, sorted(ports)[:10]))}): looks like a port scan.",
                           f"inscan:{ra}")
        for key, times in list(self.beacons.items()):
            if now - times[-1] > 7200:
                del self.beacons[key]
                continue
            if len(times) < 6:
                continue
            gaps = [b - a for a, b in zip(times, list(times)[1:])][-8:]
            mean = statistics.mean(gaps)
            if 25 <= mean <= 3600 and statistics.pstdev(gaps) / mean < 0.25:
                who, ra, rp = key
                self.alert("MEDIUM", f"{who} is calling {ra}:{rp} like clockwork (every ~{mean:.0f}s, "
                                     f"{len(times)} times). Steady 'beaconing' from an unsigned program is how "
                                     "malware checks in with its controller.", f"beacon:{who}:{ra}:{rp}")

    def check_dns(self) -> None:
        # Recent Windows builds only let elevated programs read the DNS cache.
        self.dns_status = "on" if netmon.is_admin() else "needs Administrator"
        if not netmon.is_admin():
            return
        data = netmon.powershell(r"""
$rows = Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -in 1,5,28 } |
  ForEach-Object { [pscustomobject]@{ n = [string]$_.Entry; d = [string]$_.Data } }
ConvertTo-Json -Compress -InputObject @($rows)""", timeout=60) or []
        for row in data:
            name, value = (row.get("n") or "").lower(), (row.get("d") or "")
            hit = self.threats.domain_hit(name) if self.threats.domains else ""
            if hit:
                self.alert("HIGH", f"This PC looked up {name}, a known malware-distribution domain (URLhaus). "
                                   "Something on this PC may be trying to download malware.", f"dns:{hit}")
            if value and self.is_public(value):
                why = self.threats.ip_hit(value)
                if why:
                    self.alert("HIGH", f"This PC looked up {name}, which points to {value}, a {why}.",
                               f"dnsip:{name}:{value}")

    def save(self) -> None:
        cutoff = time.time() - 30 * 86400
        self.state["flags"] = {k: v for k, v in self.state["flags"].items()
                               if datetime.fromisoformat(v).timestamp() > cutoff}
        progs = self.state["programs"]
        if len(progs) > 400:  # keep the most recently active
            keep = sorted(progs, key=lambda k: progs[k].get("last_seen", ""), reverse=True)[:400]
            self.state["programs"] = {k: progs[k] for k in keep}
        disk = load_state()  # keep `ignore` edits made from the command line meanwhile
        self.state["ignore"] = disk.get("ignore", self.state["ignore"])
        self.state.update({"heartbeat": now_iso(), "pid": os.getpid(), "interval": INTERVAL,
                           "stats": self.stats, "lists": self.threats.summary(),
                           "dns_status": self.dns_status, "elevated": netmon.is_admin()})
        save_state(self.state)

    def run(self) -> None:
        self.refresh_context()
        refresh_lists()
        self.threats.load()
        last_save = last_dns = last_lists = last_ctx = 0.0
        while True:
            started = time.time()
            try:
                self.tick()
                if started - last_dns >= DNS_EVERY:
                    self.check_dns()
                    last_dns = started
                if started - last_lists >= 3600:
                    if any(v == "ok" for v in refresh_lists().values()):
                        self.threats.load()
                    last_lists = started
                if started - last_ctx >= 300:
                    self.refresh_context()
                    last_ctx = started
                self.flush_toasts()
                if started - last_save >= SAVE_EVERY:
                    self.save()
                    last_save = started
            except Exception as e:  # keep watching whatever happens
                with open(netmon.LOG_FILE, "a", encoding="utf-8") as f:
                    f.write(f"{now_iso()} [INFO] Traffic watcher error (continuing): {e!r}\n")
                time.sleep(30)
            time.sleep(max(0.5, INTERVAL - (time.time() - started)))


# ----------------------------------------------------------------------------- commands

def cmd_run(args):
    kernel32.CreateMutexW(None, False, "Local\\netmon-traffic-watcher")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        if sys.stdout:
            print("The traffic watcher is already running.")
        return
    if sys.stdout:
        print(f"Watching this PC's traffic every {INTERVAL}s. Alerts go to {netmon.LOG_FILE}. Ctrl+C to stop.")
    try:
        Watcher(toasts=not args.no_toast).run()
    except KeyboardInterrupt:
        print("\nStopped.")


def cmd_status(args):
    s = load_state()
    if not s.get("heartbeat"):
        print("The traffic watcher hasn't run yet.")
        return
    age = time.time() - datetime.fromisoformat(s["heartbeat"]).timestamp()
    print(f"Watcher: {'RUNNING' if age < 90 else 'NOT RUNNING'} (last heartbeat {s['heartbeat']})")
    st, ls = s.get("stats", {}), s.get("lists", {})
    print(f"Connections: {st.get('connections', 0)} active, {st.get('internet', 0)} to the internet, "
          f"{st.get('programs_online', 0)} programs online")
    print(f"Threat lists: {ls.get('feodo_ips', 0)} botnet IPs, {ls.get('drop_ranges', 0)} criminal ranges, "
          f"{ls.get('malware_domains', 0)} malware domains"
          f"{'' if ls.get('urlhaus_key') else ' (add an abuse.ch Auth-Key to enable)'}")
    print(f"DNS lookup checks: {s.get('dns_status', '?')}")
    unsigned = [p for p in s["programs"].values()
                if p.get("risky") or (p.get("signature") and p["signature"].get("status") != "Valid")]
    if unsigned:
        print("\nUnsigned programs seen talking to the internet:")
        for p in sorted(unsigned, key=lambda p: p.get("last_seen", ""), reverse=True)[:25]:
            flag = " [IGNORED]" if p["name"].lower() in {i.lower() for i in s["ignore"]} else ""
            print(f"  {p.get('last_seen', '')[:16]}  {p['path'] or p['name']}{flag}")
    if s["ignore"]:
        print(f"\nIgnored: {', '.join(s['ignore'])}")


def cmd_update_lists(args):
    results = refresh_lists(force=True)
    t = Threats()
    t.load()
    for k, v in results.items():
        print(f"{k}: {v}")
    print(f"Loaded {len(t.feodo)} botnet IPs, {len(t.drop)} criminal ranges, {len(t.domains)} malware domains.")
    if not abusech_key():
        print(f"Malware-domain checks are off. Get a free Auth-Key at https://auth.abuse.ch/ and save it in {KEY_FILE}")


def cmd_ignore(args, add=True):
    s = load_state()
    names = [n for n in s["ignore"] if n.lower() != args.name.lower()]
    s["ignore"] = names + [args.name] if add else names
    save_state(s)
    print(("Ignoring " if add else "No longer ignoring ") + args.name)


def main():
    os.system("")
    p = argparse.ArgumentParser(description="Watch this PC's network traffic for suspicious activity.")
    p.add_argument("--no-toast", action="store_true")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("status")
    sub.add_parser("update-lists")
    for name in ("ignore", "unignore"):
        sp = sub.add_parser(name)
        sp.add_argument("name", help="program name (e.g. foo or foo.exe) or full path")
    args = p.parse_args()
    {"status": cmd_status, "update-lists": cmd_update_lists, "ignore": lambda a: cmd_ignore(a, True),
     "unignore": lambda a: cmd_ignore(a, False)}.get(args.cmd, cmd_run)(args)


if __name__ == "__main__":
    main()
