#!/usr/bin/env python3
"""
netmon - home network intrusion monitor for Windows.

Standard library only (Python 3.9+). Uses built-in Windows tools
(ping, arp, PowerShell networking cmdlets) to watch for:

  * unknown devices joining the network
  * ARP spoofing / man-in-the-middle (gateway MAC changes, MAC conflicts)
  * DNS server hijacking (DNS settings changed)
  * new programs listening for incoming connections on this PC
  * risky services exposed on this PC or on the router (Telnet, RDP, VNC ...)
  * connections to ports commonly used by malware / remote-access trojans
  * remote-admin sessions coming in from the internet
  * bursts of failed Windows logons (needs an elevated prompt)

Run `python netmon.py --help` for commands.
"""
from __future__ import annotations

import argparse
import ctypes
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta
from pathlib import Path

import identify

DATA_DIR = Path(__file__).resolve().parent / "data"
STATE_FILE = DATA_DIR / "state.json"
LOG_FILE = DATA_DIR / "alerts.log"
CREATE_NO_WINDOW = 0x08000000
MAX_SWEEP_HOSTS = 1024

# Remote ports that legitimate home traffic almost never uses.
SUSPICIOUS_REMOTE_PORTS = {
    23: "Telnet",
    1337: "common backdoor port",
    4444: "Metasploit default handler",
    5555: "ADB / common RAT port",
    6666: "IRC (botnet C2)",
    6667: "IRC (botnet C2)",
    12345: "NetBus trojan",
    31337: "Back Orifice / backdoor",
}

# Services that should not be reachable from other machines unless you meant it.
RISKY_LISTEN_PORTS = {
    21: "FTP",
    23: "Telnet",
    3389: "Remote Desktop",
    5800: "VNC (web)",
    5900: "VNC",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
}

# Inbound sessions on these ports from a public IP mean someone on the
# internet is logged into this PC.
REMOTE_ADMIN_PORTS = {21, 22, 23, 445, 3389, 5900, 5985, 5986}

# Ports to probe on the router: an open Telnet/FTP admin port is a known weak spot.
ROUTER_RISKY_PORTS = {21: "FTP", 23: "Telnet"}

SEV_COLOR = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "INFO": "\033[96m"}
RESET = "\033[0m"


# --------------------------------------------------------------------------- helpers

def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def run(cmd: list[str], timeout: int = 60) -> str:
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, creationflags=CREATE_NO_WINDOW,
        )
        return res.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def powershell(script: str, timeout: int = 90):
    """Run a PowerShell snippet that ends in ConvertTo-Json; return parsed JSON or None."""
    out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
               "-Command", "$ProgressPreference='SilentlyContinue';" + script], timeout)
    out = out.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_loopback
    except ValueError:
        return False


def random_mac(mac: str) -> bool:
    """Locally-administered MAC (phones/laptops using 'private Wi-Fi address')."""
    return mac[1].lower() in "26ae"


def toast(title: str, message: str) -> None:
    """Show a Windows notification balloon without blocking."""
    def esc(s: str) -> str:
        return s.replace("'", "''")[:250]
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$n=New-Object System.Windows.Forms.NotifyIcon;"
        "$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;"
        f"$n.ShowBalloonTip(10000,'{esc(title)}','{esc(message)}',"
        "[System.Windows.Forms.ToolTipIcon]::Warning);Start-Sleep 11;$n.Dispose()"
    )
    try:
        subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
                         creationflags=CREATE_NO_WINDOW)
    except OSError:
        pass


# --------------------------------------------------------------------------- state

def empty_state() -> dict:
    return {"version": 1, "created": now_iso(), "network": {}, "devices": {},
            "listeners": {}, "flags": {}, "last_logon_check": None}


def load_state() -> dict:
    if STATE_FILE.exists():
        for attempt in range(20):  # may be mid-replace by another process
            try:
                with open(STATE_FILE, encoding="utf-8") as f:
                    state = json.load(f)
                break
            except PermissionError:
                time.sleep(0.1)
        else:
            raise PermissionError(f"Could not read {STATE_FILE}")
        for k, v in empty_state().items():
            state.setdefault(k, v)
        return state
    return empty_state()


USER_FIELDS = ("name", "category", "notes", "trusted", "blocked", "edited")


def save_state(state: dict) -> None:
    """Write state. A scan takes ~30s, so keep any device edits (from the app or the
    `trust` command) that another process saved meanwhile; they carry a newer `edited`."""
    DATA_DIR.mkdir(exist_ok=True)
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            disk = json.load(f)
    except (OSError, json.JSONDecodeError):
        disk = {}
    for mac, d in disk.get("devices", {}).items():
        mine = state["devices"].get(mac)
        if mine is not None and d.get("edited", "") > mine.get("edited", ""):
            for field in USER_FIELDS:
                if field in d:
                    mine[field] = d[field]
    forgotten = disk.get("forgotten", {}) | state.get("forgotten", {})
    for mac, when in forgotten.items():  # forgotten mid-scan: don't resurrect the old record
        mine = state["devices"].get(mac)
        if mine is not None and mine.get("first_seen", "") <= when:
            del state["devices"][mac]
    state["forgotten"] = forgotten
    tmp = DATA_DIR / f"state.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(state, indent=2, sort_keys=True))
    # Windows refuses to replace a file another process has open (the app reads it
    # every few seconds), so retry briefly instead of failing.
    for attempt in range(50):
        try:
            os.replace(tmp, STATE_FILE)
            return
        except PermissionError:
            time.sleep(0.1)
    tmp.unlink(missing_ok=True)
    raise PermissionError(f"Could not update {STATE_FILE}: it is locked by another program.")


class Alerts:
    def __init__(self, state: dict):
        self.state = state
        self.items: list[tuple[str, str]] = []
        self.seen_keys: set[str] = set()

    def add(self, sev: str, msg: str, key: str | None = None) -> None:
        """Record an alert. With a key, the alert fires once until clear(key)."""
        if key:
            self.seen_keys.add(key)
            if key in self.state["flags"]:
                return
            self.state["flags"][key] = now_iso()
        self.items.append((sev, msg))
        line = f"{now_iso()} [{sev}] {msg}"
        print(f"{SEV_COLOR.get(sev, '')}[{sev}]{RESET} {msg}")
        DATA_DIR.mkdir(exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def clear(self, prefix: str) -> None:
        """Forget keyed alerts that start with prefix and did not fire this scan."""
        for k in [k for k in self.state["flags"] if k.startswith(prefix) and k not in self.seen_keys]:
            del self.state["flags"][k]


# --------------------------------------------------------------------------- collectors

def get_network() -> dict:
    data = powershell(r"""
$c = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
     Sort-Object { $_.IPv4DefaultGateway[0].RouteMetric } | Select-Object -First 1
if ($c) {
  [pscustomobject]@{
    alias  = $c.InterfaceAlias
    ip     = $c.IPv4Address[0].IPAddress
    prefix = $c.IPv4Address[0].PrefixLength
    gw     = $c.IPv4DefaultGateway[0].NextHop
    mac    = $c.NetAdapter.MacAddress
    dns    = @($c.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object { $_.ServerAddresses })
  } | ConvertTo-Json -Compress
}""")
    if not data:
        sys.exit("Could not find an active network connection with a default gateway.")
    iface = ipaddress.ip_interface(f"{data['ip']}/{data['prefix']}")
    net = iface.network
    if net.num_addresses > MAX_SWEEP_HOSTS:  # don't sweep huge ranges; scan our /24
        net = ipaddress.ip_interface(f"{data['ip']}/24").network
    dns = data.get("dns") or []
    if isinstance(dns, str):
        dns = [dns]
    return {
        "alias": data["alias"], "ip": data["ip"], "subnet": str(net), "gateway": data["gw"],
        "mac": (data.get("mac") or "").replace("-", ":").lower(), "dns": sorted(set(dns)),
    }


def ping_sweep(subnet: str) -> None:
    """Ping every address so the ARP table fills up (works even if hosts drop ICMP)."""
    hosts = [str(h) for h in ipaddress.ip_network(subnet).hosts()]
    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(lambda ip: run(["ping", "-n", "1", "-w", "500", ip], timeout=5), hosts))


ARP_RE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s", re.I | re.M)


def read_arp(subnet: str) -> dict[str, str]:
    net = ipaddress.ip_network(subnet)
    found: dict[str, str] = {}
    for ip, mac in ARP_RE.findall(run(["arp", "-a"])):
        mac = mac.lower().replace("-", ":")
        addr = ipaddress.ip_address(ip)
        if addr not in net or addr == net.broadcast_address:
            continue
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
            continue
        found[ip] = mac
    return found


def resolve_names(ips: list[str], timeout: float = 3.0) -> dict[str, str]:
    if not ips:
        return {}
    pool = ThreadPoolExecutor(max_workers=16)
    futures = {pool.submit(socket.gethostbyaddr, ip): ip for ip in ips}
    done, _ = wait(futures, timeout=timeout)
    pool.shutdown(wait=False, cancel_futures=True)
    names = {}
    for fut in done:
        try:
            names[futures[fut]] = fut.result()[0]
        except Exception:
            pass
    return names


def get_tcp() -> list[dict]:
    data = powershell(r"""
$p = @{}; Get-Process | ForEach-Object { $p[$_.Id] = $_.ProcessName }
$rows = Get-NetTCPConnection -State Listen,Established -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ state=[string]$_.State; la=$_.LocalAddress; lp=$_.LocalPort;
                     ra=$_.RemoteAddress; rp=$_.RemotePort; pid=$_.OwningProcess;
                     proc=$p[[int]$_.OwningProcess] } }
ConvertTo-Json -Compress -InputObject @($rows)""")
    return data or []


def get_failed_logons(since: datetime) -> list[dict] | None:
    """Event 4625 from the Security log. Returns None if not elevated."""
    if not is_admin():
        return None
    stamp = since.strftime("%Y-%m-%dT%H:%M:%S")
    data = powershell(rf"""
$e = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4625; StartTime=[datetime]'{stamp}'}} -ErrorAction SilentlyContinue |
  ForEach-Object {{ [pscustomobject]@{{ t=$_.TimeCreated.ToString('s'); user=[string]$_.Properties[5].Value;
                                        ip=[string]$_.Properties[19].Value; type=[string]$_.Properties[10].Value }} }}
ConvertTo-Json -Compress -InputObject @($e)""")
    return data or []


def port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------- checks

def check_devices(state, alerts, net, arp, first_run, idents=None):
    idents = idents or {}
    devices = state["devices"]
    ts = state["scan_started"]
    new_ips = [ip for ip, mac in arp.items() if mac not in devices or not devices[mac].get("hostname")]
    names = resolve_names(new_ips)
    for ip, mac in sorted(arp.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
        dev = devices.get(mac)
        if dev is None:
            dev = devices[mac] = {"name": "", "hostname": names.get(ip, ""), "ips": [],
                                  "trusted": first_run, "first_seen": ts}
            if not first_run:
                ident = idents.get(mac) or {}
                looks = ident.get("description") or ("phone/laptop (randomized MAC)" if random_mac(mac)
                                                     else "unknown")
                name = ident.get("suggested_name") or dev["hostname"]
                alerts.add("MEDIUM", f"New device on network: {ip} {mac}, looks like: {looks}"
                                     f"{f' named {name!r}' if name else ''}. "
                                     f"If you recognise it: python netmon.py trust {mac} --name \"...\"")
        elif not dev.get("hostname") and ip in names:
            dev["hostname"] = names[ip]
        if mac in idents:
            dev["ident"] = idents[mac]
            if not dev.get("hostname") and idents[mac].get("hostname"):
                dev["hostname"] = idents[mac]["hostname"]
        dev["last_seen"] = ts
        dev["last_ip"] = ip
        if ip not in dev["ips"]:
            dev["ips"] = (dev["ips"] + [ip])[-5:]
        if dev.get("blocked"):
            label = dev.get("name") or dev.get("hostname") or mac
            alerts.add("HIGH", f"A device you marked as NOT yours is back on the network: {label} at {ip} "
                               f"({mac}). Block it in your router and change your Wi-Fi password.",
                       key=f"blocked:{mac}")
    alerts.clear("blocked:")


def check_arp_spoofing(state, alerts, net, arp):
    gw_ip = net["gateway"]
    gw_mac = arp.get(gw_ip)
    base = state["network"]
    if gw_mac:
        if not base.get("gateway_mac") or base.get("gateway_ip") != gw_ip:
            base["gateway_ip"], base["gateway_mac"] = gw_ip, gw_mac
        elif gw_mac != base["gateway_mac"]:
            alerts.add("HIGH", f"Router MAC address changed: {gw_ip} was {base['gateway_mac']}, now {gw_mac}. "
                               "This is the classic sign of ARP spoofing (man-in-the-middle). If you just "
                               "replaced your router, run: python netmon.py baseline",
                       key=f"gwmac:{gw_mac}")
    alerts.clear("gwmac:")

    by_mac: dict[str, list[str]] = {}
    for ip, mac in arp.items():
        by_mac.setdefault(mac, []).append(ip)
    for mac, ips in by_mac.items():
        if len(ips) < 2:
            continue
        ips_s = ", ".join(sorted(ips, key=ipaddress.ip_address))
        if gw_ip in ips or mac == base.get("gateway_mac"):
            alerts.add("HIGH", f"Router's MAC {mac} is answering for several IPs ({ips_s}). "
                               "Another machine may be impersonating your router (ARP spoofing).",
                       key=f"dupmac:{mac}:{ips_s}")
        else:
            alerts.add("INFO", f"One device ({mac}) answers for several IPs: {ips_s}. Usually harmless "
                               "(e.g. a device that changed IP), but worth a look if it persists.",
                       key=f"dupmac:{mac}:{ips_s}")
    alerts.clear("dupmac:")


def check_dns(state, alerts, net):
    base = state["network"]
    if "dns" not in base:
        base["dns"] = net["dns"]
        return
    if net["dns"] != base["dns"]:
        alerts.add("HIGH", f"DNS servers changed from {base['dns']} to {net['dns']}. Malware and "
                           "compromised routers redirect DNS to steal logins. If you changed this "
                           "yourself, run: python netmon.py baseline",
                   key="dns:" + ",".join(net["dns"]))
    alerts.clear("dns:")


def check_listeners(state, alerts, tcp, first_run):
    listeners = state["listeners"]
    current: dict[str, dict] = {}
    for c in tcp:
        if c.get("state") != "Listen" or is_loopback(c["la"]):
            continue
        proc = c.get("proc") or f"pid{c.get('pid')}"
        key = f"tcp/{c['lp']}/{proc}"
        current.setdefault(key, {"port": c["lp"], "proc": proc, "addrs": set()})["addrs"].add(c["la"])

    ts = now_iso()
    for key, info in sorted(current.items(), key=lambda kv: kv[1]["port"]):
        port, proc = info["port"], info["proc"]
        addrs = sorted(info["addrs"])
        if key not in listeners:
            listeners[key] = {"port": port, "proc": proc, "trusted": first_run, "first_seen": ts}
            if not first_run:
                alerts.add("MEDIUM", f"New program accepting network connections: {proc} on TCP port "
                                     f"{port} ({', '.join(addrs)}). If expected: python netmon.py baseline")
        listeners[key]["last_seen"] = ts
        if port in RISKY_LISTEN_PORTS:
            alerts.add("MEDIUM", f"{RISKY_LISTEN_PORTS[port]} is open on this PC (TCP {port}, {proc}). "
                                 "Turn it off if you don't use it, and never forward it on your router.",
                       key=f"risky:{port}")
    alerts.clear("risky:")


def check_connections(state, alerts, tcp):
    for c in tcp:
        if c.get("state") != "Established":
            continue
        proc = c.get("proc") or f"pid{c.get('pid')}"
        ra, rp, lp = c["ra"], c["rp"], c["lp"]
        if rp in SUSPICIOUS_REMOTE_PORTS and not is_loopback(ra):
            alerts.add("HIGH", f"{proc} is connected to {ra}:{rp} ({SUSPICIOUS_REMOTE_PORTS[rp]}). "
                               "Legitimate software rarely uses this port.",
                       key=f"conn:{proc}:{ra}:{rp}")
        if lp in REMOTE_ADMIN_PORTS and is_public(ra):
            alerts.add("HIGH", f"Someone on the internet ({ra}) is connected to this PC's remote-access "
                               f"port {lp} ({proc}). If this isn't you, disconnect from the network now.",
                       key=f"inbound:{ra}:{lp}")
    alerts.clear("conn:")
    alerts.clear("inbound:")


def check_logons(state, alerts):
    last = state.get("last_logon_check")
    since = datetime.fromisoformat(last) if last else datetime.now() - timedelta(hours=1)
    started = datetime.now()
    events = get_failed_logons(since)
    if events is None:
        if not state["flags"].get("noadmin_noted"):
            print("  (tip: run from an Administrator prompt to also watch for failed Windows logons)")
            state["flags"]["noadmin_noted"] = now_iso()
        return
    state["last_logon_check"] = started.isoformat(timespec="seconds")
    if not events:
        return
    sources: dict[str, int] = {}
    for e in events:
        src = e.get("ip") or "-"
        sources[src] = sources.get(src, 0) + 1
    summary = ", ".join(f"{ip} x{n}" for ip, n in sorted(sources.items(), key=lambda kv: -kv[1])[:5])
    users = sorted({e.get("user") or "?" for e in events})[:5]
    sev = "HIGH" if len(events) >= 5 else "INFO"
    alerts.add(sev, f"{len(events)} failed Windows logon(s) since {since:%Y-%m-%d %H:%M} "
                    f"for {', '.join(users)} from {summary}.")


def check_router(state, alerts, net):
    for port, name in ROUTER_RISKY_PORTS.items():
        if port_open(net["gateway"], port):
            alerts.add("MEDIUM", f"Your router ({net['gateway']}) has {name} open on port {port}. "
                                 "It's an unencrypted admin service; disable it in the router settings.",
                       key=f"router:{port}")
    alerts.clear("router:")


# --------------------------------------------------------------------------- commands

def do_scan(args, state, accept: bool = False) -> Alerts:
    first_run = accept or not state["devices"]
    alerts = Alerts(state)
    state["scan_started"] = now_iso()  # devices seen in this scan get last_seen == scan_started
    print(f"\n=== netmon scan {state['scan_started']} ===")
    net = get_network()
    print(f"Interface {net['alias']}  {net['ip']}  subnet {net['subnet']}  gateway {net['gateway']}")
    if first_run and not accept:
        print("First run: recording everything currently on the network as the trusted baseline.\n"
              "Review it afterwards with:  python netmon.py devices")

    print("Sweeping network ...", end="", flush=True)
    ping_sweep(net["subnet"])
    arp = read_arp(net["subnet"])
    if net["mac"]:
        arp.setdefault(net["ip"], net["mac"])
    print(f" {len(arp)} device(s) online")

    state["network"]["local_ip"] = net["ip"]
    state["network"]["subnet"] = net["subnet"]
    # Identify devices we've never identified (new ones first, so the alert can say what they are).
    todo = [(ip, mac) for ip, mac in arp.items()
            if "ident" not in state["devices"].get(mac, {})]
    idents = {}
    if todo and not getattr(args, "no_identify", False):
        print(f"Identifying {len(todo)} device(s) ...", flush=True)
        idents = identify.identify_devices(todo, net["ip"], net["gateway"])
    check_devices(state, alerts, net, arp, first_run, idents)
    check_arp_spoofing(state, alerts, net, arp)
    check_dns(state, alerts, net)
    tcp = get_tcp()
    check_listeners(state, alerts, tcp, first_run)
    check_connections(state, alerts, tcp)
    check_router(state, alerts, net)
    check_logons(state, alerts)

    state["last_scan"] = now_iso()
    untrusted = [m for m, d in state["devices"].items() if not d.get("trusted")]
    online_untrusted = [m for m in untrusted if arp.get(state["devices"][m].get("last_ip")) == m]
    print(f"Done. {len(alerts.items)} new alert(s); {len(online_untrusted)} unrecognised device(s) online now.")
    if alerts.items and not args.no_toast:
        worst = "HIGH" if any(s == "HIGH" for s, _ in alerts.items) else alerts.items[0][0]
        if worst != "INFO":
            toast(f"netmon: {len(alerts.items)} network alert(s)", alerts.items[0][1])
    return alerts


def cmd_scan(args):
    state = load_state()
    do_scan(args, state)
    save_state(state)


def cmd_watch(args):
    print(f"Watching every {args.interval}s. Press Ctrl+C to stop. Alerts are logged to {LOG_FILE}")
    try:
        while True:
            state = load_state()  # reload so `trust` from another window takes effect
            do_scan(args, state)
            save_state(state)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


def cmd_devices(args):
    state = load_state()
    devs = state["devices"]
    if not devs:
        print("No devices recorded yet. Run: python netmon.py scan")
        return
    gw_mac = state["network"].get("gateway_mac")
    rows = sorted(devs.items(), key=lambda kv: ipaddress.ip_address(kv[1].get("last_ip", "0.0.0.0")))
    print(f"{'STATUS':9} {'IP':15} {'MAC':17} {'LAST SEEN':19} NAME / NOTES")
    for mac, d in rows:
        notes = [n for n in (d.get("name"), d.get("hostname")) if n]
        if d.get("ident", {}).get("description"):
            notes.append(d["ident"]["description"])
        if mac == gw_mac:
            notes.append("ROUTER")
        if random_mac(mac):
            notes.append("random MAC")
        status = "BLOCKED" if d.get("blocked") else "trusted" if d.get("trusted") else "UNKNOWN"
        color = "" if d.get("trusted") else SEV_COLOR["MEDIUM"]
        print(f"{color}{status:9}{RESET if color else ''} {d.get('last_ip', ''):15} {mac:17} "
              f"{d.get('last_seen', '')[:19]:19} {' | '.join(notes)}")


def cmd_listeners(args):
    state = load_state()
    if not state["listeners"]:
        print("Nothing recorded yet. Run: python netmon.py scan")
        return
    print(f"{'STATUS':9} {'PORT':>6}  PROGRAM")
    for key, l in sorted(state["listeners"].items(), key=lambda kv: kv[1]["port"]):
        status = "trusted" if l.get("trusted") else "NEW"
        print(f"{status:9} {l['port']:>6}  {l['proc']}")


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def cmd_trust(args):
    state = load_state()
    devs = state["devices"]
    targets = [m for m, d in devs.items() if not d.get("trusted") and not d.get("blocked")] if args.mac == "all" else [normalize_mac(args.mac)]
    for mac in targets:
        if mac not in devs:
            sys.exit(f"Unknown MAC {mac}. See: python netmon.py devices")
        devs[mac]["trusted"] = True
        devs[mac]["blocked"] = False
        devs[mac]["edited"] = now_iso()
        if args.name:
            devs[mac]["name"] = args.name
        print(f"Trusted {mac} {devs[mac].get('last_ip', '')} {devs[mac].get('name', '')}")
    if not targets:
        print("No unknown devices to trust.")
    save_state(state)


def cmd_forget(args):
    state = load_state()
    mac = normalize_mac(args.mac)
    if state["devices"].pop(mac, None) is None:
        sys.exit(f"Unknown MAC {mac}")
    state.setdefault("forgotten", {})[mac] = now_iso()
    save_state(state)
    print(f"Removed {mac}; it will be reported as new if it shows up again.")


def cmd_identify(args):
    state = load_state()
    net = get_network()
    if args.mac == "all":
        print("Sweeping network ...", flush=True)
        ping_sweep(net["subnet"])
        arp = read_arp(net["subnet"])
        if net["mac"]:
            arp.setdefault(net["ip"], net["mac"])
        targets = list(arp.items())
    else:
        mac = normalize_mac(args.mac)
        dev = state["devices"].get(mac)
        if not dev:
            sys.exit(f"Unknown MAC {mac}. See: python netmon.py devices")
        targets = [(dev.get("last_ip", ""), mac)]
    print(f"Identifying {len(targets)} device(s) (about 30-60 seconds) ...", flush=True)
    idents = identify.identify_devices(targets, net["ip"], net["gateway"])
    state = load_state()  # pick up anything saved meanwhile
    for (ip, mac) in sorted(targets, key=lambda t: ipaddress.ip_address(t[0])):
        ident = idents[mac]
        if mac in state["devices"]:
            state["devices"][mac]["ident"] = ident
        print(f"{ip:15} {mac}  {ident.get('category') or '?':15} {ident['description']}"
              f"{'  [' + ident['suggested_name'] + ']' if ident.get('suggested_name') else ''}")
        if args.mac != "all":
            for line in ident.get("evidence", []):
                print(f"    - {line}")
    save_state(state)


def cmd_update_vendors(args):
    print(identify.update_vendors(force=args.force))


def cmd_baseline(args):
    """Accept the current network as normal: router MAC, DNS, devices and listening ports."""
    state = load_state()
    state["network"] = {}
    state["flags"] = {k: v for k, v in state["flags"].items() if k == "noadmin_noted"}
    for d in state["devices"].values():
        d["trusted"] = d["trusted"] or not d.get("blocked")
    for l in state["listeners"].values():
        l["trusted"] = True
    args.no_toast = True
    do_scan(args, state, accept=True)
    save_state(state)
    print("Baseline saved: current router, DNS, devices and listening ports are now treated as normal.")


def main():
    os.system("")  # enable ANSI colours in the Windows console
    if sys.platform != "win32":
        sys.exit("netmon currently supports Windows only.")
    p = argparse.ArgumentParser(description="Home network intrusion monitor for Windows.")
    p.add_argument("--no-toast", action="store_true", help="don't show desktop notifications")
    p.add_argument("--no-identify", action="store_true", help="skip identifying new devices during scans")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan", help="run all checks once").set_defaults(func=cmd_scan)
    w = sub.add_parser("watch", help="scan repeatedly")
    w.add_argument("--interval", type=int, default=300, help="seconds between scans (default 300)")
    w.set_defaults(func=cmd_watch)
    sub.add_parser("devices", help="list known devices").set_defaults(func=cmd_devices)
    sub.add_parser("listeners", help="list programs accepting connections on this PC").set_defaults(func=cmd_listeners)
    t = sub.add_parser("trust", help="mark a device as yours")
    t.add_argument("mac", help="MAC address, or 'all' for every unknown device")
    t.add_argument("--name", help="friendly name, e.g. \"Kitchen speaker\"")
    t.set_defaults(func=cmd_trust)
    f = sub.add_parser("forget", help="remove a device from the inventory")
    f.add_argument("mac")
    f.set_defaults(func=cmd_forget)
    sub.add_parser("baseline", help="accept the current network state as normal").set_defaults(func=cmd_baseline)
    i = sub.add_parser("identify", help="work out what a device is (or 'all')")
    i.add_argument("mac", help="MAC address, or 'all' for every device online now")
    i.set_defaults(func=cmd_identify)
    u = sub.add_parser("update-vendors", help="refresh the MAC manufacturer list (weekly at most)")
    u.add_argument("--force", action="store_true")
    u.set_defaults(func=cmd_update_vendors)
    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
