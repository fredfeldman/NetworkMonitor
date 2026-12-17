"""
netmon scan - periodic checks of the home network and this computer.

  * unknown devices joining the network
  * ARP spoofing / man-in-the-middle (gateway MAC changes, MAC conflicts)
  * DNS server hijacking (DNS settings changed)
  * new programs listening for incoming connections on this computer
  * risky services exposed on this computer or on the router (Telnet, RDP, VNC ...)
  * connections to ports commonly used by malware / remote-access trojans
  * remote-admin sessions coming in from the internet
  * bursts of failed logons (needs an elevated prompt)

Run `python netmon.py --help` for commands.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta

from . import identify
from .core import config, store
from .core.alerts import Alerts
from .core.util import RESET, SEV_COLOR, ip_sort_key, is_loopback, is_public, normalize_mac, now_iso, random_mac
from .platform import current as plat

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
# internet is logged into this computer.
REMOTE_ADMIN_PORTS = {21, 22, 23, 445, 3389, 5900, 5985, 5986}

# Ports to probe on the router: an open Telnet/FTP admin port is a known weak spot.
ROUTER_RISKY_PORTS = {21: "FTP", 23: "Telnet"}


# --------------------------------------------------------------------------- collectors

def get_network() -> dict:
    """The active connection: alias, ip, subnet (to sweep), gateway, mac, dns."""
    data = plat.get_network()
    if not data:
        sys.exit("Could not find an active network connection with a default gateway.")
    net = ipaddress.ip_interface(f"{data['ip']}/{data['prefix']}").network
    if net.num_addresses > config.get("scan", "max_sweep_hosts"):  # don't sweep huge ranges
        net = ipaddress.ip_interface(f"{data['ip']}/24").network
    return {"alias": data["alias"], "ip": data["ip"], "subnet": str(net), "gateway": data["gateway"],
            "mac": data["mac"], "dns": data["dns"]}


def ping_sweep(subnet: str) -> None:
    """Ping every address so the neighbour table fills up (works even if hosts drop ICMP)."""
    hosts = [str(h) for h in ipaddress.ip_network(subnet).hosts()]
    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(lambda ip: plat.run(plat.ping_cmd(ip, 500), timeout=5), hosts))


def filter_neighbors(pairs: list[tuple[str, str]], subnet: str) -> dict[str, str]:
    """Keep real devices in our subnet: drop broadcast, multicast and empty entries."""
    net = ipaddress.ip_network(subnet)
    found: dict[str, str] = {}
    for ip, mac in pairs:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr not in net or addr == net.broadcast_address:
            continue
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith("01:00:5e"):
            continue
        found[ip] = mac
    return found


def read_arp(subnet: str) -> dict[str, str]:
    return filter_neighbors(plat.read_neighbors(), subnet)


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


def port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# --------------------------------------------------------------------------- checks

def check_devices(state, alerts, net, arp, first_run, idents=None, names=None):
    idents = idents or {}
    devices = state["devices"]
    ts = state["scan_started"]
    if names is None:
        new_ips = [ip for ip, mac in arp.items() if mac not in devices or not devices[mac].get("hostname")]
        names = resolve_names(new_ips)
    for ip, mac in sorted(arp.items(), key=lambda kv: ip_sort_key(kv[0])):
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
        ips_s = ", ".join(sorted(ips, key=ip_sort_key))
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
            alerts.add("MEDIUM", f"{RISKY_LISTEN_PORTS[port]} is open on {plat.SELF_NAME} (TCP {port}, {proc}). "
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
            alerts.add("HIGH", f"Someone on the internet ({ra}) is connected to {plat.SELF_NAME}'s remote-access "
                               f"port {lp} ({proc}). If this isn't you, disconnect from the network now.",
                       key=f"inbound:{ra}:{lp}")
    alerts.clear("conn:")
    alerts.clear("inbound:")


def summarize_logons(events: list[dict], since: datetime) -> tuple[str, str] | None:
    if not events:
        return None
    sources: dict[str, int] = {}
    for e in events:
        src = e.get("ip") or "-"
        sources[src] = sources.get(src, 0) + 1
    summary = ", ".join(f"{ip} x{n}" for ip, n in sorted(sources.items(), key=lambda kv: -kv[1])[:5])
    users = sorted({e.get("user") or "?" for e in events})[:5]
    sev = "HIGH" if len(events) >= 5 else "INFO"
    return sev, (f"{len(events)} failed {plat.LOGON_KIND}(s) since {since:%Y-%m-%d %H:%M} "
                 f"for {', '.join(users)} from {summary}.")


def check_logons(state, alerts):
    last = state.get("last_logon_check")
    since = datetime.fromisoformat(last) if last else datetime.now() - timedelta(hours=1)
    started = datetime.now()
    events = plat.failed_logons(since)
    if events is None:
        if not state["flags"].get("noadmin_noted"):
            if sys.stdout:
                print(f"  (tip: {plat.ELEVATION_TIP})")
            state["flags"]["noadmin_noted"] = now_iso()
        return
    state["last_logon_check"] = started.isoformat(timespec="seconds")
    found = summarize_logons(events, since)
    if found:
        alerts.add(*found)


DISK_FULL_PCT = 90
HOT_C = 80


def check_health(state, alerts, health: dict):
    """The monitor's own machine: a full disk or an overheating, under-powered Pi
    quietly stops it from working."""
    state["health"] = health
    disk = health.get("disk_used_pct")
    if disk is not None and disk >= DISK_FULL_PCT:
        alerts.add("MEDIUM", f"The disk holding netmon's data is {disk:.0f}% full "
                             f"({health.get('disk_free_gb', '?')} GB free). Free some space or netmon will stop "
                             "recording.", key="health:disk")
    temp = health.get("temp_c")
    if temp is not None and temp >= HOT_C:
        alerts.add("MEDIUM", f"{plat.SELF_NAME.capitalize()} is running hot ({temp:.0f} °C). Check its cooler and "
                             "airflow; it slows itself down above 80 °C.", key="health:temp")
    bits = health.get("throttled") or 0
    if bits & 0x10001:
        alerts.add("MEDIUM", f"{plat.SELF_NAME.capitalize()}'s power supply is too weak (under-voltage detected). "
                             "Use the official 27 W USB-C supply; low power causes crashes and corrupted data.",
                   key="health:power")
    alerts.clear("health:")


def check_router(state, alerts, net):
    for port, name in ROUTER_RISKY_PORTS.items():
        if port_open(net["gateway"], port):
            alerts.add("MEDIUM", f"Your router ({net['gateway']}) has {name} open on port {port}. "
                                 "It's an unencrypted admin service; disable it in the router settings.",
                       key=f"router:{port}")
    alerts.clear("router:")


# --------------------------------------------------------------------------- the scan

def do_scan(args, state, accept: bool = False) -> Alerts:
    first_run = accept or not state["devices"]
    alerts = Alerts(state["flags"])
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
    todo = [(ip, mac) for ip, mac in arp.items() if "ident" not in state["devices"].get(mac, {})]
    idents = {}
    if todo and not getattr(args, "no_identify", False):
        print(f"Identifying {len(todo)} device(s) ...", flush=True)
        idents = identify.identify_devices(todo, net["ip"], net["gateway"])
    check_devices(state, alerts, net, arp, first_run, idents)
    check_arp_spoofing(state, alerts, net, arp)
    check_dns(state, alerts, net)
    tcp = plat.get_tcp()
    check_listeners(state, alerts, tcp, first_run)
    check_connections(state, alerts, tcp)
    check_router(state, alerts, net)
    check_logons(state, alerts)
    check_health(state, alerts, plat.health(config.data_dir()))

    state["last_scan"] = now_iso()
    untrusted = [m for m, d in state["devices"].items() if not d.get("trusted")]
    online_untrusted = [m for m in untrusted if arp.get(state["devices"][m].get("last_ip")) == m]
    print(f"Done. {len(alerts.items)} new alert(s); {len(online_untrusted)} unrecognised device(s) online now.")
    if alerts.items and not args.no_toast and config.get("notify", "desktop"):
        worst = "HIGH" if any(s == "HIGH" for s, _ in alerts.items) else alerts.items[0][0]
        if worst != "INFO":
            plat.toast(f"netmon: {len(alerts.items)} network alert(s)", alerts.items[0][1])
    return alerts


def run_scan(args, accept: bool = False) -> Alerts:
    state = store.load_scan_state()
    alerts = do_scan(args, state, accept)
    store.save_scan_state(state)
    return alerts


# --------------------------------------------------------------------------- commands

def cmd_scan(args):
    run_scan(args)


def cmd_watch(args):
    print(f"Watching every {args.interval}s. Press Ctrl+C to stop.")
    try:
        while True:
            run_scan(args)  # reloads each time, so `trust` from another window takes effect
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


def cmd_devices(args):
    devs = store.load_devices()
    if not devs:
        print("No devices recorded yet. Run: python netmon.py scan")
        return
    gw_mac = store.network().get("gateway_mac")
    rows = sorted(devs.items(), key=lambda kv: ip_sort_key(kv[1].get("last_ip") or "0.0.0.0"))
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
    listeners = store.load_listeners()
    if not listeners:
        print("Nothing recorded yet. Run: python netmon.py scan")
        return
    print(f"{'STATUS':9} {'PORT':>6}  PROGRAM")
    for key, l in sorted(listeners.items(), key=lambda kv: kv[1]["port"]):
        status = "trusted" if l.get("trusted") else "NEW"
        print(f"{status:9} {l['port']:>6}  {l['proc']}")


def cmd_trust(args):
    devs = store.load_devices()
    if args.mac == "all":
        targets = [m for m, d in devs.items() if not d.get("trusted") and not d.get("blocked")]
    else:
        targets = [normalize_mac(args.mac)]
    for mac in targets:
        if mac not in devs:
            sys.exit(f"Unknown MAC {mac}. See: python netmon.py devices")
        fields = {"trusted": True, "blocked": False}
        if args.name:
            fields["name"] = args.name
        store.update_device(mac, **fields)
        print(f"Trusted {mac} {devs[mac].get('last_ip', '')} {args.name or devs[mac].get('name', '')}")
    if not targets:
        print("No unknown devices to trust.")


def cmd_forget(args):
    mac = normalize_mac(args.mac)
    if not store.forget_device(mac):
        sys.exit(f"Unknown MAC {mac}")
    print(f"Removed {mac}; it will be reported as new if it shows up again.")


def cmd_identify(args):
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
        dev = store.get_device(mac)
        if not dev:
            sys.exit(f"Unknown MAC {mac}. See: python netmon.py devices")
        targets = [(dev.get("last_ip", ""), mac)]
    print(f"Identifying {len(targets)} device(s) (about 30-60 seconds) ...", flush=True)
    idents = identify.identify_devices(targets, net["ip"], net["gateway"])
    for ip, mac in sorted(targets, key=lambda t: ip_sort_key(t[0])):
        ident = idents[mac]
        store.set_ident(mac, ident)
        print(f"{ip:15} {mac}  {ident.get('category') or '?':15} {ident['description']}"
              f"{'  [' + ident['suggested_name'] + ']' if ident.get('suggested_name') else ''}")
        if args.mac != "all":
            for line in ident.get("evidence", []):
                print(f"    - {line}")


def cmd_update_vendors(args):
    print(identify.update_vendors(force=args.force))


def cmd_baseline(args):
    """Accept the current network as normal: router MAC, DNS, devices and listening ports."""
    store.trust_unblocked_devices()
    store.trust_all_listeners()
    state = store.load_scan_state()
    state["network"] = {}
    state["flags"] = {k: v for k, v in state["flags"].items() if k == "noadmin_noted"}
    args.no_toast = True
    do_scan(args, state, accept=True)
    store.save_scan_state(state)
    print("Baseline saved: current router, DNS, devices and listening ports are now treated as normal.")


def cmd_import_devices(args):
    """Copy your names, notes and trust decisions from another netmon database
    (for example the Windows PC's data/netmon.db) into this one."""
    n_new, n_upd = store.import_devices(args.db, overwrite=args.overwrite)
    print(f"Imported {n_new} new device(s); updated {n_upd} existing one(s)"
          f"{'' if args.overwrite else ' (only where this database had no name, notes or decision yet)'}.")


def main(argv=None):
    os.system("")  # enable ANSI colours in the Windows console
    p = argparse.ArgumentParser(prog="netmon.py", description="Home network intrusion monitor.")
    p.add_argument("--no-toast", action="store_true", help="don't show desktop notifications")
    p.add_argument("--no-identify", action="store_true", help="skip identifying new devices during scans")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("scan", help="run all checks once").set_defaults(func=cmd_scan)
    w = sub.add_parser("watch", help="scan repeatedly")
    w.add_argument("--interval", type=int, default=config.get("scan", "watch_interval"),
                   help="seconds between scans (default 300)")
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
    im = sub.add_parser("import-devices", help="copy device names and decisions from another netmon.db")
    im.add_argument("db", help="path to the other netmon.db (e.g. copied from the Windows PC)")
    im.add_argument("--overwrite", action="store_true", help="replace names/decisions already set here")
    im.set_defaults(func=cmd_import_devices)
    args = p.parse_args(argv)
    args.func(args)
