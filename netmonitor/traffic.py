"""
traffic - continuous watcher for suspicious network traffic on this PC.

Every few seconds it reads the TCP connection table (with the owning program) and
looks for:

  * connections to known botnet / criminal servers (abuse.ch Feodo Tracker, Spamhaus DROP)
  * DNS lookups of known malware domains (abuse.ch URLhaus, needs a free Auth-Key)
  * connections to ports malware favours, and remote-access sessions from the internet
  * services on this PC that people on the internet are connecting to (port forwarding / UPnP)
  * "beaconing": an unsigned program calling the same server at a steady rhythm
  * unsigned programs, or programs running from Temp/Downloads, talking to the internet
  * this PC suddenly contacting many machines (worm or scanner behaviour)
  * another machine probing several services on this PC (port scan)

With [traffic] packet_sensor = true and Wireshark installed, sniffer.py also reads every
DNS lookup and the site name of each HTTPS connection off the wire (see sniffer.py).

Alerts are stored with netmon's other alerts (shown in the Network Devices app) and
raise desktop notifications.

    python traffic.py                 run the watcher (normally started hidden at logon)
    python traffic.py status          show what it's seeing
    python traffic.py update-lists    refresh threat lists now
    python traffic.py ignore NAME     stop program alerts for a program (name or full path)
    python traffic.py unignore NAME
"""
from __future__ import annotations

import argparse
import atexit
import ipaddress
import os
import statistics
import sys
import time
from collections import defaultdict, deque
from datetime import datetime

from .core import config, store
from .core.util import RESET, SEV_COLOR, is_loopback, is_public, now_iso
from .platform import current as plat
from .scan import REMOTE_ADMIN_PORTS, SUSPICIOUS_REMOTE_PORTS
from .sniffer import PacketSensor, find_tshark, interface_names
from .threats import Threats, abusech_key, key_file, refresh_lists

WEB_PORTS = {53, 80, 123, 443, 853, 8080, 8443, 5228, 3478, 19302}
ACTIVE = {"SYN_SENT", "SYN_RCVD", "ESTABLISHED"}
HEARTBEAT_STALE = 90  # seconds: older than this and the watcher counts as stopped
MAX_PROGRAMS = 400

# netmon's own scans and device probes run in Python. Store Python's process is named
# like "pythonw3.13", so match the prefix.
SELF_SCANNER_PREFIX = "python"


def is_self_scanner(name: str) -> bool:
    return name.lower().startswith(SELF_SCANNER_PREFIX)


def first_start() -> str:
    """When the watcher first ran (its learning period counts from here)."""
    t = store.get_kv("traffic", {})
    if not t.get("first_start"):
        t["first_start"] = now_iso()
        store.set_kv("traffic", t)
    return t["first_start"]


class Watcher:
    def __init__(self, toasts: bool = True):
        self.interval = config.get("traffic", "interval")
        self.save_every = config.get("traffic", "save_every")
        self.dns_every = config.get("traffic", "dns_every")
        self.learning_secs = config.get("traffic", "learning_minutes") * 60
        self.alert_repeat = config.get("traffic", "alert_repeat_hours") * 3600
        self.fanout_limit = config.get("traffic", "fanout_limit")
        self.lan_sweep_limit = config.get("traffic", "lan_sweep_limit")
        self.inscan_ports = config.get("traffic", "inscan_ports")

        self.programs: dict[str, dict] = store.load_programs()
        self.flags: dict[str, str] = store.load_flags("traffic")
        self.first_start = first_start()
        self.ignore: set[str] = {i.lower() for i in store.ignored()}
        self.toasts = toasts and config.get("notify", "desktop")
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
        self.sensor: PacketSensor | None = None
        self.sensor_status = "off"

    # --- helpers
    def alert(self, sev: str, msg: str, key: str) -> None:
        last = self.flags.get(key)
        if last and time.time() - datetime.fromisoformat(last).timestamp() < self.alert_repeat:
            return
        self.flags[key] = now_iso()
        store.add_alert(sev, "Traffic", msg)
        if sys.stdout:
            print(f"{SEV_COLOR.get(sev, '')}[{sev}]{RESET} {msg}", flush=True)
        if sev in ("HIGH", "MEDIUM"):
            self.pending_toasts.append((sev, msg))

    def flush_toasts(self) -> None:
        if not self.pending_toasts or not self.toasts or time.time() - self.last_toast < 60:
            return
        worst = next((m for s, m in self.pending_toasts if s == "HIGH"), self.pending_toasts[0][1])
        n = len(self.pending_toasts)
        plat.toast(f"netmon: suspicious traffic{f' ({n} alerts)' if n > 1 else ''}", worst)
        self.pending_toasts.clear()
        self.last_toast = time.time()

    def proc(self, pid: int) -> tuple[str, str]:
        if pid not in self.pids:
            path = plat.process_path(pid) if pid not in plat.SYSTEM_PIDS else ""
            name = plat.program_name(path) if path else plat.SYSTEM_PIDS.get(pid, "")
            if not name:  # protected process we can't open without admin: look its name up
                if pid not in self.task_names and time.time() - self.task_names_at > 30:
                    self.task_names, self.task_names_at = plat.process_names(), time.time()
                name = self.task_names.get(pid, "")
                path = plat.service_path(pid, name)
            self.pids[pid] = (path, name)
        return self.pids[pid]

    def ignored(self, path: str, name: str) -> bool:
        ig = self.ignore
        return path.lower() in ig or name.lower() in ig or (name + ".exe").lower() in ig

    def in_lan(self, ip: str) -> bool:
        try:
            return self.subnet is not None and ipaddress.ip_address(ip) in self.subnet
        except ValueError:
            return False

    def program_record(self, path: str, name: str) -> dict:
        key = path or name
        if key not in self.programs:
            self.programs[key] = {"name": name, "path": path, "first_seen": now_iso(), "signature": None,
                                  "risky": bool(path) and plat.risky_location(path), "remotes": []}
        return self.programs[key]

    def verified_signed(self, path: str, name: str) -> bool:
        """Has a valid digital signature that we actually checked (not just 'unreadable')."""
        if not path:
            return False
        rec = self.program_record(path, name)
        return not rec["risky"] and (rec.get("signature") or {}).get("status") == "Valid"

    @staticmethod
    def trusted(rec: dict) -> bool | None:
        """True: signed and in a normal place. None: not checked yet / unreadable."""
        if not rec["path"]:
            return True  # protected system process (we can't open it without admin)
        if rec["risky"]:
            return False
        sig = rec.get("signature")
        return None if sig is None else sig.get("status") == "Valid"

    # --- network context
    def refresh_context(self) -> None:
        net = store.network()
        try:
            self.subnet = ipaddress.ip_network(net["subnet"]) if net.get("subnet") else None
        except ValueError:
            self.subnet = None
        self.local_ips = {net.get("local_ip", ""), "127.0.0.1", "::1", "0.0.0.0", "::"}
        self.ignore = {i.lower() for i in store.ignored()}

    # --- one pass over the connection table
    def tick(self, conns: list[dict] | None = None) -> None:
        now = time.time()
        conns = plat.connections() if conns is None else conns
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
            if ra in self.local_ips or is_loopback(ra):
                continue
            inbound = lp in listen_ports and c["state"] != "SYN_SENT"
            public = is_public(ra)
            internet += public
            who = plat.display_name(path, name)

            # Known-bad destinations.
            if public:
                hit = self.threats.ip_hit(ra)
                # An ignored program is still reported unless it is also verified-signed, so
                # ignoring an unsigned app can't hide a real connection to a criminal server.
                if hit and not (self.ignored(path, name) and self.verified_signed(path, name)):
                    self.alert("HIGH", f"{who} is {'receiving a connection from' if inbound else 'connected to'} "
                                       f"{ra}:{rp if not inbound else lp}, a {hit}. If you don't recognise this, "
                                       "disconnect the PC from the network and run a malware scan.",
                               f"threat:{name}:{ra}")

            if not inbound:
                # Device identification probes ports like Telnet on your own devices: only
                # skip that for Python on the LAN; Python reaching them on the internet still alerts.
                if rp in SUSPICIOUS_REMOTE_PORTS and not (is_self_scanner(name) and self.in_lan(ra)):
                    self.alert("HIGH", f"{who} opened a connection to {ra}:{rp} "
                                       f"({SUSPICIOUS_REMOTE_PORTS[rp]}); legitimate software rarely uses it.",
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
                    if lp in REMOTE_ADMIN_PORTS:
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
                                              and is_public(c["ra"])})}

    def learning(self) -> bool:
        return time.time() - datetime.fromisoformat(self.first_start).timestamp() < self.learning_secs

    def check_programs(self, recs: list[dict]) -> None:
        todo = {r["path"] for r in recs if r["path"] and r.get("signature") is None}
        if todo:
            for path, sig in plat.check_signatures(sorted(todo)).items():
                for r in recs:
                    if r["path"] == path:
                        r["signature"] = sig
        learning = self.learning()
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
            elif (len(hosts) >= self.fanout_limit and not self.ignored("", who.removesuffix(".exe"))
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
            elif len(hosts) >= self.lan_sweep_limit and not self.ignored("", who.removesuffix(".exe")):
                self.alert("MEDIUM", f"{who} contacted {len(hosts)} devices on your home network in the last "
                                     "minute (a network sweep). Fine if it's a tool you ran; otherwise suspicious.",
                           f"lansweep:{who}")
        for ra, ports in list(self.inbound.items()):
            for p in [p for p, t in ports.items() if now - t > 60]:
                del ports[p]
            if not ports:
                del self.inbound[ra]
            elif len(ports) >= self.inscan_ports:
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
        self.dns_status, rows = plat.dns_cache()
        for name, value in rows:
            self.check_lookup(name, [value])

    def check_lookup(self, name: str, values: list[str]) -> None:
        """One DNS lookup, from the DNS cache or the packet sensor, against the threat lists."""
        hit = self.threats.domain_hit(name) if self.threats.domains else ""
        if hit:
            self.alert("HIGH", f"This PC looked up {name}, a known malware-distribution domain (URLhaus). "
                               "Something on this PC may be trying to download malware.", f"dns:{hit}")
        for value in values:
            if value and is_public(value):
                why = self.threats.ip_hit(value)
                if why:
                    self.alert("HIGH", f"This PC looked up {name}, which points to {value}, a {why}.",
                               f"dnsip:{name}:{value}")

    # --- packet sensor (optional: Wireshark's tshark)
    def start_sensor(self) -> None:
        if not config.get("traffic", "packet_sensor"):
            self.sensor_status = "off"
            return
        tshark = find_tshark(config.get("traffic", "tshark"))
        if not tshark:
            self.sensor_status = "tshark not found (install Wireshark, or set [traffic] tshark)"
            return
        interfaces = self.sensor_interfaces()
        if not interfaces:
            self.sensor_status = "no connected network adapter"
            return
        self.sensor = PacketSensor(tshark, interfaces, config.data_dir() / "tshark", plat.connections,
                                   lambda pid: "" if pid in plat.SYSTEM_PIDS else plat.process_path(pid))
        atexit.register(self.sensor.stop)
        try:
            self.sensor.start()
            self.sensor_status = "starting"
        except OSError as e:
            self.sensor_status = f"error: {e}"

    @staticmethod
    def sensor_interfaces() -> list[str]:
        return interface_names(config.get("traffic", "capture_interfaces")) or plat.capture_interfaces()

    def refresh_sensor(self) -> None:
        """Follow adapters coming and going (a VPN connecting, say) when watching all of them."""
        if not self.sensor or interface_names(config.get("traffic", "capture_interfaces")):
            return
        interfaces = plat.capture_interfaces()
        if interfaces and sorted(interfaces) != sorted(self.sensor.interfaces):
            self.sensor.restart(interfaces)

    def check_packets(self, events: list[dict] | None = None) -> None:
        if events is None:
            if not self.sensor:
                return
            events = self.sensor.poll()
            self.sensor_status = self.sensor.status
        for ev in events:
            if ev["kind"] == "dns":
                self.check_lookup(ev["name"], ev["answers"])
            elif ev["kind"] == "tls":
                self.check_site(ev)

    def check_site(self, ev: dict) -> None:
        """A program asked for an HTTPS site by name (TLS SNI)."""
        pid, path = ev.get("pid"), ev.get("path") or ""
        if path:
            name = plat.program_name(path)
        else:
            path, name = self.proc(pid) if pid else ("", "")
        if name:
            who = plat.display_name(path, name)
        elif pid:
            who = f"A program that has since closed (process {pid})"
        else:
            who = "Something on this PC (a program that has since closed, or a virtual machine)"
        site, dst = ev["name"], ev["dst"]
        if name and is_public(dst):
            rec = self.program_record(path, name)
            if site not in rec.setdefault("sites", []):
                rec["sites"] = (rec["sites"] + [site])[-20:]
        hit = self.threats.domain_hit(site) if self.threats.domains else ""
        # As for known-bad servers, ignoring an unsigned program doesn't hide this.
        if hit and not (name and self.ignored(path, name) and self.verified_signed(path, name)):
            self.alert("HIGH", f"{who} opened an encrypted connection to {site} ({dst}), a known "
                               "malware-distribution domain (URLhaus). If you don't recognise this, disconnect "
                               "the PC from the network and run a malware scan.", f"site:{name}:{hit}")

    def save(self) -> None:
        cutoff = time.time() - 30 * 86400
        self.flags = {k: v for k, v in self.flags.items() if datetime.fromisoformat(v).timestamp() > cutoff}
        if len(self.programs) > MAX_PROGRAMS:  # keep the most recently active
            keep = sorted(self.programs, key=lambda k: self.programs[k].get("last_seen", ""),
                          reverse=True)[:MAX_PROGRAMS]
            self.programs = {k: self.programs[k] for k in keep}
        self.ignore = {i.lower() for i in store.ignored()}  # pick up `ignore` from the command line / app
        status = {"heartbeat": now_iso(), "pid": os.getpid(), "interval": self.interval,
                  "stats": self.stats, "lists": self.threats.summary(), "dns_status": self.dns_status,
                  "sensor_status": self.sensor_status,
                  "sensor_counts": dict(self.sensor.counts) if self.sensor else {},
                  "elevated": plat.is_admin(), "first_start": self.first_start}
        store.save_traffic(self.programs, self.flags, status)

    def run(self) -> None:
        self.refresh_context()
        refresh_lists()
        self.threats.load()
        self.start_sensor()
        last_save = last_dns = last_lists = last_ctx = 0.0
        while True:
            started = time.time()
            try:
                self.tick()
                self.check_packets()
                if started - last_dns >= self.dns_every:
                    self.check_dns()
                    last_dns = started
                if started - last_lists >= 3600:
                    if any(v == "ok" for v in refresh_lists().values()):
                        self.threats.load()
                    last_lists = started
                if started - last_ctx >= 300:
                    self.refresh_context()
                    self.refresh_sensor()
                    last_ctx = started
                self.flush_toasts()
                if started - last_save >= self.save_every:
                    self.save()
                    last_save = started
            except Exception as e:  # keep watching whatever happens
                try:
                    store.add_alert("INFO", "Traffic", f"Traffic watcher error (continuing): {e!r}")
                except Exception:
                    pass
                time.sleep(30)
            time.sleep(max(0.5, self.interval - (time.time() - started)))


# ----------------------------------------------------------------------------- status

def status() -> dict:
    """The watcher's last heartbeat, as the dashboard and `status` show it."""
    t = store.get_kv("traffic_status", {})
    hb = t.get("heartbeat")
    try:
        age = time.time() - datetime.fromisoformat(hb).timestamp() if hb else None
    except ValueError:
        age = None
    return {"running": age is not None and age < HEARTBEAT_STALE, "heartbeat": hb, "stats": t.get("stats", {}),
            "lists": t.get("lists", {}), "dns_status": t.get("dns_status", ""),
            "sensor_status": t.get("sensor_status", "off"), "sensor_counts": t.get("sensor_counts", {}),
            "ignored": store.ignored(), "first_start": t.get("first_start") or store.get_kv("traffic", {}).get("first_start")}


# ----------------------------------------------------------------------------- commands

def cmd_run(args):
    if not plat.single_instance("netmon-traffic-watcher"):
        if sys.stdout:
            print("The traffic watcher is already running.")
        return
    if sys.stdout:
        print(f"Watching this PC's traffic every {config.get('traffic', 'interval')}s. Ctrl+C to stop.")
    try:
        Watcher(toasts=not args.no_toast).run()
    except KeyboardInterrupt:
        print("\nStopped.")


def cmd_status(args):
    s = status()
    if not s["heartbeat"]:
        print("The traffic watcher hasn't run yet.")
        return
    print(f"Watcher: {'RUNNING' if s['running'] else 'NOT RUNNING'} (last heartbeat {s['heartbeat']})")
    st, ls = s["stats"], s["lists"]
    print(f"Connections: {st.get('connections', 0)} active, {st.get('internet', 0)} to the internet, "
          f"{st.get('programs_online', 0)} programs online")
    print(f"Threat lists: {ls.get('feodo_ips', 0)} botnet IPs, {ls.get('drop_ranges', 0)} criminal ranges, "
          f"{ls.get('malware_domains', 0)} malware domains"
          f"{'' if ls.get('urlhaus_key') else ' (add an abuse.ch Auth-Key to enable)'}")
    print(f"DNS lookup checks: {s['dns_status'] or '?'}")
    sc = s["sensor_counts"]
    print(f"Packet sensor: {s['sensor_status']}"
          + (f" ({sc.get('dns', 0)} DNS lookups, {sc.get('tls', 0)} HTTPS site names read)" if sc else ""))
    ignore = {i.lower() for i in s["ignored"]}
    unsigned = [p for p in store.load_programs().values()
                if p.get("risky") or (p.get("signature") and p["signature"].get("status") != "Valid")]
    if unsigned:
        print("\nUnsigned programs seen talking to the internet:")
        for p in sorted(unsigned, key=lambda p: p.get("last_seen", ""), reverse=True)[:25]:
            flag = " [IGNORED]" if p["name"].lower() in ignore else ""
            print(f"  {p.get('last_seen', '')[:16]}  {p['path'] or p['name']}{flag}")
    if s["ignored"]:
        print(f"\nIgnored: {', '.join(s['ignored'])}")


def cmd_update_lists(args):
    results = refresh_lists(force=True)
    t = Threats()
    t.load()
    for k, v in results.items():
        print(f"{k}: {v}")
    print(f"Loaded {len(t.feodo)} botnet IPs, {len(t.drop)} criminal ranges, {len(t.domains)} malware domains.")
    if not abusech_key():
        print(f"Malware-domain checks are off. Get a free Auth-Key at https://auth.abuse.ch/ and save it in {key_file()}")


def cmd_ignore(args, add=True):
    store.set_ignored(args.name, add)
    print(("Ignoring " if add else "No longer ignoring ") + args.name)


def main(argv=None):
    os.system("")
    p = argparse.ArgumentParser(prog="traffic.py", description="Watch this PC's network traffic for suspicious activity.")
    p.add_argument("--no-toast", action="store_true")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("status")
    sub.add_parser("update-lists")
    for name in ("ignore", "unignore"):
        sp = sub.add_parser(name)
        sp.add_argument("name", help="program name (e.g. foo or foo.exe) or full path")
    args = p.parse_args(argv)
    {"status": cmd_status, "update-lists": cmd_update_lists, "ignore": lambda a: cmd_ignore(a, True),
     "unignore": lambda a: cmd_ignore(a, False)}.get(args.cmd, cmd_run)(args)
