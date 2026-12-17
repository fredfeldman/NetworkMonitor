"""
Network Devices - a local dashboard for netmon: devices, live traffic, this PC and alerts.

    python app.py            (or double-click the "Network Devices" shortcut)

Starts a small web server on http://127.0.0.1:8765 (this PC only), opens it in an
app window, and shuts itself down a couple of minutes after the window is closed.
"""
from __future__ import annotations

import ipaddress
import json
import sys
import threading
import time
from argparse import Namespace
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import identify, router, scan, traffic
from ..core import config, store
from ..core.util import is_loopback, is_public, normalize_mac, now_iso, random_mac
from ..platform import current as plat
from ..threats import Threats

ICON_FILE = config.ROOT / "netmon.ico"
UI_FILE = Path(__file__).resolve().parent / "ui.html"
STATUS_VALUES = {"trusted", "unknown", "blocked"}
TASK_NAMES = ["netmon", "netmon-traffic"]

scan_lock = threading.Lock()
scan_info = {"running": False, "error": None}
identifying: set[str] = set()
last_request = time.monotonic()
task_info: dict = {"tasks": [], "at": None}
router_info = {"checking": False}
router_lock = threading.Lock()


# --------------------------------------------------------------------------- data

def snapshot() -> dict:
    scan_times = store.scan_info()
    last_scan = scan_times.get("last_scan") or ""
    scan_started = scan_times.get("scan_started") or ""
    net = store.network()
    devices = []
    for mac, d in store.load_devices().items():
        devices.append({
            "mac": mac,
            "ip": d.get("last_ip", ""),
            "ips": d.get("ips", []),
            "name": d.get("name", ""),
            "hostname": d.get("hostname", ""),
            "category": d.get("category", ""),
            "notes": d.get("notes", ""),
            "status": "blocked" if d.get("blocked") else "trusted" if d.get("trusted") else "unknown",
            "first_seen": d.get("first_seen", ""),
            "last_seen": d.get("last_seen", ""),
            "online": bool(scan_started) and d.get("last_seen") == scan_started,
            "random": random_mac(mac),
            "router": mac == net.get("gateway_mac"),
            "ident": d.get("ident"),
            "identifying": mac in identifying,
        })
    listeners = [{"port": l.get("port"), "proc": l.get("proc"), "trusted": l.get("trusted", False),
                  "first_seen": l.get("first_seen", ""), "last_seen": l.get("last_seen", ""),
                  "active": bool(scan_started) and l.get("last_seen", "") >= scan_started}
                 for l in store.load_listeners().values()]
    manuf = identify.manuf_file()
    return {
        "devices": devices,
        "listeners": sorted(listeners, key=lambda l: l["port"] or 0),
        "network": {"gateway_ip": net.get("gateway_ip", ""), "gateway_mac": net.get("gateway_mac", ""),
                    "dns": net.get("dns", []), "subnet": net.get("subnet", ""), "local_ip": net.get("local_ip", "")},
        "system": {"tasks": task_info["tasks"], "tasks_at": task_info["at"],
                   "vendors_updated": datetime.fromtimestamp(manuf.stat().st_mtime).isoformat(timespec="seconds")
                   if manuf.exists() else None,
                   "logon_check": bool(scan_times.get("last_logon_check"))},
        "alerts": store.read_alerts(),
        "last_scan": last_scan,
        "gateway": net.get("gateway_ip", ""),
        "scanning": scan_info["running"],
        "traffic": traffic.status(),
        "router": {**router.load_status(), "configured": router.configured(),
                   "checking": router_info["checking"]},
        "scan_error": scan_info["error"],
    }


def refresh_tasks_forever() -> None:
    """Scheduled-task health, refreshed every minute (too slow to look up per request)."""
    while True:
        data = plat.scheduled_tasks(TASK_NAMES)
        if data is not None:
            task_info.update(tasks=data, at=now_iso())
        time.sleep(60)


_threats = Threats()
_proc_cache: dict[int, tuple[str, str]] = {}
_task_names: dict = {"names": {}, "at": 0.0}


def _proc(pid: int) -> tuple[str, str]:
    if pid not in _proc_cache:
        path = plat.process_path(pid) if pid not in plat.SYSTEM_PIDS else ""
        name = plat.program_name(path) if path else plat.SYSTEM_PIDS.get(pid, "")
        if not name:
            if time.time() - _task_names["at"] > 30:
                _task_names.update(names=plat.process_names(), at=time.time())
            name = _task_names["names"].get(pid, "") or f"PID {pid}"
            path = plat.service_path(pid, name)
        _proc_cache[pid] = (path, name)
    return _proc_cache[pid]


def live_traffic() -> dict:
    """This PC's connections right now, grouped by program."""
    if time.time() - _threats.loaded_at > 3600:
        _threats.load()
    conns = plat.connections()
    alive = {c["pid"] for c in conns}
    for pid in [p for p in _proc_cache if p not in alive]:
        del _proc_cache[pid]
    names = {d.get("last_ip"): (d.get("name") or (d.get("ident") or {}).get("suggested_name") or "")
             for d in store.load_devices().values()}
    net = store.network()
    try:
        subnet = ipaddress.ip_network(net.get("subnet") or "0.0.0.0/32")
    except ValueError:
        subnet = ipaddress.ip_network("0.0.0.0/32")
    local_ip = net.get("local_ip", "")
    ignore = {i.lower() for i in store.ignored()}
    known = store.load_programs()
    listen = {c["lp"] for c in conns if c["state"] == "LISTEN"}
    groups: dict[str, dict] = {}
    for c in conns:
        if c["state"] not in traffic.ACTIVE or is_loopback(c["ra"]) or c["ra"] == local_ip:
            continue
        path, name = _proc(c["pid"])
        g = groups.setdefault(path or name, {"name": name, "path": path, "connections": 0, "internet": 0,
                                             "lan": 0, "incoming": 0, "remotes": {}, "flags": []})
        ra, rp, lp = c["ra"], c["rp"], c["lp"]
        inbound = lp in listen and c["state"] != "SYN_SENT"
        public = is_public(ra)
        try:
            in_lan = ipaddress.ip_address(ra) in subnet
        except ValueError:
            in_lan = False
        g["connections"] += 1
        g["internet"] += public
        g["lan"] += in_lan
        g["incoming"] += inbound
        who = names.get(ra) or ra
        key = f"{who} → this PC :{lp}" if inbound else f"{who}:{rp}"
        g["remotes"][key] = g["remotes"].get(key, 0) + 1
        if public and (hit := _threats.ip_hit(ra)):
            g["flags"].append(f"{ra}: {hit}")
        if not inbound and rp in scan.SUSPICIOUS_REMOTE_PORTS:
            g["flags"].append(f"port {rp}: {scan.SUSPICIOUS_REMOTE_PORTS[rp]}")
        if inbound and public:
            g["flags"].append(f"incoming from the internet ({ra} on port {lp})")
    programs = []
    for key, g in groups.items():
        rec = known.get(key) or {}
        sig = rec.get("signature") or {}
        g["signature"] = sig.get("status") or ("System" if not g["path"] else "Not checked")
        g["signer"] = sig.get("signer", "")
        g["risky"] = bool(g["path"]) and plat.risky_location(g["path"])
        g["ignored"] = g["name"].lower() in ignore or g["path"].lower() in ignore
        g["remotes"] = sorted(g["remotes"].items(), key=lambda kv: -kv[1])[:12]
        g["flags"] = sorted(set(g["flags"]))
        programs.append(g)
    programs.sort(key=lambda g: (-len(g["flags"]), -g["internet"], -g["connections"], g["name"].lower()))
    return {"at": now_iso(), "programs": programs,
            "totals": {"connections": sum(g["connections"] for g in programs),
                       "internet": sum(g["internet"] for g in programs),
                       "lan": sum(g["lan"] for g in programs),
                       "incoming": sum(g["incoming"] for g in programs),
                       "programs": len(programs)}}


# --------------------------------------------------------------------------- actions

def run_router_check() -> None:
    if not router_lock.acquire(blocking=False):
        return
    router_info["checking"] = True
    try:
        router.check()
    except Exception as e:  # never let a router problem take the app down
        router.save_status({"configured": True, "ok": False, "error": f"check failed: {e}", "checked": now_iso()})
    finally:
        router_info["checking"] = False
        router_lock.release()


def start_router_check() -> None:
    threading.Thread(target=run_router_check, daemon=True).start()


def router_poller() -> None:
    every = config.get("router", "check_minutes") * 60
    while True:
        if router.configured():
            st = router.load_status()
            try:
                age = time.time() - datetime.fromisoformat(st["checked"]).timestamp()
            except (KeyError, TypeError, ValueError):
                age = None
            if age is None or age > every:
                run_router_check()
        time.sleep(60)


def save_router_login(body: dict) -> None:
    user = str(body.get("user", "")).strip()[:64]
    password = str(body.get("password", ""))[:128]
    if not user or not password:
        raise ValueError("missing login")
    host = store.network().get("gateway_ip") or scan.get_network()["gateway"]
    router.save_login(user, password, host)
    start_router_check()


def set_ignore(body: dict) -> None:
    name = str(body.get("name", "")).strip()[:300]
    if not name:
        raise ValueError("no name")
    store.set_ignored(name, bool(body.get("ignore")))


def update_device(body: dict) -> None:
    mac = normalize_mac(str(body.get("mac", "")))
    fields = {}
    for field, limit in (("name", 60), ("category", 30), ("notes", 500)):
        if field in body:
            fields[field] = str(body[field]).strip()[:limit]
    status = body.get("status")
    if status is not None:
        if status not in STATUS_VALUES:
            raise ValueError("bad status")
        fields["trusted"] = status == "trusted"
        fields["blocked"] = status == "blocked"
    if not store.update_device(mac, **fields):
        raise KeyError(mac)


def forget_device(body: dict) -> None:
    mac = normalize_mac(str(body.get("mac", "")))
    if not store.forget_device(mac):
        raise KeyError(mac)


def run_identify(mac: str) -> None:
    try:
        dev = store.get_device(mac)
        net = store.network()
        local_ip = net.get("local_ip") or scan.get_network()["ip"]
        ident = identify.identify_devices([(dev.get("last_ip", ""), mac)], local_ip,
                                          net.get("gateway_ip", ""))[mac]
        store.set_ident(mac, ident)
    except (Exception, SystemExit):
        pass
    finally:
        identifying.discard(mac)


def start_identify(body: dict) -> None:
    mac = normalize_mac(str(body.get("mac", "")))
    if store.get_device(mac) is None:
        raise KeyError(mac)
    if mac not in identifying:
        identifying.add(mac)
        threading.Thread(target=run_identify, args=(mac,), daemon=True).start()


def run_scan() -> None:
    try:
        scan.run_scan(Namespace(no_toast=True, no_identify=False))
        scan_info["error"] = None
    except SystemExit as e:  # the scan exits when there's no network
        scan_info["error"] = str(e)
    except Exception as e:
        scan_info["error"] = f"Scan failed: {e}"
    finally:
        scan_info["running"] = False
        scan_lock.release()


def start_scan() -> bool:
    if not scan_lock.acquire(blocking=False):
        return False
    scan_info["running"] = True
    threading.Thread(target=run_scan, daemon=True).start()
    return True


# --------------------------------------------------------------------------- http

class Handler(BaseHTTPRequestHandler):
    server_version = "netmon-app"

    def log_message(self, *args):  # no console under pythonw
        pass

    def _host_ok(self) -> bool:
        # Blocks DNS-rebinding: only answer requests addressed to this machine.
        host, port = self.server.server_address[:2]
        return self.headers.get("Host", "") in (f"{host}:{port}", f"localhost:{port}")

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self):
        global last_request
        last_request = time.monotonic()
        if not self._host_ok():
            return self._send(403, b"forbidden", "text/plain")
        if self.path in ("/", "/index.html"):
            return self._send(200, UI_FILE.read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/state":
            return self._json(200, snapshot())
        if self.path == "/api/traffic":
            return self._json(200, live_traffic())
        if self.path == "/favicon.ico" and ICON_FILE.exists():
            return self._send(200, ICON_FILE.read_bytes(), "image/x-icon")
        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        global last_request
        last_request = time.monotonic()
        # The custom header + JSON type force a CORS preflight, which we never
        # answer, so other websites can't drive this API from your browser.
        if (not self._host_ok() or self.headers.get("X-Netmon") != "1"
                or not self.headers.get("Content-Type", "").startswith("application/json")):
            return self._send(403, b"forbidden", "text/plain")
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 10_000)
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
            if self.path == "/api/device":
                update_device(body)
            elif self.path == "/api/forget":
                forget_device(body)
            elif self.path == "/api/identify":
                start_identify(body)
            elif self.path == "/api/router/login":
                save_router_login(body)
            elif self.path == "/api/router/check":
                start_router_check()
            elif self.path == "/api/router/forget":
                router.forget_login()
            elif self.path == "/api/traffic/ignore":
                set_ignore(body)
                return self._json(200, live_traffic())
            elif self.path == "/api/scan":
                if not start_scan():
                    return self._json(409, {"error": "A scan is already running."})
            else:
                return self._send(404, b"not found", "text/plain")
        except KeyError:
            return self._json(404, {"error": "Device not found."})
        except (ValueError, json.JSONDecodeError):
            return self._json(400, {"error": "Bad request."})
        self._json(200, snapshot())


# --------------------------------------------------------------------------- launch

def idle_watchdog(server: ThreadingHTTPServer) -> None:
    idle = config.get("dashboard", "idle_shutdown")
    while True:
        time.sleep(15)
        if time.monotonic() - last_request > idle and not scan_info["running"] and not identifying:
            server.shutdown()
            return


class Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second copy bind the same port, so turn it off:
    # then a second launch fails to bind and just opens a window on the first one.
    allow_reuse_address = False
    daemon_threads = True


def main(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    no_window = "--no-window" in argv
    host, port = config.get("dashboard", "host"), config.get("dashboard", "port")
    url = f"http://{host}:{port}/"
    try:
        server = Server((host, port), Handler)
    except OSError:  # already running: just show it
        if not no_window:
            plat.open_app_window(url)
        return
    threading.Thread(target=idle_watchdog, args=(server,), daemon=True).start()
    threading.Thread(target=refresh_tasks_forever, daemon=True).start()
    threading.Thread(target=router_poller, daemon=True).start()
    if not no_window:
        plat.open_app_window(url)
    if sys.stdout:
        print(f"Network Devices running at {url} (stops a few minutes after the window closes)")
    server.serve_forever()
