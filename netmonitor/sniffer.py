"""
sniffer - an optional packet sensor for the traffic watcher, using Wireshark's tshark.

It is off unless [traffic] packet_sensor = true and Wireshark is installed (on Windows
that includes Npcap). When on, it reads two things from the wire:

  * DNS lookups and their answers: every lookup as it happens, not just what is left
    in the DNS cache, and without needing Administrator
  * the site name (TLS SNI) a program asks for when it opens an HTTPS connection,
    matched to the program through the connection table

The capture driver filters the packets, and tshark passes only names, addresses and
ports to Python. Nothing is written to disk. tshark runs with its own empty settings
folder, so the user's Wireshark profile (disabled protocols, name resolution, colouring)
can't change what it reports.
"""
from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable

from .core.util import plain_ip

# DNS over UDP or TCP, plus TCP segments to port 443 whose payload starts with a TLS
# handshake record (0x16): the ClientHello carrying the site name. The IPv6 half assumes
# no extension headers, which is true of ordinary HTTPS traffic.
CAPTURE_FILTER = ("port 53"
                  " or (ip and tcp dst port 443 and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)"
                  " or (ip6 and ip6[6] = 6 and tcp dst port 443"
                  " and ip6[(40 + ((ip6[52] & 0xf0) >> 2)):1] = 0x16)")
DISPLAY_FILTER = "dns or tls.handshake.type == 1"
FIELDS = ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "dns.flags.response",
          "dns.qry.name", "dns.a", "dns.aaaa", "tls.handshake.extensions_server_name"]

UPDATE_MS = 10             # hand packets over quickly, to name short-lived programs in time
RESTART_AFTER = 3600       # tshark keeps per-conversation state: start afresh every hour
SESSION_PACKETS = 50000    # ... and reset its dissection state every this many packets
QUEUE_MAX = 10000          # events waiting for the watcher; more are dropped (and counted)
TABLE_MAX_AGE = 0.5        # seconds a connection-table read is reused to find a program
NOISE = re.compile(r"^(Capturing on |\d+ packets? (captured|dropped))")


def find_tshark(setting: str = "") -> str:
    """The tshark program: the configured path, else PATH, else the usual install folder."""
    if setting:
        return setting if Path(setting).is_file() else ""
    found = shutil.which("tshark")
    if found:
        return found
    if sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramW6432"), r"C:\Program Files"):
            if base and (Path(base) / "Wireshark" / "tshark.exe").is_file():
                return str(Path(base) / "Wireshark" / "tshark.exe")
    return ""


def command(tshark: str, interfaces: list[str]) -> list[str]:
    cmd = [tshark]
    for i in interfaces:
        cmd += ["-i", i]
    cmd += ["-f", CAPTURE_FILTER, "-Y", DISPLAY_FILTER,
            "-l", "-n", "-Q", "-s", "2048", "--update-interval", str(UPDATE_MS),
            "-a", f"duration:{RESTART_AFTER}", "-M", str(SESSION_PACKETS),
            "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in FIELDS:
        cmd += ["-e", f]
    return cmd


def _last(value: str) -> str:
    """tshark joins repeated fields with commas; for tunnelled packets the innermost is last."""
    return value.rsplit(",", 1)[-1] if value else ""


def _ip(value: str) -> str:
    try:
        return plain_ip(value) if value else ""
    except ValueError:
        return ""


def parse_line(line: str) -> dict | None:
    """One line of tshark output -> {"kind": "dns", name, answers, response}
    or {"kind": "tls", name, src, sport, dst}; None for anything else."""
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) != len(FIELDS):
        return None
    row = dict(zip(FIELDS, parts))
    src = _ip(_last(row["ip.src"]) or _last(row["ipv6.src"]))
    dst = _ip(_last(row["ip.dst"]) or _last(row["ipv6.dst"]))
    sni = _last(row["tls.handshake.extensions_server_name"]).lower().rstrip(".")
    if sni:
        try:
            sport = int(_last(row["tcp.srcport"]))
        except ValueError:
            return None
        return {"kind": "tls", "name": sni, "src": src, "sport": sport, "dst": dst}
    name = _last(row["dns.qry.name"]).lower().rstrip(".")
    if name:
        answers = [_ip(a) for f in ("dns.a", "dns.aaaa") for a in row[f].split(",") if a]
        response = row["dns.flags.response"].strip().lower() in ("1", "true")
        return {"kind": "dns", "name": name, "answers": [a for a in answers if a], "response": response,
                "src": src, "dst": dst}
    return None


class PidFinder:
    """Local address and port -> owning process ID, from the connection table.
    Called from the reader thread, so a ClientHello is matched while its connection is
    still open, even if it closes before the watcher's next tick."""

    def __init__(self, connections: Callable[[], list[dict]]):
        self.connections = connections
        self.table: dict[tuple[str, int], int] = {}
        self.at = 0.0

    def __call__(self, ip: str, port: int) -> int | None:
        for attempt in range(2):
            # Not found: read again in case it just opened, but not more than 20 times a second.
            if time.monotonic() - self.at > (0.05 if attempt else TABLE_MAX_AGE):
                self.refresh()
            pid = self.table.get((ip, port))
            if pid is not None:
                return pid
        return None

    def refresh(self) -> None:
        table = {}
        for c in self.connections():
            if not c.get("pid"):  # 0: closed connections (TIME_WAIT) belong to no program
                continue
            try:
                table[(_ip(c["la"]), c["lp"])] = c["pid"]
            except (KeyError, ValueError):
                continue
        self.table, self.at = table, time.monotonic()


class PacketSensor:
    """Runs tshark in the background and hands its events to the watcher through poll()."""

    def __init__(self, tshark: str, interfaces: list[str], settings_dir: Path,
                 connections: Callable[[], list[dict]], process_path: Callable[[int], str] | None = None):
        self.tshark = tshark
        self.interfaces = interfaces
        self.settings_dir = Path(settings_dir)
        self.find_pid = PidFinder(connections)
        self.process_path = process_path
        self.events: queue.Queue = queue.Queue(QUEUE_MAX)
        self.proc: subprocess.Popen | None = None
        self.errors: deque[str] = deque(maxlen=5)
        self.started_at = 0.0
        self.failures = 0
        self.retry_at = 0.0
        self.stopping = False
        self.counts = {"dns": 0, "tls": 0, "dropped": 0}

    # --- lifecycle
    def start(self) -> None:
        self.settings_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, WIRESHARK_CONFIG_DIR=str(self.settings_dir))
        self.errors.clear()
        self.proc = subprocess.Popen(command(self.tshark, self.interfaces), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                     text=True, encoding="utf-8", errors="replace", bufsize=1,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.started_at = time.monotonic()
        threading.Thread(target=self._read, args=(self.proc,), daemon=True, name="tshark-out").start()
        threading.Thread(target=self._read_errors, args=(self.proc,), daemon=True, name="tshark-err").start()

    def stop(self) -> None:
        self.stopping = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def restart(self, interfaces: list[str]) -> None:
        """Watch a different set of adapters."""
        self.stop()
        self.interfaces, self.stopping, self.retry_at, self.failures = interfaces, False, 0.0, 0
        self.start()

    def keep_running(self) -> None:
        """Restart tshark after its hourly stop, or after a failure (backing off to 10 minutes)."""
        if self.stopping or (self.proc and self.proc.poll() is None):
            return
        now = time.monotonic()
        if self.proc is not None and self.retry_at == 0.0:
            ran_ok = now - self.started_at >= RESTART_AFTER - 60
            self.failures = 0 if ran_ok else self.failures + 1
            self.retry_at = now + (0 if ran_ok else min(600, 15 * 2 ** min(self.failures, 6)))
        if now >= self.retry_at:
            self.retry_at = 0.0
            try:
                self.start()
            except OSError as e:
                self.errors.append(str(e))
                self.failures += 1
                self.retry_at = time.monotonic() + min(600, 15 * 2 ** min(self.failures, 6))

    @property
    def status(self) -> str:
        if self.proc and self.proc.poll() is None:
            return "on"
        err = next((e for e in reversed(self.errors) if e), "")
        return f"error: {err}" if err else "restarting"

    # --- threads
    def _read(self, proc: subprocess.Popen) -> None:
        with proc.stdout:
            for line in proc.stdout:
                ev = parse_line(line)
                if not ev:
                    continue
                if ev["kind"] == "tls":
                    # Name the program now: short-lived ones are gone by the watcher's next tick.
                    ev["pid"] = self.find_pid(ev["src"], ev["sport"])
                    ev["path"] = self.process_path(ev["pid"]) if ev["pid"] and self.process_path else ""
                self.counts[ev["kind"]] += 1
                try:
                    self.events.put_nowait(ev)
                except queue.Full:
                    self.counts["dropped"] += 1

    def _read_errors(self, proc: subprocess.Popen) -> None:
        with proc.stderr:
            for line in proc.stderr:
                line = line.strip()
                if line and not NOISE.match(line):
                    self.errors.append(line[:300])

    # --- for the watcher
    def poll(self) -> list[dict]:
        self.keep_running()
        out = []
        while True:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                return out


def interface_names(value) -> list[str]:
    """A setting that may be one name or a list of names."""
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [str(v) for v in value or [] if str(v).strip()]

