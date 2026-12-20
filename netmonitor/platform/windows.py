"""Windows: built-in tools (ping, arp, PowerShell cmdlets) and Win32 APIs via ctypes."""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import time
import webbrowser
from datetime import datetime
from pathlib import Path

from ..core.util import plain_ip

NAME = "windows"
SELF_NAME = "this PC"              # used in alert messages
HOST_LABEL = "This PC"             # dashboard tab
LOGON_KIND = "Windows logon"
TRAFFIC_WATCHER = True             # per-program traffic watcher (traffic.py)
UNKNOWN_PROGRAM = ""               # PowerShell always names the owning process
CREATE_NO_WINDOW = 0x08000000
TASK_NAMES = ["netmon", "netmon-traffic"]

TCP_STATES = {1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED", 6: "FIN_WAIT1",
              7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB"}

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


# --------------------------------------------------------------------------- processes and commands

def run(cmd: list[str], timeout: int = 60) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, creationflags=CREATE_NO_WINDOW).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def powershell(script: str, timeout: int = 90):
    """Run a PowerShell snippet that ends in ConvertTo-Json; return parsed JSON or None."""
    out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
               "-Command", "$ProgressPreference='SilentlyContinue';" + script], timeout).strip()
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


def single_instance(name: str) -> bool:
    """True if this is the only process holding `name` (held until the process exits)."""
    kernel32.CreateMutexW(None, False, f"Local\\{name}")
    return ctypes.get_last_error() != 183  # ERROR_ALREADY_EXISTS


# --------------------------------------------------------------------------- notifications and windows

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


def open_app_window(url: str) -> None:
    for edge in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                 r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if os.path.exists(edge):
            subprocess.Popen([edge, f"--app={url}", "--window-size=1280,860"])
            return
    chrome = shutil.which("chrome")
    if chrome:
        subprocess.Popen([chrome, f"--app={url}"])
        return
    webbrowser.open(url)


def scheduled_tasks() -> list[dict] | None:
    """Health of netmon's Task Scheduler tasks."""
    quoted = ", ".join("'" + n.replace("'", "''") + "'" for n in TASK_NAMES)
    return powershell(rf"""
$r = foreach ($n in {quoted}) {{
  $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
  if ($t) {{
    $i = $t | Get-ScheduledTaskInfo
    [pscustomobject]@{{ name = $n; state = [string]$t.State; result = $i.LastTaskResult;
      last = $(if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000) {{ $i.LastRunTime.ToString('s') }});
      next = $(if ($i.NextRunTime -and $i.NextRunTime.Year -gt 2000) {{ $i.NextRunTime.ToString('s') }});
      elevated = ([string]$t.Principal.RunLevel -eq 'Highest') }}
  }} else {{ [pscustomobject]@{{ name = $n; missing = $true }} }}
}}
ConvertTo-Json -Compress -InputObject @($r)""", timeout=60)


def health(data_dir: Path) -> dict:
    """Disk space for the data folder (temperature and power are Pi-only)."""
    h: dict = {"model": None, "temp_c": None, "throttled": None, "throttle_notes": []}
    try:
        du = shutil.disk_usage(data_dir)
        h["disk_used_pct"] = round(100 * du.used / du.total, 1)
        h["disk_free_gb"] = round(du.free / 1e9, 1)
    except OSError:
        pass
    return h


# --------------------------------------------------------------------------- network configuration

def local_addresses() -> list[str]:
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None)})
    except OSError:
        return []


def get_network() -> dict | None:
    """The active connection with a default gateway: alias, ip, prefix, gateway, mac, dns."""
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
        return None
    dns = data.get("dns") or []
    if isinstance(dns, str):
        dns = [dns]
    return {"alias": data["alias"], "ip": data["ip"], "prefix": int(data["prefix"]), "gateway": data["gw"],
            "mac": (data.get("mac") or "").replace("-", ":").lower(), "dns": sorted(set(dns))}


def capture_interfaces() -> list[str]:
    """Names of the network adapters that are connected, for the packet sensor. A VPN carries
    the readable traffic on its own adapter, so every connected one is watched."""
    data = powershell("ConvertTo-Json -Compress -InputObject @(Get-NetAdapter | "
                      "Where-Object Status -eq 'Up' | ForEach-Object { $_.Name })", timeout=30) or []
    return [data] if isinstance(data, str) else [str(n) for n in data]


def ping_cmd(ip: str, timeout_ms: int = 500) -> list[str]:
    return ["ping", "-n", "1", "-w", str(timeout_ms), ip]


ARP_RE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s", re.I | re.M)


def parse_arp(text: str) -> list[tuple[str, str]]:
    """`arp -a` output -> [(ip, mac)] with colon-separated lower-case MACs."""
    return [(ip, mac.lower().replace("-", ":")) for ip, mac in ARP_RE.findall(text)]


def read_neighbors() -> list[tuple[str, str]]:
    return parse_arp(run(["arp", "-a"]))


# --------------------------------------------------------------------------- this PC's sockets

def get_tcp() -> list[dict]:
    """Listening and established TCP sockets with the owning program's name.
    state is 'Listen' or 'Established'."""
    data = powershell(r"""
$p = @{}; Get-Process | ForEach-Object { $p[$_.Id] = $_.ProcessName }
$rows = Get-NetTCPConnection -State Listen,Established -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{ state=[string]$_.State; la=$_.LocalAddress; lp=$_.LocalPort;
                     ra=$_.RemoteAddress; rp=$_.RemotePort; pid=$_.OwningProcess;
                     proc=$p[[int]$_.OwningProcess] } }
ConvertTo-Json -Compress -InputObject @($rows)""")
    return data or []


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


def connections() -> list[dict]:
    """Every TCP connection (fast: no PowerShell). state uses the upper-case TCP names."""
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
                        "la": plain_ip(socket.inet_ntop(socket.AF_INET6, raw[off:off + 16])),
                        "lp": socket.ntohs(lp & 0xFFFF),
                        "ra": plain_ip(socket.inet_ntop(socket.AF_INET6, raw[off + 24:off + 40])),
                        "rp": socket.ntohs(rp & 0xFFFF)})
    return out


# --------------------------------------------------------------------------- programs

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


def process_names() -> dict[int, str]:
    """PID -> program name (without .exe), including processes we can't open."""
    out = run(["tasklist", "/FO", "CSV", "/NH"], timeout=20)
    names = {}
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) > 1 and parts[1].isdigit():
            names[int(parts[1])] = parts[0].removesuffix(".exe")
    return names


SYSTEM_PIDS = {0: "Idle", 4: "System"}
_services: dict = {"paths": {}, "at": 0.0}


def _exe_from_command(cmd: str) -> str:
    cmd = os.path.expandvars(cmd.strip())
    if cmd.startswith('"'):
        exe = cmd[1:].split('"', 1)[0]
    else:
        i = cmd.lower().find(".exe")
        exe = cmd[:i + 4] if i >= 0 else ""
    return exe if exe.lower().endswith(".exe") and os.path.isabs(exe) else ""


def _service_paths(max_age: float = 60) -> dict[int, str]:
    """PID -> program file for running Windows services, cached for `max_age` seconds.

    Services often run as protected processes we can't open without admin, but the
    service list (with each service's program file) is readable by anyone.
    """
    if time.time() - _services["at"] > max_age:
        data = powershell(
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


def service_path(pid: int, name: str) -> str:
    """The program file of service process `pid`, if it matches the running process's
    name (guards against a reused process ID)."""
    if not name:
        return ""
    for max_age in (60, 5):  # not listed: it may have started since the list was read
        exe = _service_paths(max_age).get(pid, "")
        if exe and Path(exe).stem.lower() == name.lower():
            return exe
    return ""


def program_name(path: str) -> str:
    return Path(path).stem


def display_name(path: str, name: str) -> str:
    return f"{name}.exe" if path else name


def risky_location(path: str) -> bool:
    """Temp, Downloads, Public or the Recycle Bin: places malware likes to run from."""
    p = path.lower()
    temp = os.environ.get("TEMP", "").lower().rstrip("\\")
    return bool((temp and p.startswith(temp + "\\")) or any(s in p for s in (
        "\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\", "\\windows\\temp\\")))


def check_signatures(paths: list[str]) -> dict[str, dict]:
    """Authenticode status for each file, in one PowerShell call."""
    if not paths:
        return {}
    quoted = ",".join("'" + p.replace("'", "''") + "'" for p in paths)
    data = powershell(rf"""
$rows = @({quoted}) | ForEach-Object {{
  $s = Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue
  [pscustomobject]@{{ p = $_; status = [string]$s.Status;
    signer = $(if ($s.SignerCertificate) {{ $s.SignerCertificate.GetNameInfo('SimpleName', $false) }} else {{ '' }}) }} }}
ConvertTo-Json -Compress -InputObject @($rows)""", timeout=120) or []
    if isinstance(data, dict):
        data = [data]
    return {d["p"]: {"status": d.get("status") or "Unknown", "signer": d.get("signer") or ""} for d in data}


# --------------------------------------------------------------------------- DNS and logons

def dns_cache() -> tuple[str, list[tuple[str, str]]]:
    """(status, [(name, value)]) from this PC's DNS cache.
    Recent Windows builds only let elevated programs read it."""
    if not is_admin():
        return "needs Administrator", []
    data = powershell(r"""
$rows = Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -in 1,5,28 } |
  ForEach-Object { [pscustomobject]@{ n = [string]$_.Entry; d = [string]$_.Data } }
ConvertTo-Json -Compress -InputObject @($rows)""", timeout=60) or []
    if isinstance(data, dict):
        data = [data]
    return "on", [((r.get("n") or "").lower(), r.get("d") or "") for r in data]


def failed_logons(since: datetime) -> list[dict] | None:
    """Failed Windows logons (event 4625) as {t, user, ip, type}. None if not elevated."""
    if not is_admin():
        return None
    stamp = since.strftime("%Y-%m-%dT%H:%M:%S")
    data = powershell(rf"""
$e = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4625; StartTime=[datetime]'{stamp}'}} -ErrorAction SilentlyContinue |
  ForEach-Object {{ [pscustomobject]@{{ t=$_.TimeCreated.ToString('s'); user=[string]$_.Properties[5].Value;
                                        ip=[string]$_.Properties[19].Value; type=[string]$_.Properties[10].Value }} }}
ConvertTo-Json -Compress -InputObject @($e)""")
    return data or []


ELEVATION_TIP = "run from an Administrator prompt to also watch for failed Windows logons"


# --------------------------------------------------------------------------- secrets (DPAPI)

class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> _Blob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def _dpapi(data: bytes, protect: bool, entropy: bytes) -> bytes:
    crypt = ctypes.windll.crypt32
    out = _Blob()
    ent = _blob(entropy)
    fn = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    ok = fn(ctypes.byref(_blob(data)), None, ctypes.byref(ent), None, None, 0x1,  # UI_FORBIDDEN
            ctypes.byref(out))
    if not ok:
        raise OSError("Windows couldn't " + ("encrypt" if protect else "decrypt") + " the saved data")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


def protect(data: bytes, purpose: str) -> bytes:
    """Encrypt so only this Windows account on this PC can read it."""
    return _dpapi(data, True, purpose.encode())


def unprotect(data: bytes, purpose: str) -> bytes:
    return _dpapi(data, False, purpose.encode())
