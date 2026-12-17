"""Threat-intelligence lists: botnet servers, criminal networks and malware domains.

Kept in data/threat/ and refreshed at most daily:
  * abuse.ch Feodo Tracker  - botnet command-and-control IPs
  * Spamhaus DROP           - networks run by criminals
  * abuse.ch URLhaus        - malware-distribution domains (needs a free Auth-Key)
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

from .core import config

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
DROP_URL = "https://www.spamhaus.org/drop/drop_v4.json"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"


def threat_dir() -> Path:
    return config.data_dir() / "threat"


def feodo_file() -> Path:
    return threat_dir() / "feodo.txt"


def drop_file() -> Path:
    return threat_dir() / "drop_v4.json"


def urlhaus_file() -> Path:
    return threat_dir() / "urlhaus_recent.csv"


def key_file() -> Path:
    return threat_dir() / "abusech-auth-key.txt"


def abusech_key() -> str:
    try:
        return key_file().read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _download(url: str, dest: Path, validate) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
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


def refresh_lists(force: bool = False) -> dict[str, str]:
    """Re-download any list older than the refresh interval. Returns {list: result}."""
    jobs = [("feodo", FEODO_URL, feodo_file(),
             lambda t: t.lstrip().startswith("#") or re.search(r"^\d+\.\d+", t, re.M)),
            ("drop", DROP_URL, drop_file(), lambda t: '"cidr"' in t)]
    key = abusech_key()
    if key:
        jobs.append(("urlhaus", URLHAUS_URL.format(key=urllib.parse.quote(key, safe="")), urlhaus_file(),
                     lambda t: "http" in t))
    max_age = config.get("traffic", "list_refresh_hours") * 3600
    results = {}
    for name, url, dest, ok in jobs:
        if not force and dest.exists() and time.time() - dest.stat().st_mtime < max_age:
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
        if feodo_file().exists():
            for line in feodo_file().read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        feodo.add(str(ipaddress.ip_address(line)))
                    except ValueError:
                        pass
        drop = []
        if drop_file().exists():
            for line in drop_file().read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                    net = ipaddress.ip_network(row["cidr"])
                    drop.append((int(net.network_address), int(net.broadcast_address), row.get("sblid", "")))
                except (ValueError, KeyError, TypeError):
                    pass
        drop.sort()
        domains = set()
        if urlhaus_file().exists():
            text = urlhaus_file().read_text(encoding="utf-8", errors="replace")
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
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if addr.version != 4:  # DROP v4 ranges only; don't compare IPv6 integers against them
            return ""
        n = int(addr)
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
                "feodo_updated": age(feodo_file()), "drop_updated": age(drop_file()),
                "urlhaus_updated": age(urlhaus_file()), "urlhaus_key": bool(abusech_key())}
