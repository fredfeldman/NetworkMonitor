"""Small helpers shared by every part of netmon."""
from __future__ import annotations

import ipaddress
from datetime import datetime

SEV_COLOR = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "INFO": "\033[96m"}
RESET = "\033[0m"


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _addr(ip: str):
    return ipaddress.ip_address(ip.split("%")[0])


def is_public(ip: str) -> bool:
    try:
        addr = _addr(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def is_loopback(ip: str) -> bool:
    try:
        return _addr(ip).is_loopback
    except ValueError:
        return False


def plain_ip(ip: str) -> str:
    """'::ffff:1.2.3.4' -> '1.2.3.4'; anything else unchanged (normalised)."""
    addr = ipaddress.ip_address(ip)
    return str(addr.ipv4_mapped) if addr.version == 6 and addr.ipv4_mapped else str(addr)


def random_mac(mac: str) -> bool:
    """Locally-administered MAC (phones/laptops using a 'private Wi-Fi address')."""
    return len(mac) > 1 and mac[1].lower() in "26ae"


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def ip_sort_key(ip: str):
    """Sorts IPv4 before IPv6 numerically; junk (or blank) last."""
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr), "")
    except ValueError:
        return (99, 0, ip)
