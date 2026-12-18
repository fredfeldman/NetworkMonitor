"""Settings: built-in defaults, overridden by an optional netmon.toml next to the scripts.

The data folder is `data/` beside the scripts unless NETMON_DATA_DIR says otherwise
(the tests use that to work on a throwaway copy).
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DEFAULTS: dict = {
    "scan": {
        "max_sweep_hosts": 1024,     # don't ping-sweep anything bigger; fall back to our /24
        "watch_interval": 300,       # seconds between scans for `netmon.py watch`
    },
    "traffic": {
        "interval": 5,               # seconds between connection-table reads
        "save_every": 30,            # seconds between saves (also the dashboard's heartbeat)
        "dns_every": 60,
        "list_refresh_hours": 24,    # threat lists: at most daily
        "learning_minutes": 10,      # first run: learn which unsigned programs are normal
        "alert_repeat_hours": 24,    # an identical alert repeats at most daily
        "fanout_limit": 30,          # distinct internet hosts on one non-web port within a minute
        "lan_sweep_limit": 40,       # distinct LAN hosts within a minute
        "inscan_ports": 6,           # distinct local services one host touches within a minute
        "packet_sensor": False,      # also read DNS lookups and HTTPS site names with Wireshark's tshark
        "tshark": "",                # path to tshark; blank = find it
        "capture_interfaces": [],    # adapters to watch; blank = every connected one
    },
    "dashboard": {
        "host": "127.0.0.1",
        "port": 8765,
        "idle_shutdown": 150,        # seconds after the window closes; 0 = run until stopped
        "tls_cert": "",              # HTTPS certificate and key files (the Pi installer makes them)
        "tls_key": "",
        "allowed_hosts": [],         # extra names the dashboard answers to (e.g. a Tailscale name)
    },
    "router": {
        "check_minutes": 30,         # AiProtection check interval while the dashboard is open
    },
    "notify": {
        "desktop": True,             # Windows notifications
    },
}

_data_dir = Path(os.environ.get("NETMON_DATA_DIR") or ROOT / "data")
_config_file = Path(os.environ.get("NETMON_CONFIG") or ROOT / "netmon.toml")
_settings: dict | None = None


def data_dir() -> Path:
    return _data_dir


def set_data_dir(path: Path | str) -> None:
    """Point everything at another data folder (tests)."""
    global _data_dir
    _data_dir = Path(path)


def _merge(base: dict, extra: dict) -> dict:
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def load(path: Path | None = None) -> dict:
    settings = copy.deepcopy(DEFAULTS)
    path = path or _config_file
    if path.exists():
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            print(f"netmon: {path.name} needs Python 3.11+ to read; using defaults.", file=sys.stderr)
            return settings
        try:
            with open(path, "rb") as f:
                _merge(settings, tomllib.load(f))
        except (OSError, ValueError) as e:
            print(f"netmon: couldn't read {path}: {e}; using defaults.", file=sys.stderr)
    return settings


def get(section: str, key: str):
    global _settings
    if _settings is None:
        _settings = load()
    return _settings[section][key]


def reset(settings: dict | None = None) -> None:
    """Forget cached settings (tests), optionally replacing them."""
    global _settings
    _settings = settings
