"""Alerts raised by a scan."""
from __future__ import annotations

import sys

from . import store
from .util import RESET, SEV_COLOR, now_iso


class Alerts:
    """Collects one scan's alerts. Keyed alerts fire once, and again only after the
    condition has cleared (a scan where it didn't fire) and come back."""

    def __init__(self, flags: dict[str, str], source: str = "Network", echo: bool = True):
        self.flags = flags              # key -> when it fired; saved with the scan
        self.source = source
        self.echo = echo
        self.items: list[tuple[str, str]] = []
        self.seen_keys: set[str] = set()

    def add(self, sev: str, msg: str, key: str | None = None) -> None:
        if key:
            self.seen_keys.add(key)
            if key in self.flags:
                return
            self.flags[key] = now_iso()
        self.items.append((sev, msg))
        store.add_alert(sev, self.source, msg)
        if self.echo and sys.stdout:
            print(f"{SEV_COLOR.get(sev, '')}[{sev}]{RESET} {msg}")

    def clear(self, prefix: str) -> None:
        """Forget keyed alerts that start with prefix and did not fire this scan."""
        for k in [k for k in self.flags if k.startswith(prefix) and k not in self.seen_keys]:
            del self.flags[k]
