"""The operating-system layer. Everything that differs between Windows and Linux lives in
windows.py or linux.py; both modules provide the same functions, and the rest of netmon
only calls them through `from netmonitor.platform import current as plat`."""
from __future__ import annotations

import sys

if sys.platform == "win32":
    from . import windows as current
else:
    from . import linux as current

__all__ = ["current"]
