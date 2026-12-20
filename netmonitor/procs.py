"""Which program a process ID belongs to, remembered between looks at the connection table."""
import time

from .platform import current as plat

RETRY_FIRST, RETRY_MAX = 10, 3600  # seconds between attempts to find a program's file


class Procs:
    """PID -> (path, name). Either is "" while unknown.

    A protected process (no path without admin) is found through the service list, which may
    not show a service that has only just started. So a lookup without a path is not final:
    it is tried again, less and less often, for as long as the process is there.
    """

    def __init__(self):
        self.found: dict[int, tuple[str, str]] = {}
        self.retry: dict[int, tuple[float, float]] = {}  # pid -> (when, wait after that)
        self.names: dict[int, str] = {}
        self.names_at = 0.0

    def get(self, pid: int) -> tuple[str, str]:
        now = time.time()
        known = self.found.get(pid)
        when, wait = self.retry.get(pid, (None, RETRY_FIRST))
        if known is None or (when is not None and now >= when):
            known = self.found[pid] = self._look_up(pid)
            if known[0] or pid in plat.SYSTEM_PIDS:
                self.retry.pop(pid, None)
            else:
                self.retry[pid] = (now + wait, min(wait * 2, RETRY_MAX))
        return known

    def _look_up(self, pid: int) -> tuple[str, str]:
        if pid in plat.SYSTEM_PIDS:
            return "", plat.SYSTEM_PIDS[pid]
        path = plat.process_path(pid)
        if path:
            return path, plat.program_name(path)
        # Protected process we can't open without admin: look its name up.
        if pid not in self.names and time.time() - self.names_at > 5:
            self.names, self.names_at = plat.process_names(), time.time()
        name = self.names.get(pid, "")
        return plat.service_path(pid, name), name

    def prune(self, alive: set[int]) -> None:
        """Forget processes that are gone; Windows reuses their IDs."""
        for d in (self.found, self.retry, self.names):
            for pid in [p for p in list(d) if p not in alive]:
                d.pop(pid, None)  # the dashboard looks programs up from several threads
