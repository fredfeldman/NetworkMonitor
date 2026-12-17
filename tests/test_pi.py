"""Pi-specific checks: its own health, failed SSH logins, and importing devices from Windows."""
import sqlite3
import unittest
from datetime import datetime
from unittest import mock

from netmonitor import scan
from netmonitor.core import db, store
from netmonitor.core.alerts import Alerts
from netmonitor.platform import linux
from tests.helpers import DataDirTest


class HealthTest(DataDirTest):
    def check(self, health, flags=None):
        state = {"flags": flags if flags is not None else {}}
        alerts = Alerts(state["flags"], echo=False)
        with mock.patch.object(scan, "plat", linux):
            scan.check_health(state, alerts, health)
        return state, alerts.items

    def test_healthy(self):
        state, items = self.check({"disk_used_pct": 40, "temp_c": 55.0, "throttled": 0})
        self.assertEqual(items, [])
        self.assertEqual(state["health"]["temp_c"], 55.0)

    def test_problems_alert_once(self):
        bad = {"disk_used_pct": 95, "disk_free_gb": 1.2, "temp_c": 84.5, "throttled": 0x50005}
        flags = {}
        _, items = self.check(bad, flags)
        msgs = " | ".join(i[1] for i in items)
        self.assertEqual(len(items), 3, msgs)
        self.assertIn("95% full", msgs)
        self.assertIn("This pi is running hot (84 °C)".lower(), msgs.lower())
        self.assertIn("under-voltage", msgs)
        _, again = self.check(bad, flags)
        self.assertEqual(again, [])                 # not repeated every 15 minutes
        _, fixed = self.check({"disk_used_pct": 50, "temp_c": 60, "throttled": 0}, flags)
        self.assertEqual(fixed, [])
        self.assertFalse([k for k in flags if k.startswith("health:")])  # re-arms once fixed

    def test_unknown_values_are_fine(self):
        self.assertEqual(self.check({"temp_c": None, "throttled": None})[1], [])


class SshLogonTest(unittest.TestCase):
    def test_wording(self):
        with mock.patch.object(scan, "plat", linux):
            sev, msg = scan.summarize_logons([{"user": "pi", "ip": "203.0.113.9"}] * 6, datetime(2026, 12, 17, 9))
        self.assertEqual(sev, "HIGH")
        self.assertIn("6 failed SSH login(s)", msg)

    def test_no_journal_access(self):
        with mock.patch.object(linux, "can_read_journal", return_value=False):
            self.assertIsNone(linux.failed_logons(datetime(2026, 12, 17)))


class ImportDevicesTest(DataDirTest):
    def test_import(self):
        # The "Windows" database, built with netmon's own schema.
        store.save_scan_devices({
            "aa:aa:aa:00:00:01": {"hostname": "nas", "first_seen": "2026-01-01T00:00:00",
                                  "last_seen": "2026-12-01T00:00:00", "last_ip": "192.168.50.5", "ips": ["192.168.50.5"]},
            "aa:aa:aa:00:00:02": {"hostname": "tv", "first_seen": "2026-01-01T00:00:00",
                                  "last_seen": "2026-12-01T00:00:00", "last_ip": "192.168.50.6", "ips": ["192.168.50.6"]},
        }, "2026-01-01T00:00:00")
        store.update_device("aa:aa:aa:00:00:01", name="NAS", category="Storage", trusted=1)
        store.update_device("aa:aa:aa:00:00:02", name="Lounge TV", blocked=0, trusted=1)
        src = self.data / "netmon.db"
        copy = self.data / "windows-copy.db"
        with sqlite3.connect(src) as a, sqlite3.connect(copy) as b:
            a.backup(b)

        # The Pi's own, fresh database: it already saw the TV and the user named it there.
        pi = self.data / "pi"
        pi.mkdir()
        from netmonitor.core import config
        config.set_data_dir(pi)
        db.forget_ready()
        store.save_scan_devices({"aa:aa:aa:00:00:02": {"hostname": "tv", "first_seen": "2026-12-17T00:00:00",
                                                       "last_seen": "2026-12-17T00:00:00", "last_ip": "192.168.50.6",
                                                       "ips": ["192.168.50.6"]}}, "2026-12-17T00:00:00")
        store.update_device("aa:aa:aa:00:00:02", name="TV (Pi name)")

        self.assertEqual(store.import_devices(copy), (1, 0))
        nas = store.get_device("aa:aa:aa:00:00:01")
        self.assertEqual((nas["name"], nas["category"], nas["trusted"]), ("NAS", "Storage", 1))
        self.assertEqual(store.get_device("aa:aa:aa:00:00:02")["name"], "TV (Pi name)")  # kept

        self.assertEqual(store.import_devices(copy, overwrite=True), (0, 2))
        self.assertEqual(store.get_device("aa:aa:aa:00:00:02")["name"], "Lounge TV")


if __name__ == "__main__":
    unittest.main()
