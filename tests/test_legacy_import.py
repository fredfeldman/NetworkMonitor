"""Importing the pre-SQLite JSON files."""
import sqlite3
import unittest

from netmonitor.core import db, store
from tests.helpers import DataDirTest


class LegacyImportTest(DataDirTest):
    legacy_files = ("state.json", "traffic.json", "alerts.log")

    def test_devices_keep_everything_you_set(self):
        devs = store.load_devices()
        self.assertEqual(len(devs), 3)
        router = devs["60:cf:84:00:00:01"]
        self.assertEqual(router["name"], "Main Router")
        self.assertTrue(router["trusted"])
        self.assertEqual(router["ident"]["description"], "ASUS router")
        stranger = devs["de:ad:be:ef:00:01"]
        self.assertTrue(stranger["blocked"])
        self.assertEqual((stranger["category"], stranger["notes"]), ("Phone", "not ours"))
        self.assertEqual(stranger["edited"], "2026-12-10T10:00:00")
        self.assertNotIn("ident", devs["52:72:ce:00:01:16"])  # never identified stays "absent"

    def test_scan_state(self):
        st = store.load_scan_state()
        self.assertEqual(st["network"]["gateway_mac"], "60:cf:84:00:00:01")
        self.assertEqual(st["scan_started"], "2026-12-17T11:39:50")
        self.assertEqual(st["last_scan"], "2026-12-17T11:40:30")
        self.assertIn("blocked:de:ad:be:ef:00:01", st["flags"])
        self.assertTrue(st["listeners"]["tcp/445/System"]["trusted"])

    def test_traffic_state(self):
        self.assertEqual(store.ignored(), ["Sonarr", "foo.exe"])
        progs = store.load_programs()
        self.assertEqual(progs["C:\\ProgramData\\Sonarr\\bin\\Sonarr.exe"]["signature"]["status"], "NotSigned")
        self.assertEqual(len(store.load_flags("traffic")), 1)
        self.assertEqual(store.get_kv("traffic")["first_start"], "2026-12-17T08:30:00")
        self.assertEqual(store.get_kv("traffic_status")["heartbeat"], "2026-12-17T11:53:19")

    def test_alerts_with_sources(self):
        alerts = store.read_alerts()
        self.assertEqual(len(alerts), 4)  # the junk line is skipped
        self.assertEqual(alerts[0]["msg"], "Unsigned program started talking to the internet: Sonarr.exe")
        self.assertEqual(alerts[0]["source"], "Traffic")
        self.assertEqual(alerts[1]["source"], "Traffic")       # watcher error line
        self.assertEqual(alerts[3]["source"], "Network")
        self.assertEqual(alerts[3]["ts"], "2026-12-17T05:54:05")

    def test_json_files_retired_not_deleted(self):
        store.load_devices()
        self.assertFalse((self.data / "state.json").exists())
        self.assertTrue((self.data / "state.json.pre-sqlite").exists())
        self.assertTrue((self.data / "traffic.json.pre-sqlite").exists())
        self.assertTrue((self.data / "alerts.log").exists())  # still the plain-text mirror

    def test_import_runs_once(self):
        store.load_devices()
        (self.data / "state.json.pre-sqlite").rename(self.data / "state.json")  # put it back
        db.forget_ready()
        store.load_devices()
        conn = sqlite3.connect(self.data / "netmon.db")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 4)
        conn.close()

    def test_new_alerts_append_to_log_mirror(self):
        store.add_alert("HIGH", "Traffic", "hello")
        last = (self.data / "alerts.log").read_text(encoding="utf-8").splitlines()[-1]
        self.assertTrue(last.endswith("[HIGH] Traffic: hello"))


class EmptyStartTest(DataDirTest):
    def test_fresh_install(self):
        self.assertEqual(store.load_devices(), {})
        st = store.load_scan_state()
        self.assertEqual((st["network"], st["flags"], st["last_scan"]), ({}, {}, ""))
        self.assertEqual(store.read_alerts(), [])


if __name__ == "__main__":
    unittest.main()
