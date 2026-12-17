"""Several processes writing at once must not undo each other's changes."""
import threading
import unittest

from netmonitor.core import store
from tests.helpers import DataDirTest

MAC = "aa:bb:cc:00:00:01"


def scanned(**extra):
    d = {"name": "", "hostname": "host1", "ips": ["192.168.1.5"], "trusted": False,
         "first_seen": "2026-12-17T10:00:00", "last_seen": "2026-12-17T10:00:00", "last_ip": "192.168.1.5"}
    d.update(extra)
    return d


class StoreTest(DataDirTest):
    def test_scan_inserts_then_updates_only_scan_fields(self):
        store.save_scan_devices({MAC: scanned()}, "2026-12-17T09:59:59")
        state = store.load_scan_state()
        # While the scan runs, you rename and trust the device in the dashboard...
        store.update_device(MAC, name="Kitchen speaker", trusted=True, notes="mine")
        # ...and the scan then saves its (older) copy.
        dev = state["devices"][MAC]
        dev.update(last_ip="192.168.1.6", ips=["192.168.1.5", "192.168.1.6"], last_seen="2026-12-17T10:15:00")
        store.save_scan_state(state)
        d = store.get_device(MAC)
        self.assertEqual((d["name"], d["notes"], d["trusted"]), ("Kitchen speaker", "mine", True))
        self.assertEqual((d["last_ip"], d["last_seen"]), ("192.168.1.6", "2026-12-17T10:15:00"))
        self.assertIn("edited", d)

    def test_forgotten_during_scan_stays_forgotten(self):
        store.save_scan_devices({MAC: scanned()}, "2026-12-17T09:59:59")
        state = store.load_scan_state()
        self.assertTrue(store.forget_device(MAC))
        store.save_scan_state(state)
        self.assertIsNone(store.get_device(MAC))

    def test_forgotten_before_scan_comes_back_as_new(self):
        store.save_scan_devices({MAC: scanned()}, "2026-12-17T09:59:59")
        store.forget_device(MAC)
        state = store.load_scan_state()
        self.assertNotIn(MAC, state["devices"])
        state["devices"][MAC] = scanned()
        # The scan loaded after the forget, so its save must bring it back.
        state["loaded_at"] = "9999-01-01T00:00:00"
        store.save_scan_state(state)
        self.assertIsNotNone(store.get_device(MAC))

    def test_ident_survives_a_scan_that_did_not_identify(self):
        store.save_scan_devices({MAC: scanned()}, "2026-12-17T09:59:59")
        store.set_ident(MAC, {"description": "Sonos speaker"})
        store.save_scan_devices({MAC: scanned()}, "2026-12-17T09:59:59")  # no "ident" key
        self.assertEqual(store.get_device(MAC)["ident"]["description"], "Sonos speaker")

    def test_set_ident_fills_blank_hostname_only(self):
        store.save_scan_devices({MAC: scanned(hostname="")}, "2026-12-17T09:59:59")
        store.set_ident(MAC, {}, hostname_if_blank="sonos-1")
        self.assertEqual(store.get_device(MAC)["hostname"], "sonos-1")
        store.set_ident(MAC, {}, hostname_if_blank="other")
        self.assertEqual(store.get_device(MAC)["hostname"], "sonos-1")

    def test_update_device_rejects_scan_fields_and_unknown_macs(self):
        with self.assertRaises(ValueError):
            store.update_device(MAC, last_ip="1.2.3.4")
        self.assertFalse(store.update_device(MAC, name="x"))

    def test_baseline_trust_skips_blocked(self):
        store.save_scan_devices({MAC: scanned(), "aa:bb:cc:00:00:02": scanned(blocked=True)}, "2026-12-17T09:59:59")
        store.trust_unblocked_devices()
        self.assertTrue(store.get_device(MAC)["trusted"])
        self.assertFalse(store.get_device("aa:bb:cc:00:00:02")["trusted"])

    def test_ignore_list_case_insensitive_and_ordered(self):
        store.set_ignored("Sonarr", True)
        store.set_ignored("Radarr", True)
        store.set_ignored("sonarr", True)       # same program: moves to the end, new spelling
        self.assertEqual(store.ignored(), ["Radarr", "sonarr"])
        store.set_ignored("SONARR", False)
        self.assertEqual(store.ignored(), ["Radarr"])

    def test_traffic_save_replaces_programs_and_flags(self):
        store.save_traffic({"a": {"name": "a", "last_seen": "x"}}, {"k1": "2026-12-17T10:00:00"}, {"heartbeat": "h"})
        store.save_traffic({"b": {"name": "b"}}, {}, {"heartbeat": "h2"})
        self.assertEqual(list(store.load_programs()), ["b"])
        self.assertEqual(store.load_flags("traffic"), {})
        self.assertEqual(store.get_kv("traffic_status"), {"heartbeat": "h2"})

    def test_scan_and_traffic_flags_are_separate(self):
        store.replace_flags("scan", {"dns:1.1.1.1": "t"})
        store.save_traffic({}, {"fanout:x:81": "t"}, {})
        self.assertEqual(store.load_flags("scan"), {"dns:1.1.1.1": "t"})
        self.assertEqual(store.load_flags("traffic"), {"fanout:x:81": "t"})

    def test_concurrent_writers(self):
        """Alerts from several threads at once all land (busy-timeout, no lost writes)."""
        def burst(n):
            for i in range(25):
                store.add_alert("INFO", "Network", f"t{n}-{i}")
        threads = [threading.Thread(target=burst, args=(n,)) for n in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(store.read_alerts(limit=1000)), 150)


if __name__ == "__main__":
    unittest.main()
