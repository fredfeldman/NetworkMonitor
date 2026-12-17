"""The traffic watcher's detectors, driven by synthetic connection tables."""
import ipaddress
import time
import unittest
from unittest import mock

from netmonitor import traffic
from netmonitor.core import store
from tests.helpers import DataDirTest

LOCAL = "192.168.50.10"
# pid -> (path, name)
PROCS = {100: (r"C:\Program Files\Good\good.exe", "good"),
         200: (r"C:\Users\me\AppData\Local\Temp\evil.exe", "evil"),
         300: (r"C:\Tools\unsigned.exe", "unsigned"),
         400: ("", "pythonw3.13")}
SIGS = {r"C:\Program Files\Good\good.exe": {"status": "Valid", "signer": "Good Inc"},
        r"C:\Users\me\AppData\Local\Temp\evil.exe": {"status": "NotSigned", "signer": ""},
        r"C:\Tools\unsigned.exe": {"status": "NotSigned", "signer": ""}}


def conn(pid, ra, rp, lp=50000, state="ESTABLISHED", la=LOCAL):
    return {"state": state, "pid": pid, "la": la, "lp": lp, "ra": ra, "rp": rp}


class WatcherTest(DataDirTest):
    def setUp(self):
        super().setUp()
        store.set_kv("traffic", {"first_start": "2000-01-01T00:00:00"})  # long past the learning period
        store.set_kv("network", {"subnet": "192.168.50.0/24", "local_ip": LOCAL})
        patches = [
            mock.patch.object(traffic.plat, "check_signatures",
                              side_effect=lambda paths: {p: SIGS[p] for p in paths if p in SIGS}),
            mock.patch.object(traffic.plat, "risky_location", side_effect=lambda p: "\\temp\\" in p.lower()),
            mock.patch.object(traffic.plat, "toast"),
            mock.patch("builtins.print"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.w = traffic.Watcher()
        self.w.refresh_context()
        self.w.proc = lambda pid: PROCS.get(pid, ("", ""))
        self.w.threats.feodo = {"185.220.101.66"}

    def messages(self):
        return [a["msg"] for a in store.read_alerts()]

    def test_context_from_last_scan(self):
        self.assertEqual(self.w.subnet, ipaddress.ip_network("192.168.50.0/24"))
        self.assertIn(LOCAL, self.w.local_ips)

    def test_known_bad_server(self):
        self.w.tick([conn(100, "185.220.101.66", 443)])
        (a,) = store.read_alerts()
        self.assertEqual((a["sev"], a["source"]), ("HIGH", "Traffic"))
        name = traffic.plat.display_name(PROCS[100][0], "good")  # "good.exe" on Windows
        self.assertIn(f"{name} is connected to 185.220.101.66:443, a Feodo Tracker", a["msg"])

    def test_ignored_signed_program_skips_threat_lists(self):
        store.set_ignored("good", True)
        self.w.refresh_context()
        self.w.tick([conn(100, "8.8.8.8", 443)])  # signature gets checked
        self.w.tick([conn(100, "185.220.101.66", 81)])
        self.assertEqual(self.messages(), [])

    def test_ignored_unsigned_program_still_hits_threat_lists(self):
        store.set_ignored("unsigned", True)
        self.w.refresh_context()
        self.w.tick([conn(300, "8.8.8.8", 443)])
        self.w.tick([conn(300, "185.220.101.66", 443)])
        self.assertTrue(any("unsigned.exe is connected to 185.220.101.66" in m for m in self.messages()))

    def test_identical_alert_repeats_at_most_daily(self):
        for _ in range(3):
            self.w.tick([conn(100, "185.220.101.66", 443)])
            self.w.seen.clear()
        self.assertEqual(len(store.read_alerts()), 1)

    def test_malware_port_but_not_our_own_lan_probes(self):
        self.w.tick([conn(400, "192.168.50.7", 23), conn(400, "8.8.4.4", 4444, lp=50001)])
        msgs = self.messages()
        self.assertEqual(len(msgs), 1)
        self.assertIn("8.8.4.4:4444", msgs[0])

    def test_program_in_temp_folder(self):
        self.w.tick([conn(200, "8.8.8.8", 443)])
        self.assertTrue(any("temporary/download folder" in m for m in self.messages()))

    def test_unsigned_program_and_ignore(self):
        store.set_ignored("unsigned", True)
        self.w.refresh_context()
        self.w.tick([conn(300, "8.8.8.8", 443)])
        self.assertEqual(self.messages(), [])
        store.set_ignored("unsigned", False)
        self.w.refresh_context()
        self.w.programs.clear()
        self.w.seen.clear()
        self.w.tick([conn(300, "8.8.8.8", 443)])
        self.assertTrue(any("Unsigned program started talking" in m for m in self.messages()))

    def test_no_unsigned_alert_while_learning(self):
        self.w.first_start = traffic.now_iso()
        self.w.tick([conn(300, "8.8.8.8", 443)])
        self.assertEqual(self.messages(), [])

    def test_worm_like_fanout(self):
        conns = [conn(300, f"8.8.{i}.1", 81, lp=50000 + i) for i in range(30)]
        self.w.tick(conns)
        self.assertTrue(any("contacted 30 different internet hosts on port 81" in m for m in self.messages()))

    def test_signed_program_may_fan_out(self):
        conns = [conn(100, f"8.8.{i}.1", 81, lp=50000 + i) for i in range(40)]
        self.w.tick(conns)
        self.w.tick(conns)  # signature now checked
        self.assertFalse(any("different internet hosts" in m for m in self.messages()))

    def test_lan_sweep(self):
        conns = [conn(300, f"192.168.50.{i}", 445, lp=50000 + i) for i in range(20, 60)]
        self.w.tick(conns)
        self.assertTrue(any("network sweep" in m for m in self.messages()))

    def test_inbound_port_scan(self):
        listen = [conn(100, "0.0.0.0", 0, lp=p, state="LISTEN", la="0.0.0.0") for p in range(8000, 8006)]
        probes = [conn(100, "192.168.50.66", 40000 + p, lp=p, state="SYN_RCVD") for p in range(8000, 8006)]
        self.w.tick(listen + probes)
        self.assertTrue(any("looks like a port scan" in m for m in self.messages()))

    def test_exposed_service_and_remote_admin(self):
        listen = [conn(100, "0.0.0.0", 0, lp=p, state="LISTEN", la="0.0.0.0") for p in (3389, 32400)]
        self.w.tick(listen + [conn(100, "81.2.69.1", 50001, lp=3389), conn(100, "81.2.69.2", 50002, lp=32400)])
        sevs = sorted(a["sev"] for a in store.read_alerts())
        self.assertEqual(sevs, ["HIGH", "MEDIUM"])

    def test_beaconing(self):
        now = time.time()
        key = ("unsigned.exe", "8.8.8.8", 8888)
        for i in range(8):
            self.w.beacons[key].append(now - 60 * (8 - i))
        self.w.evaluate_patterns(now)
        self.assertTrue(any("like clockwork (every ~60s" in m for m in self.messages()))

    def test_irregular_calls_are_not_beaconing(self):
        now = time.time()
        key = ("unsigned.exe", "8.8.8.8", 8888)
        for t in (0, 5, 200, 230, 900, 1000, 1700, 1720):
            self.w.beacons[key].append(now - 2000 + t)
        self.w.evaluate_patterns(now)
        self.assertEqual(self.messages(), [])

    def test_save_and_status(self):
        self.w.tick([conn(300, "8.8.8.8", 443)])
        self.w.save()
        s = traffic.status()
        self.assertTrue(s["running"])
        self.assertEqual(s["stats"]["internet"], 1)
        self.assertIn(r"C:\Tools\unsigned.exe", store.load_programs())
        # A restarted watcher picks up where it left off.
        w2 = traffic.Watcher()
        self.assertIn(r"C:\Tools\unsigned.exe", w2.programs)
        self.assertEqual(w2.flags.keys(), self.w.flags.keys())


if __name__ == "__main__":
    unittest.main()
