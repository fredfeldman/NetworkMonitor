"""Parsers for OS tool output, checked against recorded samples."""
import sys
import unittest
from unittest import mock

from netmonitor.platform import linux
from tests.helpers import fixture


@unittest.skipUnless(sys.platform == "win32", "Windows-only module")
class WindowsParsersTest(unittest.TestCase):
    def test_parse_arp(self):
        from netmonitor.platform import windows
        pairs = windows.parse_arp(fixture("arp_windows.txt"))
        self.assertIn(("192.168.50.1", "60:cf:84:00:00:01"), pairs)
        self.assertIn(("192.168.142.254", "00:50:56:00:00:fe"), pairs)  # every interface
        self.assertEqual(len(pairs), 8)

    def test_ping_cmd(self):
        from netmonitor.platform import windows
        self.assertEqual(windows.ping_cmd("1.2.3.4", 800), ["ping", "-n", "1", "-w", "800", "1.2.3.4"])

    def test_exe_from_service_command(self):
        from netmonitor.platform import windows
        self.assertEqual(windows._exe_from_command(r'"C:\Program Files\X\x.exe" -k svc'), r"C:\Program Files\X\x.exe")
        self.assertEqual(windows._exe_from_command(r"C:\Windows\system32\svchost.exe -k netsvcs"),
                         r"C:\Windows\system32\svchost.exe")
        self.assertEqual(windows._exe_from_command("svchost.exe -k x"), "")  # not absolute

    def test_service_path_sees_a_service_that_just_started(self):
        from netmonitor.platform import windows
        old = [{"ProcessId": 10, "PathName": r"C:\A\other.exe"}]
        new = old + [{"ProcessId": 1384, "PathName": r'"C:\VPN\vpn-service.exe"'}]
        with mock.patch.dict(windows._services, {"paths": {}, "at": 0.0}), \
                mock.patch.object(windows, "powershell", side_effect=[old, new]) as ps:
            self.assertEqual(windows.service_path(10, "other"), r"C:\A\other.exe")
            windows._services["at"] -= 10  # the list is 10 s old when the service starts
            self.assertEqual(windows.service_path(1384, "vpn-service"), r"C:\VPN\vpn-service.exe")
            # Still guarded against a reused ID, and not re-read for every miss.
            self.assertEqual(windows.service_path(1384, "malware"), "")
            self.assertEqual(ps.call_count, 2)

    def test_secret_round_trip(self):
        from netmonitor.platform import windows
        blob = windows.protect(b"hunter2", "netmon-test")
        self.assertNotIn(b"hunter2", blob)
        self.assertEqual(windows.unprotect(blob, "netmon-test"), b"hunter2")
        with self.assertRaises(OSError):
            windows.unprotect(blob, "other-purpose")


class LinuxParsersTest(unittest.TestCase):
    def test_ip_neigh(self):
        pairs = linux.parse_ip_neigh(fixture("ip_neigh.json"))
        self.assertEqual(pairs, [("192.168.50.1", "60:cf:84:00:00:01"), ("192.168.50.7", "ac:41:6a:00:00:07")])

    def test_default_route_picks_lowest_metric(self):
        self.assertEqual(linux.parse_default_route(fixture("ip_route.json")),
                         {"gateway": "192.168.50.1", "dev": "eth0"})
        self.assertIsNone(linux.parse_default_route("[]"))
        self.assertIsNone(linux.parse_default_route("garbage"))

    def test_addr(self):
        self.assertEqual(linux.parse_addr(fixture("ip_addr.json"), "eth0"),
                         {"ip": "192.168.50.2", "prefix": 24, "mac": "d8:3a:dd:00:00:02"})
        self.assertIsNone(linux.parse_addr(fixture("ip_addr.json"), "wlan0"))

    def test_resolv_conf_ipv4_only_deduplicated(self):
        self.assertEqual(linux.parse_resolv_conf(fixture("resolv.conf")), ["1.1.1.1", "192.168.50.1"])

    def test_ping_cmd(self):
        self.assertEqual(linux.ping_cmd("1.2.3.4", 500), ["ping", "-c", "1", "-W", "1", "1.2.3.4"])

    def test_unfinished_parts_say_so(self):
        with self.assertRaisesRegex(NotImplementedError, "Windows|Linux"):
            linux.connections()

    def test_ss_sockets(self):
        rows = linux.parse_ss(fixture("ss.txt"))
        self.assertEqual(len(rows), 8)  # TIME-WAIT skipped
        self.assertEqual(rows[0], {"state": "Listen", "la": "0.0.0.0", "lp": 22, "ra": "0.0.0.0", "rp": 0,
                                   "pid": 612, "proc": "sshd"})
        self.assertEqual((rows[2]["la"], rows[2]["lp"]), ("::", 22))
        self.assertEqual((rows[3]["la"], rows[3]["proc"], rows[3]["pid"]), ("::", "unknown program", None))
        self.assertEqual(rows[4]["la"], "127.0.0.53")  # %lo dropped
        self.assertEqual((rows[5]["state"], rows[5]["ra"], rows[5]["rp"], rows[5]["pid"]),
                         ("Established", "192.168.50.10", 53122, 1500))
        self.assertEqual((rows[7]["la"], rows[7]["ra"]), ("192.168.50.2", "192.168.50.10"))  # mapped IPv4

    def test_sshd_journal(self):
        events = linux.parse_sshd_journal(fixture("journal_sshd.json"))
        self.assertEqual([(e["user"], e["ip"]) for e in events],
                         [("pi", "192.168.50.66"), ("admin", "203.0.113.9"), ("oracle", "203.0.113.9")])
        self.assertTrue(all(e["t"] and e["type"] == "ssh" for e in events))

    def test_systemd_units_as_tasks(self):
        tasks = linux.tasks_from_units(linux.parse_systemctl_show(fixture("systemctl_show.txt")))
        scan, web = tasks
        self.assertEqual((scan["name"], scan["state"], scan["result"]), ("netmon", "Ready", 0))
        self.assertTrue(scan["next"] and scan["last"])
        self.assertEqual(scan["desc"], "network scan, every 15 min")
        self.assertTrue(web["missing"])

    def test_throttled(self):
        self.assertEqual(linux.parse_throttled("throttled=0x50005\n"), 0x50005)
        self.assertIsNone(linux.parse_throttled(""))
        self.assertEqual(linux.describe_throttled(0x10001), ["under-voltage now", "under-voltage since boot"])
        self.assertEqual(linux.describe_throttled(0), [])

    def test_health_runs_anywhere(self):
        import tempfile
        h = linux.health(__import__("pathlib").Path(tempfile.gettempdir()))
        self.assertIn("disk_used_pct", h)
        self.assertIn("temp_c", h)

    def test_secrets_are_stored_as_is(self):
        self.assertEqual(linux.unprotect(linux.protect(b"x", "p"), "p"), b"x")

    def test_same_interface_as_windows(self):
        import ast
        from pathlib import Path
        root = Path(linux.__file__).parent
        names = lambda f: {n.name for n in ast.parse((root / f).read_text(encoding="utf-8")).body
                           if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")} | \
                          {t.id for n in ast.parse((root / f).read_text(encoding="utf-8")).body
                           if isinstance(n, (ast.Assign, ast.AnnAssign))
                           for t in (n.targets if isinstance(n, ast.Assign) else [n.target])
                           if isinstance(t, ast.Name) and t.id.isupper()}
        needed = {"NAME", "SELF_NAME", "HOST_LABEL", "LOGON_KIND", "TRAFFIC_WATCHER", "SYSTEM_PIDS", "ELEVATION_TIP",
                  "UNKNOWN_PROGRAM", "run", "is_admin", "single_instance", "toast", "open_app_window",
                  "scheduled_tasks", "health", "local_addresses", "get_network", "ping_cmd", "read_neighbors",
                  "get_tcp", "connections", "process_path", "process_names", "service_path", "program_name",
                  "display_name", "risky_location", "check_signatures", "dns_cache", "failed_logons",
                  "protect", "unprotect"}
        self.assertFalse(needed - names("linux.py"), "missing on Linux")
        self.assertFalse(needed - names("windows.py"), "missing on Windows")


if __name__ == "__main__":
    unittest.main()
