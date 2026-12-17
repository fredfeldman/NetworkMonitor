"""Parsers for OS tool output, checked against recorded samples."""
import sys
import unittest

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
        with self.assertRaisesRegex(NotImplementedError, "Phase 2"):
            linux.connections()


if __name__ == "__main__":
    unittest.main()
