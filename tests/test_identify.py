"""Device identification, with the network probes replaced by recorded answers."""
import shutil
import unittest
from unittest import mock

from netmonitor import identify
from tests.helpers import FIXTURES, DataDirTest

NO_MDNS = {"hostname": "", "services": [], "instances": [], "txt": {}}


class IdentifyTest(DataDirTest):
    def setUp(self):
        super().setUp()
        shutil.copy(FIXTURES / "manuf", self.data / "manuf")
        identify._vendors = None
        self.addCleanup(setattr, identify, "_vendors", None)

    def ident(self, ip, mac, ports=(), ssdp=None, ttl=64, nb="", rdns="", md=NO_MDNS, local="192.168.50.10",
              gw="192.168.50.1"):
        with mock.patch.object(identify, "ping_ttl", return_value=ttl), \
             mock.patch.object(identify, "netbios_name", return_value=nb), \
             mock.patch.object(identify, "reverse_dns", return_value=rdns), \
             mock.patch.object(identify, "mdns_info", return_value=md), \
             mock.patch.object(identify, "upnp_describe", return_value={}), \
             mock.patch.object(identify, "http_info", return_value={"port": 80, "title": "", "server": ""}):
            return identify.identify_one(ip, mac, list(ports), ssdp, local, gw)

    def test_vendor_lookup(self):
        self.assertEqual(identify.vendor_for("60:cf:84:12:34:56"), "ASUSTek COMPUTER INC.")
        self.assertEqual(identify.vendor_for("70:b3:d5:12:30:01"), "Example Thirty-Six Bit Ltd")  # /36 wins
        self.assertEqual(identify.vendor_for("52:72:ce:00:00:01"), "")  # private address: no vendor

    def test_printer(self):
        r = self.ident("192.168.50.20", "64:eb:8c:00:00:20", ports=[9100, 631])
        self.assertEqual(r["category"], "Printer")
        self.assertEqual(r["confidence"], "high")
        self.assertIn("Seiko Epson", r["description"])

    def test_router(self):
        r = self.ident("192.168.50.1", "60:cf:84:00:00:01", ports=[53, 80], ttl=64)
        self.assertEqual(r["category"], "Network gear")
        self.assertTrue(r["description"].startswith("Router"))

    def test_iphone_from_name_and_random_mac(self):
        md = {"hostname": "Alexs-iPhone", "services": ["companion-link"], "instances": [], "txt": {}}
        r = self.ident("192.168.50.116", "52:72:ce:00:01:16", ports=[62078], md=md)
        self.assertEqual(r["category"], "Phone")
        self.assertEqual(r["suggested_name"], "Alexs-iPhone")
        self.assertEqual(r["hostname"], "Alexs-iPhone")

    def test_silent_device(self):
        r = self.ident("192.168.50.50", "5a:00:00:00:00:50", ttl=None)
        self.assertEqual(r["category"], "Phone")  # private MAC is the only clue
        self.assertEqual(r["confidence"], "low")
        self.assertTrue(r["description"].startswith("Possibly: "))

    def test_dns_parser_reads_ptr_txt_srv(self):
        # A minimal mDNS answer: PTR _services -> _ipp._tcp.local
        name = identify._enc_name("_services._dns-sd._udp.local")
        target = identify._enc_name("_ipp._tcp.local")
        import struct
        pkt = struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + name + struct.pack(">HHIH", 12, 1, 120, len(target)) + target
        self.assertEqual(identify._parse_dns(pkt), [("_services._dns-sd._udp.local", 12, "_ipp._tcp.local")])


if __name__ == "__main__":
    unittest.main()
