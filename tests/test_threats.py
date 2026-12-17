import json
import unittest

from netmonitor import threats
from tests.helpers import DataDirTest


class ThreatsTest(DataDirTest):
    def setUp(self):
        super().setUp()
        d = self.data / "threat"
        d.mkdir()
        (d / "feodo.txt").write_text("# Feodo\n203.0.113.66\nnot-an-ip\n", encoding="utf-8")
        (d / "drop_v4.json").write_text(
            "\n".join(json.dumps(r) for r in [{"cidr": "198.51.100.0/24", "sblid": "SBL1"},
                                               {"cidr": "192.0.2.0/25", "sblid": "SBL2"},
                                               {"type": "metadata"}]), encoding="utf-8")
        (d / "urlhaus_recent.csv").write_text(
            '"1","2026-12-17","http://bad.example.com/x.exe","online"\n'
            '"2","2026-12-17","https://203.0.113.9:8080/y","online"\n', encoding="utf-8")
        self.t = threats.Threats()
        self.t.load()

    def test_ip_hits(self):
        self.assertIn("Feodo", self.t.ip_hit("203.0.113.66"))
        self.assertIn("SBL1", self.t.ip_hit("198.51.100.200"))
        self.assertIn("SBL2", self.t.ip_hit("192.0.2.127"))
        self.assertEqual(self.t.ip_hit("192.0.2.128"), "")    # just past the /25
        self.assertEqual(self.t.ip_hit("8.8.8.8"), "")
        self.assertEqual(self.t.ip_hit("2001:db8::1"), "")
        self.assertEqual(self.t.ip_hit("nonsense"), "")

    def test_domain_hits_include_subdomains_not_parents(self):
        self.assertEqual(self.t.domain_hit("bad.example.com"), "bad.example.com")
        self.assertEqual(self.t.domain_hit("cdn.bad.example.com."), "bad.example.com")
        self.assertEqual(self.t.domain_hit("example.com"), "")
        self.assertNotIn("203.0.113.9", self.t.domains)        # bare IPs are checked as IPs

    def test_summary(self):
        s = self.t.summary()
        self.assertEqual((s["feodo_ips"], s["drop_ranges"], s["malware_domains"]), (1, 2, 1))
        self.assertFalse(s["urlhaus_key"])

    def test_refresh_skips_fresh_lists(self):
        self.assertEqual(threats.refresh_lists(), {})  # files were just written: nothing downloaded


if __name__ == "__main__":
    unittest.main()
