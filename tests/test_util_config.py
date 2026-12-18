import tempfile
import unittest
from pathlib import Path

from netmonitor.core import config
from netmonitor.core.util import ip_sort_key, is_loopback, is_public, normalize_mac, plain_ip, random_mac


class UtilTest(unittest.TestCase):
    def test_is_public(self):
        self.assertTrue(is_public("8.8.8.8"))
        self.assertTrue(is_public("::ffff:8.8.8.8"))
        self.assertFalse(is_public("192.168.50.1"))
        self.assertFalse(is_public("::ffff:10.0.0.1"))
        self.assertFalse(is_public("fe80::1%12"))
        self.assertFalse(is_public("not an ip"))

    def test_is_loopback(self):
        self.assertTrue(is_loopback("127.0.0.1"))
        self.assertTrue(is_loopback("::1"))
        self.assertFalse(is_loopback("192.168.1.1"))
        self.assertFalse(is_loopback(""))

    def test_plain_ip(self):
        self.assertEqual(plain_ip("::ffff:1.2.3.4"), "1.2.3.4")
        self.assertEqual(plain_ip("2001:db8::1"), "2001:db8::1")

    def test_random_mac(self):
        self.assertTrue(random_mac("52:72:ce:00:00:3c"))
        self.assertTrue(random_mac("de:ad:be:ef:00:01"))
        self.assertFalse(random_mac("60:cf:84:00:00:08"))
        self.assertFalse(random_mac(""))

    def test_normalize_mac(self):
        self.assertEqual(normalize_mac(" AA-BB-CC-DD-EE-FF "), "aa:bb:cc:dd:ee:ff")

    def test_ip_sort_key_mixes_versions_and_junk(self):
        ips = ["192.168.50.10", "fe80::1", "", "192.168.50.9", "10.0.0.1"]
        self.assertEqual(sorted(ips, key=ip_sort_key), ["10.0.0.1", "192.168.50.9", "192.168.50.10", "fe80::1", ""])


class ConfigTest(unittest.TestCase):
    def test_defaults_without_file(self):
        s = config.load(Path(tempfile.gettempdir()) / "no-such-netmon.toml")
        self.assertEqual(s["dashboard"]["port"], 8765)
        self.assertEqual(s["traffic"]["fanout_limit"], 30)

    def test_file_overrides_only_what_it_sets(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "netmon.toml"
            p.write_text('[traffic]\nfanout_limit = 99\n[dashboard]\nport = 9000\n', encoding="utf-8")
            s = config.load(p)
        self.assertEqual(s["traffic"]["fanout_limit"], 99)
        self.assertEqual(s["traffic"]["interval"], 5)
        self.assertEqual(s["dashboard"]["port"], 9000)
        self.assertEqual(s["dashboard"]["host"], "127.0.0.1")

    def test_bad_file_falls_back_to_defaults(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "netmon.toml"
            p.write_text("this is = = not toml", encoding="utf-8")
            s = config.load(p)
        self.assertEqual(s, config.DEFAULTS)

    def test_example_file_matches_defaults(self):
        """netmon.example.toml documents every setting with its default value."""
        s = config.load(config.ROOT / "netmon.example.toml")
        self.assertEqual(s, config.DEFAULTS)


if __name__ == "__main__":
    unittest.main()
