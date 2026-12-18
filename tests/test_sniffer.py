"""The optional tshark packet sensor: parsing its output, finding programs, and the
watcher's checks on what it reports. A stand-in script plays tshark, so Wireshark
doesn't need to be installed."""
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from netmonitor import sniffer, traffic
from netmonitor.core import config, store
from tests.helpers import DataDirTest
from tests.test_traffic import PROCS, SIGS


def line(**fields) -> str:
    """A tshark output line with the given fields set (dots written as underscores)."""
    return "\t".join(fields.get(f.replace(".", "_"), "") for f in sniffer.FIELDS) + "\n"


class ParseTest(unittest.TestCase):
    def test_dns_query(self):
        ev = sniffer.parse_line(line(ip_src="100.64.0.6", ip_dst="212.115.104.0",
                                     dns_flags_response="False", dns_qry_name="Wikipedia.org."))
        self.assertEqual(ev, {"kind": "dns", "name": "wikipedia.org", "answers": [], "response": False,
                              "src": "100.64.0.6", "dst": "212.115.104.0"})

    def test_dns_answer_with_v4_and_v6(self):
        ev = sniffer.parse_line(line(ip_src="212.115.104.0", ip_dst="100.64.0.6", dns_flags_response="True",
                                     dns_qry_name="example.org", dns_a="104.20.26.136,172.66.147.243",
                                     dns_aaaa="2606:4700::6812:1a88"))
        self.assertTrue(ev["response"])
        self.assertEqual(ev["answers"], ["104.20.26.136", "172.66.147.243", "2606:4700::6812:1a88"])

    def test_older_tshark_writes_flags_as_numbers(self):
        ev = sniffer.parse_line(line(dns_flags_response="1", dns_qry_name="a.example"))
        self.assertTrue(ev["response"])

    def test_tls_client_hello(self):
        ev = sniffer.parse_line(line(ip_src="100.64.0.6", ip_dst="104.20.26.136", tcp_srcport="52660",
                                     tls_handshake_extensions_server_name="Example.org"))
        self.assertEqual(ev, {"kind": "tls", "name": "example.org", "src": "100.64.0.6", "sport": 52660,
                              "dst": "104.20.26.136"})

    def test_tunnelled_packet_uses_inner_addresses(self):
        ev = sniffer.parse_line(line(ip_src="10.0.0.2,192.168.50.10", ip_dst="10.0.0.1,8.8.8.8",
                                     tcp_srcport="51000", tls_handshake_extensions_server_name="x.example"))
        self.assertEqual((ev["src"], ev["dst"]), ("192.168.50.10", "8.8.8.8"))

    def test_ipv6_and_mapped_addresses(self):
        ev = sniffer.parse_line(line(ipv6_src="2001:db8::5", ipv6_dst="::ffff:8.8.8.8", tcp_srcport="1",
                                     tls_handshake_extensions_server_name="x.example"))
        self.assertEqual((ev["src"], ev["dst"]), ("2001:db8::5", "8.8.8.8"))

    def test_junk(self):
        for text in ("", "Capturing on 'Wi-Fi'\n", "a\tb\n", line(), line(tcp_srcport="x",
                     tls_handshake_extensions_server_name="x.example")):
            self.assertIsNone(sniffer.parse_line(text), text)

    def test_command(self):
        cmd = sniffer.command("tshark", ["Wi-Fi", "ExpressVPN"])
        self.assertEqual(cmd[:5], ["tshark", "-i", "Wi-Fi", "-i", "ExpressVPN"])
        self.assertIn(sniffer.CAPTURE_FILTER, cmd)
        self.assertEqual(cmd.count("-e"), len(sniffer.FIELDS))

    def test_interface_setting(self):
        self.assertEqual(sniffer.interface_names(""), [])
        self.assertEqual(sniffer.interface_names("Wi-Fi"), ["Wi-Fi"])
        self.assertEqual(sniffer.interface_names(["Wi-Fi", " "]), ["Wi-Fi"])


class FindTest(unittest.TestCase):
    def test_configured_path(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "tshark.exe"
            self.assertEqual(sniffer.find_tshark(str(exe)), "")
            exe.write_text("")
            self.assertEqual(sniffer.find_tshark(str(exe)), str(exe))

    def test_path_then_install_folder(self):
        with mock.patch.object(sniffer.shutil, "which", return_value="/usr/bin/tshark"):
            self.assertEqual(sniffer.find_tshark(), "/usr/bin/tshark")


class PidFinderTest(unittest.TestCase):
    def test_matches_local_address_and_rereads_new_connections(self):
        table = [{"la": "192.168.50.10", "lp": 50000, "pid": 100, "state": "ESTABLISHED"},
                 {"la": "192.168.50.10", "lp": 50001, "pid": 0, "state": "TIME_WAIT"}]
        find = sniffer.PidFinder(lambda: list(table))
        self.assertEqual(find("192.168.50.10", 50000), 100)
        self.assertIsNone(find("192.168.50.10", 50001))    # closed: no program
        self.assertIsNone(find("172.20.0.5", 50000))       # same port, but a VM's address
        table.append({"la": "192.168.50.10", "lp": 50002, "pid": 300, "state": "SYN_SENT"})
        time.sleep(0.06)
        self.assertEqual(find("192.168.50.10", 50002), 300)


FAKE_TSHARK = """
import sys, time
sys.stdout.write({out!r})
sys.stdout.flush()
sys.stderr.write({err!r})
sys.stderr.flush()
time.sleep({linger})
"""


class SensorTest(unittest.TestCase):
    """PacketSensor against a stand-in for tshark (a small Python script)."""

    def sensor(self, out="", err="", linger=0.0, connections=lambda: [], process_path=None):
        d = Path(self._tmp.name)
        script = d / "fake_tshark.py"
        script.write_text(textwrap.dedent(FAKE_TSHARK.format(out=out, err=err, linger=linger)))
        s = sniffer.PacketSensor(sys.executable, [], d / "profile", connections, process_path)
        # Run the script instead of a real capture (command() would add tshark's options).
        with mock.patch.object(sniffer, "command", lambda tshark, ifaces: [tshark, str(script)]):
            s.start()
        self.addCleanup(s.stop)
        return s

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)

    def wait_for(self, s, n):
        got, deadline = [], time.time() + 10
        while len(got) < n and time.time() < deadline:
            got += s.events.qsize() and [s.events.get()] or []
            time.sleep(0.02)
        return got

    def test_events_reach_the_watcher_with_their_program(self):
        out = (line(ip_src="192.168.50.10", ip_dst="8.8.8.8", tcp_srcport="50000",
                    tls_handshake_extensions_server_name="bad.example")
               + "1 packet dropped from Wi-Fi\n"
               + line(dns_flags_response="False", dns_qry_name="bad.example"))
        s = self.sensor(out, linger=2, connections=lambda: [{"la": "192.168.50.10", "lp": 50000, "pid": 300}],
                        process_path=lambda pid: PROCS[pid][0])
        tls, dns = self.wait_for(s, 2)
        self.assertEqual((tls["kind"], tls["pid"], tls["path"]), ("tls", 300, PROCS[300][0]))
        self.assertEqual(dns["name"], "bad.example")
        self.assertEqual(s.status, "on")
        self.assertEqual(s.counts, {"dns": 1, "tls": 1, "dropped": 0})
        self.assertTrue((Path(self._tmp.name) / "profile").is_dir())

    def test_reports_tshark_errors_and_backs_off(self):
        s = self.sensor(err="Capturing on 'Wi-Fi'\ntshark: The capture session could not be initiated "
                            "(Npcap is installed in Admin-only mode).\n")
        s.proc.wait(10)
        time.sleep(0.3)  # let the stderr thread finish
        self.assertIn("Admin-only", s.status)
        self.assertTrue(s.status.startswith("error: "))
        with mock.patch.object(s, "start") as start:
            s.keep_running()
            start.assert_not_called()          # failed straight away: wait before trying again
            self.assertGreater(s.retry_at, time.monotonic())
            s.retry_at = time.monotonic() - 1
            s.keep_running()
            start.assert_called_once()

    def test_stop_ends_tshark(self):
        s = self.sensor(linger=30)
        s.stop()
        self.assertIsNotNone(s.proc.poll())
        with mock.patch.object(s, "start") as start:
            s.keep_running()
            start.assert_not_called()


class WatcherPacketTest(DataDirTest):
    def setUp(self):
        super().setUp()
        store.set_kv("traffic", {"first_start": "2000-01-01T00:00:00"})
        store.set_kv("network", {"subnet": "192.168.50.0/24", "local_ip": "192.168.50.10"})
        for p in [mock.patch.object(traffic.plat, "check_signatures",
                                    side_effect=lambda paths: {p: SIGS[p] for p in paths if p in SIGS}),
                  mock.patch.object(traffic.plat, "risky_location", side_effect=lambda p: "\\temp\\" in p.lower()),
                  mock.patch.object(traffic.plat, "toast"), mock.patch("builtins.print")]:
            p.start()
            self.addCleanup(p.stop)
        self.w = traffic.Watcher()
        self.w.refresh_context()
        self.w.proc = lambda pid: PROCS.get(pid, ("", ""))
        self.w.threats.domains = {"bad.example"}
        self.w.threats.feodo = {"185.220.101.66"}

    def messages(self):
        return [a["msg"] for a in store.read_alerts()]

    def test_dns_lookup_of_malware_domain(self):
        self.w.check_packets([{"kind": "dns", "name": "cdn.bad.example", "answers": [], "response": False}])
        (msg,) = self.messages()
        self.assertIn("This PC looked up cdn.bad.example, a known malware-distribution domain", msg)

    def test_dns_answer_pointing_at_botnet_server(self):
        self.w.check_packets([{"kind": "dns", "name": "fine.example", "answers": ["8.8.8.8", "185.220.101.66"],
                               "response": True}])
        (msg,) = self.messages()
        self.assertIn("fine.example, which points to 185.220.101.66", msg)

    def test_https_site_names_the_program(self):
        self.w.check_packets([{"kind": "tls", "name": "www.bad.example", "dst": "8.8.8.8", "pid": 300},
                              {"kind": "tls", "name": "ok.example", "dst": "8.8.8.8", "pid": 300}])
        (msg,) = self.messages()
        name = traffic.plat.display_name(PROCS[300][0], "unsigned")
        self.assertIn(f"{name} opened an encrypted connection to www.bad.example (8.8.8.8)", msg)
        self.assertEqual(self.w.programs[PROCS[300][0]]["sites"], ["www.bad.example", "ok.example"])

    def test_https_site_from_a_program_that_has_exited(self):
        self.w.check_packets([{"kind": "tls", "name": "bad.example", "dst": "8.8.8.8", "pid": 999,
                               "path": r"C:\Tools\curl.exe"}])
        (msg,) = self.messages()
        self.assertIn(traffic.plat.display_name(r"C:\Tools\curl.exe", "curl"), msg)

    def test_https_site_from_a_process_we_could_not_name(self):
        self.w.check_packets([{"kind": "tls", "name": "bad.example", "dst": "8.8.8.8", "pid": 999, "path": ""}])
        (msg,) = self.messages()
        self.assertTrue(msg.startswith("A program that has since closed (process 999)"))

    def test_https_site_without_a_program(self):
        self.w.check_packets([{"kind": "tls", "name": "bad.example", "dst": "8.8.8.8", "pid": None}])
        (msg,) = self.messages()
        self.assertTrue(msg.startswith("Something on this PC"))

    def test_ignored_signed_program_skips_site_check(self):
        store.set_ignored("good", True)
        self.w.refresh_context()
        self.w.program_record(*PROCS[100])["signature"] = SIGS[PROCS[100][0]]
        self.w.check_packets([{"kind": "tls", "name": "bad.example", "dst": "8.8.8.8", "pid": 100}])
        self.assertEqual(self.messages(), [])

    def test_sensor_off_by_default_and_missing_tshark(self):
        self.w.start_sensor()
        self.assertEqual((self.w.sensor, self.w.sensor_status), (None, "off"))
        settings = config.load()
        settings["traffic"].update(packet_sensor=True, tshark=str(self.data / "missing.exe"))
        config.reset(settings)
        self.w.start_sensor()
        self.assertIsNone(self.w.sensor)
        self.assertTrue(self.w.sensor_status.startswith("tshark not found"))
        self.w.save()
        self.assertTrue(traffic.status()["sensor_status"].startswith("tshark not found"))


if __name__ == "__main__":
    unittest.main()
