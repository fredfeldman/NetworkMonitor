"""The scan's checks, fed with recorded network data instead of a live network."""
import unittest
from datetime import datetime
from unittest import mock

from netmonitor import scan
from netmonitor.core import store
from netmonitor.core.alerts import Alerts
from tests.helpers import DataDirTest

ROUTER = ("192.168.50.1", "60:cf:84:00:00:01")
NET = {"alias": "Ethernet", "ip": "192.168.50.10", "subnet": "192.168.50.0/24", "gateway": "192.168.50.1",
       "mac": "11:22:33:44:55:66", "dns": ["192.168.50.1"]}


def new_state():
    return {"loaded_at": "2026-12-17T09:00:00", "network": {}, "devices": {}, "listeners": {}, "flags": {},
            "last_logon_check": None, "scan_started": "2026-12-17T10:00:00"}


class ChecksTest(DataDirTest):
    def setUp(self):
        super().setUp()
        self.state = new_state()
        self.alerts = Alerts(self.state["flags"], echo=False)

    def run_devices(self, arp, first_run=False, idents=None):
        self.alerts = Alerts(self.state["flags"], echo=False)
        scan.check_devices(self.state, self.alerts, NET, arp, first_run, idents, names={})
        return self.alerts.items

    # --- devices
    def test_first_run_trusts_everything_silently(self):
        items = self.run_devices({ROUTER[0]: ROUTER[1], "192.168.50.7": "ac:41:6a:00:00:07"}, first_run=True)
        self.assertEqual(items, [])
        self.assertTrue(all(d["trusted"] for d in self.state["devices"].values()))

    def test_new_device_alert_says_what_it_looks_like(self):
        self.run_devices({ROUTER[0]: ROUTER[1]}, first_run=True)
        items = self.run_devices({ROUTER[0]: ROUTER[1], "192.168.50.20": "64:eb:8c:00:00:20"},
                                 idents={"64:eb:8c:00:00:20": {"description": "Epson ET-8550 (Seiko Epson)",
                                                               "suggested_name": "EPSON123"}})
        self.assertEqual(len(items), 1)
        sev, msg = items[0]
        self.assertEqual(sev, "MEDIUM")
        self.assertIn("looks like: Epson ET-8550 (Seiko Epson) named 'EPSON123'", msg)
        self.assertFalse(self.state["devices"]["64:eb:8c:00:00:20"]["trusted"])

    def test_random_mac_hint(self):
        self.run_devices({ROUTER[0]: ROUTER[1]}, first_run=True)
        (sev, msg), = self.run_devices({"192.168.50.116": "52:72:ce:00:01:16"})
        self.assertIn("phone/laptop (randomized MAC)", msg)

    def test_ip_history_keeps_last_five(self):
        mac = "ac:41:6a:00:00:07"
        for i in range(7):
            self.run_devices({f"192.168.50.{30 + i}": mac}, first_run=True)
        self.assertEqual(self.state["devices"][mac]["ips"], [f"192.168.50.{30 + i}" for i in range(2, 7)])
        self.assertEqual(self.state["devices"][mac]["last_ip"], "192.168.50.36")

    def test_blocked_device_alerts_once_until_it_leaves(self):
        mac = "de:ad:be:ef:00:01"
        self.run_devices({"192.168.50.200": mac}, first_run=True)
        self.state["devices"][mac]["blocked"] = True
        self.assertEqual(self.run_devices({"192.168.50.200": mac})[0][0], "HIGH")
        self.assertEqual(self.run_devices({"192.168.50.200": mac}), [])        # still there: no repeat
        self.run_devices({})                                                   # gone
        self.assertEqual(len(self.run_devices({"192.168.50.200": mac})), 1)  # back: alert again

    # --- ARP spoofing
    def test_gateway_mac_change(self):
        scan.check_arp_spoofing(self.state, self.alerts, NET, {ROUTER[0]: ROUTER[1]})
        self.assertEqual(self.state["network"]["gateway_mac"], ROUTER[1])
        scan.check_arp_spoofing(self.state, self.alerts, NET, {ROUTER[0]: "66:66:66:66:66:66"})
        (sev, msg), = self.alerts.items
        self.assertEqual(sev, "HIGH")
        self.assertIn("ARP spoofing", msg)

    def test_router_mac_answering_for_several_ips(self):
        scan.check_arp_spoofing(self.state, self.alerts, NET, {ROUTER[0]: ROUTER[1], "192.168.50.66": ROUTER[1]})
        self.assertEqual(self.alerts.items[0][0], "HIGH")

    def test_ordinary_duplicate_is_info(self):
        scan.check_arp_spoofing(self.state, self.alerts, NET, {ROUTER[0]: ROUTER[1],
                                                               "192.168.50.5": "aa:aa:aa:aa:aa:aa",
                                                               "192.168.50.6": "aa:aa:aa:aa:aa:aa"})
        self.assertEqual([s for s, _ in self.alerts.items], ["INFO"])

    # --- DNS
    def test_dns_change(self):
        scan.check_dns(self.state, self.alerts, NET)
        self.assertEqual(self.alerts.items, [])
        scan.check_dns(self.state, self.alerts, {**NET, "dns": ["6.6.6.6"]})
        self.assertEqual(self.alerts.items[0][0], "HIGH")

    # --- this computer
    def test_listeners(self):
        tcp = [{"state": "Listen", "la": "0.0.0.0", "lp": 445, "proc": "System", "pid": 4},
               {"state": "Listen", "la": "127.0.0.1", "lp": 9999, "proc": "local-only", "pid": 9}]
        scan.check_listeners(self.state, self.alerts, tcp, first_run=True)
        self.assertEqual(list(self.state["listeners"]), ["tcp/445/System"])
        tcp.append({"state": "Listen", "la": "0.0.0.0", "lp": 3389, "proc": "svchost", "pid": 7})
        scan.check_listeners(self.state, self.alerts, tcp, first_run=False)
        msgs = [m for _, m in self.alerts.items]
        self.assertTrue(any("New program accepting network connections: svchost" in m for m in msgs))
        self.assertTrue(any("Remote Desktop is open" in m for m in msgs))

    def test_connections(self):
        tcp = [{"state": "Established", "la": "192.168.50.10", "lp": 50000, "ra": "203.0.113.9", "rp": 4444,
                "proc": "evil", "pid": 1},
               {"state": "Established", "la": "192.168.50.10", "lp": 3389, "ra": "198.51.100.7", "rp": 50001,
                "proc": "svchost", "pid": 2},
               {"state": "Established", "la": "192.168.50.10", "lp": 3389, "ra": "192.168.50.20", "rp": 50001,
                "proc": "svchost", "pid": 2}]
        with mock.patch.object(scan, "is_public", side_effect=lambda ip: not ip.startswith("192.168.")):
            scan.check_connections(self.state, self.alerts, tcp)
        self.assertEqual(len(self.alerts.items), 2)  # the LAN RDP session is fine

    def test_logon_summary(self):
        since = datetime(2026, 12, 17, 9, 0)
        events = [{"user": "alex", "ip": "203.0.113.5"}] * 4 + [{"user": "admin", "ip": "-"}]
        sev, msg = scan.summarize_logons(events, since)
        self.assertEqual(sev, "HIGH")
        self.assertIn(f"5 failed {scan.plat.LOGON_KIND}(s)", msg)  # Windows logon / SSH login
        self.assertIn("203.0.113.5 x4", msg)
        self.assertEqual(scan.summarize_logons(events[:2], since)[0], "INFO")
        self.assertIsNone(scan.summarize_logons([], since))

    # --- neighbour filtering
    def test_filter_neighbors(self):
        pairs = [("192.168.50.1", "60:cf:84:00:00:01"), ("192.168.50.255", "ff:ff:ff:ff:ff:ff"),
                 ("224.0.0.22", "01:00:5e:00:00:16"), ("192.168.142.254", "00:50:56:00:00:fe"),
                 ("192.168.50.9", "00:00:00:00:00:00"), ("junk", "60:cf:84:00:00:02")]
        self.assertEqual(scan.filter_neighbors(pairs, "192.168.50.0/24"), {"192.168.50.1": "60:cf:84:00:00:01"})


class FullScanTest(DataDirTest):
    """A whole scan with the network calls replaced, saved to and reloaded from the database."""

    def fake_scan(self, arp_pairs, tcp=()):
        p = scan.plat
        with mock.patch.object(p, "get_network", return_value={**NET, "prefix": 24, "gateway": NET["gateway"]}), \
             mock.patch.object(scan, "ping_sweep"), \
             mock.patch.object(p, "read_neighbors", return_value=arp_pairs), \
             mock.patch.object(p, "get_tcp", return_value=list(tcp)), \
             mock.patch.object(p, "failed_logons", return_value=None), \
             mock.patch.object(p, "toast") as toast, \
             mock.patch.object(scan, "port_open", return_value=False), \
             mock.patch.object(scan, "resolve_names", return_value={}), \
             mock.patch("builtins.print"):
            args = mock.Mock(no_toast=False, no_identify=True)
            alerts = scan.run_scan(args)
        return alerts, toast

    def test_scan_round_trip(self):
        alerts, toast = self.fake_scan([ROUTER])
        self.assertEqual(alerts.items, [])                       # first run = baseline
        devs = store.load_devices()
        self.assertIn(ROUTER[1], devs)
        self.assertIn(NET["mac"], devs)                          # this PC is added too
        self.assertEqual(store.network()["gateway_mac"], ROUTER[1])
        self.assertIn("noadmin_noted", store.load_flags("scan"))

        alerts, toast = self.fake_scan([ROUTER, ("192.168.50.99", "64:eb:8c:00:00:99")])
        self.assertEqual(len(alerts.items), 1)
        toast.assert_called_once()
        self.assertEqual(store.read_alerts()[0]["source"], "Network")
        info = store.scan_info()
        self.assertEqual(info["scan_started"], store.get_device("64:eb:8c:00:00:99")["last_seen"])


if __name__ == "__main__":
    unittest.main()
