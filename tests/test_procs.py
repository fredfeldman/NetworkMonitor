"""Finding the program behind a process ID."""
import unittest
from unittest import mock

from netmonitor import procs

VPN = r"C:\VPN\vpn-service.exe"


class ProcsTest(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.process_path = mock.Mock(return_value="")
        self.service_path = mock.Mock(return_value="")
        for target, name, new in ((procs.time, "time", lambda: self.now),
                                  (procs.plat, "process_path", self.process_path),
                                  (procs.plat, "process_names", lambda: {7: "vpn-service"}),
                                  (procs.plat, "service_path", self.service_path),
                                  (procs.plat, "SYSTEM_PIDS", {4: "System"})):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.p = procs.Procs()

    def test_failed_lookup_is_retried(self):
        self.assertEqual(self.p.get(7), ("", "vpn-service"))
        self.service_path.return_value = VPN
        self.assertEqual(self.p.get(7), ("", "vpn-service"))  # not on every look
        self.now += procs.RETRY_FIRST
        self.assertEqual(self.p.get(7), (VPN, "vpn-service"))
        self.now += procs.RETRY_MAX * 2
        self.p.get(7)
        self.assertEqual(self.service_path.call_count, 2)  # found: never looked up again

    def test_retries_back_off(self):
        for _ in range(3600):
            self.p.get(7)
            self.now += 1
        self.assertLess(self.service_path.call_count, 12)

    def test_system_process_is_final(self):
        self.p.get(4)
        self.now += procs.RETRY_MAX * 2
        self.assertEqual(self.p.get(4), ("", "System"))
        self.process_path.assert_not_called()

    def test_prune_forgets_reused_ids(self):
        self.p.get(7)
        self.p.prune({4})
        self.assertEqual((self.p.found, self.p.retry, self.p.names), ({}, {}, {}))


if __name__ == "__main__":
    unittest.main()
