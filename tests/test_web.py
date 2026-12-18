"""The dashboard server: same JSON as before the refactor, and the same request guards."""
import http.client
import json
import threading
import unittest
from unittest import mock

from netmonitor.core import store
from netmonitor.web import app
from tests.helpers import DataDirTest

# Every key ui.html reads from /api/state (unchanged by the refactor).
STATE_KEYS = {"devices", "listeners", "network", "system", "alerts", "last_scan", "gateway", "scanning",
              "traffic", "router", "scan_error", "host"}
DEVICE_KEYS = {"mac", "ip", "ips", "name", "hostname", "category", "notes", "status", "first_seen", "last_seen",
               "online", "random", "router", "ident", "identifying"}


class WebTest(DataDirTest):
    legacy_files = ("state.json", "traffic.json", "alerts.log")

    def setUp(self):
        super().setUp()
        self.server = app.Server(("127.0.0.1", 0), app.Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, body=None, host=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if body is not None:
            h.update({"Content-Type": "application/json", "X-Netmon": "1"})
        h.update(headers or {})
        c.request(method, path, body=None if body is None else json.dumps(body), headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def state(self):
        status, data = self.request("GET", "/api/state")
        self.assertEqual(status, 200)
        return json.loads(data)

    def test_page_and_state_shape(self):
        status, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"<html", page.lower())
        s = self.state()
        self.assertEqual(set(s), STATE_KEYS)
        self.assertEqual(len(s["devices"]), 3)
        self.assertEqual(set(s["devices"][0]), DEVICE_KEYS)
        router = next(d for d in s["devices"] if d["mac"] == "60:cf:84:00:00:01")
        self.assertTrue(router["router"])
        self.assertTrue(router["online"])
        self.assertEqual(s["network"]["subnet"], "192.168.50.0/24")
        self.assertEqual(s["traffic"]["ignored"], ["Sonarr", "foo.exe"])
        self.assertEqual(s["alerts"][0]["source"], "Traffic")
        self.assertFalse(s["router"]["configured"])

    def test_dns_rebinding_blocked(self):
        status, _ = self.request("GET", "/api/state", host="evil.example:80")
        self.assertEqual(status, 403)

    def test_post_needs_custom_header(self):
        # A cross-site form post can't add the X-Netmon header or a JSON content type.
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", "/api/scan", headers={"Host": f"127.0.0.1:{self.port}",
                                                 "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(c.getresponse().status, 403)
        c.close()

    def test_edit_device(self):
        status, data = self.request("POST", "/api/device", body={"mac": "52-72-CE-00-01-16", "name": "Alex's phone",
                                                                 "status": "trusted", "category": "Phone"})
        self.assertEqual(status, 200)
        dev = next(d for d in json.loads(data)["devices"] if d["mac"] == "52:72:ce:00:01:16")
        self.assertEqual((dev["name"], dev["status"], dev["category"]), ("Alex's phone", "trusted", "Phone"))

    def test_bad_requests(self):
        self.assertEqual(self.request("POST", "/api/device", body={"mac": "52:72:ce:00:01:16", "status": "bogus"})[0], 400)
        self.assertEqual(self.request("POST", "/api/device", body={"mac": "00:00:00:00:00:99", "name": "x"})[0], 404)
        self.assertEqual(self.request("POST", "/api/device", body=["not", "an", "object"])[0], 400)
        self.assertEqual(self.request("POST", "/api/nope", body={})[0], 404)

    def test_forget(self):
        self.assertEqual(self.request("POST", "/api/forget", body={"mac": "52:72:ce:00:01:16"})[0], 200)
        self.assertIsNone(store.get_device("52:72:ce:00:01:16"))
        self.assertEqual(self.request("POST", "/api/forget", body={"mac": "52:72:ce:00:01:16"})[0], 404)

    def test_ignore_updates_store(self):
        app.set_ignore({"name": "Radarr", "ignore": True})
        self.assertIn("Radarr", store.ignored())
        app.set_ignore({"name": "radarr", "ignore": False})
        self.assertNotIn("Radarr", store.ignored())

    def test_large_responses_arrive_whole(self):
        # Pages over 64 KB used to stop at 65,280 bytes now and then on Windows (see
        # Server.shutdown_request). The dashboard page itself is over 64 KB.
        size = len(app.UI_FILE.read_bytes())
        self.assertGreater(size, 65536)
        for _ in range(100):
            status, page = self.request("GET", "/")
            self.assertEqual((status, len(page)), (200, size))


class CloseTest(unittest.TestCase):
    def test_waits_for_client_to_hang_up_without_half_closing(self):
        sock = mock.Mock()
        sock.recv.side_effect = [b"", AssertionError("read after EOF")]
        server = mock.Mock(spec=app.Server)
        app.Server.shutdown_request(server, sock)
        sock.shutdown.assert_not_called()  # an early FIN is what lost data
        sock.recv.assert_called_once()
        server.close_request.assert_called_once_with(sock)


if __name__ == "__main__":
    unittest.main()
