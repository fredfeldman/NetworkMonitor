"""Dashboard sign-in and the host allow-list (the Pi's dashboard is reachable from the network)."""
import http.client
import json
import threading
import time
import unittest
import urllib.parse
from unittest import mock

from netmonitor.core import store
from netmonitor.web import app, auth
from tests.helpers import DataDirTest


class PasswordTest(DataDirTest):
    def test_hash_round_trip(self):
        h = auth.hash_password("correct horse", iterations=1000)
        self.assertTrue(h.startswith("pbkdf2_sha256$1000$"))
        self.assertNotIn("correct horse", h)
        self.assertTrue(auth.verify_password("correct horse", h))
        self.assertFalse(auth.verify_password("wrong", h))
        self.assertFalse(auth.verify_password("x", "garbage"))

    def test_set_password(self):
        self.assertFalse(auth.password_set())
        with self.assertRaises(ValueError):
            auth.set_password("short")
        auth.set_password("long enough")
        self.assertTrue(auth.password_set())
        self.assertTrue(auth.check_password("long enough"))
        self.assertFalse(auth.check_password("nope nope"))

    def test_sessions(self):
        auth.set_password("long enough")
        t = auth.new_session()
        self.assertTrue(auth.valid_session(t))
        self.assertFalse(auth.valid_session(t + "x"))
        self.assertNotIn(t, json.dumps(store.get_kv(auth.SESSIONS_KEY)))  # stored hashed
        auth.end_session(t)
        self.assertFalse(auth.valid_session(t))
        t2 = auth.new_session()
        auth.set_password("another one")                                   # new password signs everyone out
        self.assertFalse(auth.valid_session(t2))

    def test_cookie(self):
        c = auth.session_cookie("abc", secure=True)
        for part in ("netmon_session=abc", "HttpOnly", "SameSite=Strict", "Secure", "Path=/"):
            self.assertIn(part, c)
        self.assertNotIn("Secure", auth.session_cookie("abc", secure=False))
        self.assertEqual(auth.token_from_cookie("a=1; netmon_session=tok; b=2"), "tok")
        self.assertIsNone(auth.token_from_cookie(None))

    def test_lockout(self):
        for _ in range(auth.MAX_FAILURES):
            self.assertFalse(auth.locked_out("10.0.0.5"))
            auth.note_failure("10.0.0.5")
        self.assertTrue(auth.locked_out("10.0.0.5"))
        self.assertFalse(auth.locked_out("10.0.0.6"))
        with mock.patch("time.time", return_value=time.time() + auth.FAILURE_WINDOW + 1):
            self.assertFalse(auth.locked_out("10.0.0.5"))
        auth.clear_failures("10.0.0.5")


class HostsTest(DataDirTest):
    def tearDown(self):
        app.configure("127.0.0.1", 8765, False)
        super().tearDown()

    def test_local_only(self):
        app.configure("127.0.0.1", 8765, False)
        self.assertFalse(app.settings["auth"])
        self.assertTrue(app.host_allowed("127.0.0.1:8765", 8765))
        self.assertTrue(app.host_allowed("localhost:8765", 8765))
        self.assertTrue(app.host_allowed("[::1]:8765", 8765))
        self.assertFalse(app.host_allowed("127.0.0.1:9999", 8765))
        self.assertFalse(app.host_allowed("evil.example:8765", 8765))
        self.assertFalse(app.host_allowed("raspberrypi.local:8765", 8765))

    def test_lan(self):
        with mock.patch("socket.gethostname", return_value="RaspberryPi"), \
             mock.patch.object(app.plat, "local_addresses", return_value=["192.168.50.2", "fe80::1%eth0"]), \
             mock.patch.object(app.config, "get", side_effect=lambda s, k: ["pi.tail1234.ts.net"]
                               if k == "allowed_hosts" else app.config.DEFAULTS[s][k]):
            app.configure("0.0.0.0", 8765, True)
        self.assertTrue(app.settings["auth"])
        for ok in ("192.168.50.2:8765", "raspberrypi.local:8765", "RASPBERRYPI:8765", "[fe80::1]:8765",
                   "pi.tail1234.ts.net:8765", "192.168.50.2"):
            self.assertTrue(app.host_allowed(ok, 8765), ok)
        for bad in ("evil.example:8765", "192.168.50.3:8765", "raspberrypi.evil.example:8765", ""):
            self.assertFalse(app.host_allowed(bad, 8765), bad)


class LoginFlowTest(DataDirTest):
    """The dashboard as it runs on the Pi: password required."""

    def setUp(self):
        super().setUp()
        auth.set_password("pi dashboard pw")
        self.server = app.Server(("127.0.0.1", 0), app.Handler)
        self.port = self.server.server_address[1]
        app.configure("0.0.0.0", self.port, False)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: app.configure("127.0.0.1", 8765, False))
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, body=None, headers=None, form=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}"}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form)
            h["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body)
            h.update({"Content-Type": "application/json", "X-Netmon": "1"})
        h.update(headers or {})
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = (r.status, dict(r.getheaders()), r.read())
        c.close()
        return out

    def sign_in(self):
        status, headers, _ = self.request("POST", "/login", form={"password": "pi dashboard pw"})
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        return {"Cookie": cookie.split(";")[0]}

    def test_signed_out(self):
        status, headers, _ = self.request("GET", "/")
        self.assertEqual((status, headers["Location"]), (303, "/login"))
        self.assertEqual(self.request("GET", "/api/state")[0], 401)
        self.assertEqual(self.request("POST", "/api/scan", body={})[0], 401)
        status, _, page = self.request("GET", "/login")
        self.assertEqual(status, 200)
        self.assertIn(b'type="password"', page)

    def test_sign_in_and_out(self):
        jar = self.sign_in()
        status, _, data = self.request("GET", "/api/state", headers=jar)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(data)["host"]["auth"])
        self.assertEqual(self.request("GET", "/login", headers=jar)[0], 303)  # already signed in
        status, headers, _ = self.request("POST", "/api/logout", body={}, headers=jar)
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        self.assertEqual(self.request("GET", "/api/state", headers=jar)[0], 401)

    def test_wrong_password_and_lockout(self):
        for _ in range(auth.MAX_FAILURES):
            self.assertEqual(self.request("POST", "/login", form={"password": "guess"})[0], 401)
        self.assertEqual(self.request("POST", "/login", form={"password": "pi dashboard pw"})[0], 429)
        self.assertIn("Wrong dashboard password", store.read_alerts()[0]["msg"])
        auth.clear_failures("127.0.0.1")

    def test_forged_cookie(self):
        self.assertEqual(self.request("GET", "/api/state", headers={"Cookie": "netmon_session=forged"})[0], 401)

    def test_api_still_needs_header_when_signed_in(self):
        jar = self.sign_in()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", "/api/scan", headers={"Host": f"127.0.0.1:{self.port}", **jar,
                                                 "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(c.getresponse().status, 403)
        c.close()


class StartupTest(DataDirTest):
    def test_lan_needs_password(self):
        with mock.patch.object(app.config, "get", side_effect=lambda s, k: "0.0.0.0" if k == "host"
                               else app.config.DEFAULTS[s][k]), \
             self.assertRaises(SystemExit) as e:
            app.main(["--no-window"])
        self.assertIn("set-password", str(e.exception))
        app.configure("127.0.0.1", 8765, False)


if __name__ == "__main__":
    unittest.main()
