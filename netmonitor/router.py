#!/usr/bin/env python3
"""
router.py - reads AiProtection status from an ASUS router.

The router login is stored in data/router.cred. On Windows it is encrypted with DPAPI, so
only your Windows account on this PC can decrypt it; on the Pi the file is readable only
by the netmon service account (mode 600). It is only ever sent over HTTPS
(port 8443), and the router's certificate is pinned the first time we connect, so a
device impersonating the router can't collect the password.

    python router.py status      show the last AiProtection check
    python router.py check       check now
    python router.py forget      delete the saved login
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

from .core import config, store
from .core.util import now_iso
from .platform import current as plat

STATUS_KEY = "router_status"
PURPOSE = "netmon-router"   # DPAPI entropy; must stay the same or saved logins can't be read
PORT = 8443
USER_AGENT = "asusrouter--DUTUtil-"
TIMEOUT = 10

# AiProtection switches (names from the router's AiProtection page).
FEATURES = [
    ("wrs_mals_enable", "Malicious sites blocking", "mals_n", "wrs_mals_t"),
    ("wrs_vp_enable", "Two-way IPS", "vp_n", "wrs_vp_t"),
    ("wrs_cc_enable", "Infected device prevention and blocking", "cc_n", "wrs_cc_t"),
]
KEYS = ["wrs_protect_enable", "TM_EULA", "productid", "firmver", "buildno", "extendno"] + \
       [k for f in FEATURES for k in (f[0], f[3])]

ERRORS = {2: "the router refused the session", 3: "wrong username or password",
          7: "too many failed logins: the router has locked logins for a while",
          9: "someone else is signed in to the router", 10: "the router wants a CAPTCHA (sign in once in a browser)",
          11: "the router needs a password reset"}


class RouterError(Exception):
    def __init__(self, msg: str, stop: bool = False):
        super().__init__(msg)
        self.stop = stop  # don't retry until the login is changed (avoids lockouts)


# --------------------------------------------------------------------------- saved login

def cred_file() -> Path:
    return config.data_dir() / "router.cred"


def _protect(data: bytes) -> bytes:
    try:
        return plat.protect(data, PURPOSE)
    except OSError as e:
        raise RouterError(f"couldn't encrypt the router login: {e}", True)


def _unprotect(data: bytes) -> bytes:
    try:
        return plat.unprotect(data, PURPOSE)
    except OSError as e:
        raise RouterError(f"couldn't decrypt the saved router login: {e}", True)


def save_login(user: str, password: str, host: str) -> None:
    blob = _protect(json.dumps({"user": user, "password": password}).encode())
    rec = {"host": host, "login": base64.b64encode(blob).decode(), "cert_sha256": None,
           "saved": now_iso(), "id": time.time_ns()}
    _write(cred_file(), rec)


def load_cred() -> dict | None:
    try:
        with open(cred_file(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def configured() -> bool:
    return cred_file().exists()


def forget_login() -> None:
    cred_file().unlink(missing_ok=True)
    store.delete_kv(STATUS_KEY)


def _write(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{time.time_ns()}.tmp")
    # Owner-only (mode 600): on Linux this is what protects the saved login.
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1)
    tmp.replace(path)


# --------------------------------------------------------------------------- HTTP

class Session:
    def __init__(self, cred: dict):
        self.cred = cred
        self.host = cred["host"]
        self.token = ""

    def _conn(self) -> http.client.HTTPSConnection:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # routers use self-signed certs: we pin it instead
        conn = http.client.HTTPSConnection(self.host, PORT, timeout=TIMEOUT, context=ctx)
        try:
            conn.connect()
        except (OSError, socket.timeout) as e:
            raise RouterError(f"can't reach the router's secure admin page ({self.host}:{PORT}): {e}")
        fp = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        pinned = self.cred.get("cert_sha256")
        if pinned is None:
            self.cred["cert_sha256"] = fp
            _write(cred_file(), self.cred)
        elif pinned != fp:
            conn.close()
            raise RouterError("the router's security certificate has changed, so the login was NOT sent. "
                              "If you reset or updated the router, save the login again; otherwise "
                              "something on your network may be impersonating the router.", True)
        return conn

    def request(self, method: str, path: str, body: str | None = None) -> str:
        conn = self._conn()
        headers = {"User-Agent": USER_AGENT, "Referer": f"https://{self.host}:{PORT}/"}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.token:
            headers["Cookie"] = f"asus_token={self.token}"
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.read(2_000_000).decode("utf-8", "replace")
        except (OSError, http.client.HTTPException) as e:
            raise RouterError(f"the router stopped answering: {e}")
        finally:
            conn.close()

    @staticmethod
    def _check_error(text: str) -> None:
        m = re.search(r'"error_status"\s*:\s*"?(\d+)', text)
        if not m:
            return
        code = int(m.group(1))
        if code in (0, 8, 200):
            return
        msg = ERRORS.get(code, f"router error {code}")
        if code == 7:
            lock = re.search(r'"remaining_lock_time"\s*:\s*"?(\d+)', text)
            if lock:
                msg += f" ({int(lock.group(1)) // 60 + 1} min left)"
        raise RouterError(msg, stop=code in (3, 7, 10, 11))

    def login(self) -> None:
        login = json.loads(_unprotect(base64.b64decode(self.cred["login"])))
        auth = base64.b64encode(f"{login['user']}:{login['password']}".encode()).decode()
        text = self.request("POST", "/login.cgi", "login_authorization=" + urllib.parse.quote(auth))
        self._check_error(text)
        m = re.search(r'"asus_token"\s*:\s*"([^"]+)"', text)
        if not m:
            raise RouterError("the router didn't accept the login (no session token)")
        self.token = m.group(1)

    def logout(self) -> None:
        try:
            self.request("POST", "/Logout.asp", "")
        except RouterError:
            pass
        self.token = ""

    def nvram(self, keys: list[str]) -> dict:
        hook = ";".join(f"nvram_get({k})" for k in keys) + ";"
        text = self.request("POST", "/appGet.cgi", "hook=" + urllib.parse.quote(hook))
        self._check_error(text)
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            raise RouterError("unexpected answer from the router (appGet)")
        return {k: str(v) for k, v in data.items()}

    def events(self) -> dict:
        """Blocked-event counts, from the page the router's AiProtection screen uses."""
        text = self.request("GET", "/getAiProtectionEvent.asp")
        counts = {}
        for key in ("mals_n", "vp_n", "cc_n"):
            m = re.search(rf'["\']?{key}["\']?\s*[:=]\s*["\']?(\d+)', text)
            if m:
                counts[key] = int(m.group(1))
        return counts


# --------------------------------------------------------------------------- check

def check() -> dict:
    """Log in, read AiProtection status, log out. Saves and returns the result."""
    cred = load_cred()
    if not cred:
        return {"configured": False}
    prev = load_status()
    if prev.get("stopped") and prev.get("cred_id") == cred.get("id"):
        return prev  # last attempt hit a hard error with this login: don't risk a lockout
    out: dict = {"configured": True, "host": cred["host"], "checked": now_iso(),
                 "cred_id": cred.get("id")}
    s = Session(cred)
    try:
        s.login()
        try:
            nv = s.nvram(KEYS)
            try:
                ev = s.events()
            except RouterError:
                ev = {}
        finally:
            s.logout()
        on = nv.get("wrs_protect_enable") == "1"
        out.update(ok=True, enabled=on, eula=nv.get("TM_EULA") == "1",
                   model=nv.get("productid", ""),
                   firmware=".".join(x for x in (nv.get("firmver", ""), nv.get("buildno", ""), nv.get("extendno", "")) if x),
                   features=[{"key": k, "name": name, "on": on and nv.get(k) == "1",
                              "switch": nv.get(k), "blocked": ev.get(n),
                              "since": datetime.fromtimestamp(int(nv[t])).isoformat(timespec="seconds")
                              if nv.get(t, "0").isdigit() and int(nv.get(t, "0")) > 0 else None}
                             for k, name, n, t in FEATURES],
                   events_available=bool(ev), raw={k: nv.get(k) for k in KEYS if k in nv})
    except RouterError as e:
        out.update(ok=False, error=str(e), stopped=e.stop)
        if prev.get("ok"):  # keep showing the last good reading
            out["last_good"] = {k: prev[k] for k in ("checked", "enabled", "features", "model") if k in prev}
        elif prev.get("last_good"):
            out["last_good"] = prev["last_good"]
    save_status(out)
    return out


def save_status(status: dict) -> None:
    store.set_kv(STATUS_KEY, status)


def load_status() -> dict:
    return store.get_kv(STATUS_KEY) or {"configured": configured()}


def main(argv=None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    cmd = argv[0] if argv else "status"
    if cmd == "forget":
        forget_login()
        print("Router login deleted.")
        return
    st = check() if cmd == "check" else load_status()
    if not st.get("configured"):
        print("No router login saved. Add it in the dashboard (Overview > AiProtection > Set up).")
        return
    if not st.get("ok"):
        print("Last check failed:", st.get("error", "not checked yet"))
        return
    print(f"{st['model']} {st['firmware']} - AiProtection {'ON' if st['enabled'] else 'OFF'} (checked {st['checked']})")
    for f in st["features"]:
        print(f"  {'on ' if f['on'] else 'OFF'}  {f['name']}" + (f"  - {f['blocked']} blocked" if f["blocked"] is not None else ""))

