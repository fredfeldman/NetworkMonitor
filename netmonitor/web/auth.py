"""Dashboard sign-in.

Used when the dashboard is reachable from other machines (the Pi). The password is
stored only as a salted PBKDF2 hash; sessions are random tokens kept (hashed) in the
database, so they survive a restart and setting a new password signs everyone out.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import secrets
import threading
import time
from collections import defaultdict, deque

from ..core import store
from ..core.util import now_iso

AUTH_KEY = "dashboard_auth"
SESSIONS_KEY = "dashboard_sessions"
ITERATIONS = 600_000
SESSION_DAYS = 30
COOKIE = "netmon_session"
MIN_PASSWORD = 8
MAX_FAILURES = 5            # per address ...
FAILURE_WINDOW = 15 * 60    # ... within 15 minutes

_lock = threading.Lock()
_failures: dict[str, deque] = defaultdict(deque)


# --------------------------------------------------------------------------- passwords

def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(iterations, base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(calc, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


def password_set() -> bool:
    return bool((store.get_kv(AUTH_KEY) or {}).get("hash"))


def set_password(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Use at least {MIN_PASSWORD} characters.")
    store.set_kv(AUTH_KEY, {"hash": hash_password(password), "set": now_iso()})
    store.set_kv(SESSIONS_KEY, {})  # sign everyone out


def check_password(password: str) -> bool:
    stored = (store.get_kv(AUTH_KEY) or {}).get("hash")
    return bool(stored) and verify_password(password, stored)


# --------------------------------------------------------------------------- sessions

def _token_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_session() -> str:
    token = secrets.token_urlsafe(32)
    with _lock:
        sessions = store.get_kv(SESSIONS_KEY) or {}
        now = time.time()
        sessions = {k: v for k, v in sessions.items() if v > now}
        sessions[_token_id(token)] = now + SESSION_DAYS * 86400
        store.set_kv(SESSIONS_KEY, sessions)
    return token


def valid_session(token: str | None) -> bool:
    if not token:
        return False
    expires = (store.get_kv(SESSIONS_KEY) or {}).get(_token_id(token))
    return bool(expires) and expires > time.time()


def end_session(token: str | None) -> None:
    if not token:
        return
    with _lock:
        sessions = store.get_kv(SESSIONS_KEY) or {}
        if sessions.pop(_token_id(token), None) is not None:
            store.set_kv(SESSIONS_KEY, sessions)


def session_cookie(token: str, secure: bool) -> str:
    return (f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_DAYS * 86400}"
            + ("; Secure" if secure else ""))


def clear_cookie(secure: bool) -> str:
    return f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + ("; Secure" if secure else "")


def token_from_cookie(header: str | None) -> str | None:
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE and v:
            return v
    return None


# --------------------------------------------------------------------------- guessing

def locked_out(addr: str) -> bool:
    with _lock:
        q = _failures[addr]
        while q and time.time() - q[0] > FAILURE_WINDOW:
            q.popleft()
        return len(q) >= MAX_FAILURES


def note_failure(addr: str) -> None:
    with _lock:
        _failures[addr].append(time.time())


def clear_failures(addr: str) -> None:
    with _lock:
        _failures.pop(addr, None)


# --------------------------------------------------------------------------- page

def login_page(message: str = "", host_label: str = "netmon") -> bytes:
    msg = f'<p class="err">{html.escape(message)}</p>' if message else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Network Monitor</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,-apple-system,"Segoe UI",sans-serif}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:Canvas;color:CanvasText}}
form{{width:min(340px,90vw);padding:28px;border:1px solid color-mix(in srgb,CanvasText 18%,transparent);border-radius:12px}}
h1{{font-size:20px;margin:0 0 4px}} p{{margin:0 0 18px;opacity:.7;font-size:14px}}
label{{display:block;font-size:13px;margin-bottom:6px}}
input{{width:100%;box-sizing:border-box;padding:10px;font-size:15px;border-radius:8px;
  border:1px solid color-mix(in srgb,CanvasText 30%,transparent);background:Field;color:FieldText}}
button{{margin-top:16px;width:100%;padding:10px;font-size:15px;border:0;border-radius:8px;background:#2563eb;color:#fff;cursor:pointer}}
.err{{color:#dc2626;opacity:1;margin:12px 0 0}}
</style></head><body>
<form method="post" action="/login">
  <h1>Network Monitor</h1><p>{html.escape(host_label)}</p>
  <label for="pw">Password</label>
  <input id="pw" name="password" type="password" autocomplete="current-password" autofocus required>
  <button type="submit">Sign in</button>{msg}
</form></body></html>""".encode()
