"""Hearth: admin sign-in.

Set HEARTH_ADMIN_PASSWORD and every change (Admin keys, DNS, Pi-hole, AP restarts)
plus reading /api/admin needs a signed-in browser. The dashboard itself stays open.
Unset, Hearth behaves as before and says so on the Admin page.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time

COOKIE = "hearth_session"
SESSION_SECONDS = 12 * 3600
# five wrong passwords from one address locks that address out for this long
LOCKOUT_SECONDS = 300
LOCKOUT_AFTER = 5

_FAILS: dict[str, list[float]] = {}
_FAILS_LOCK = threading.Lock()


def admin_password() -> str:
    return os.environ.get("HEARTH_ADMIN_PASSWORD", "")


def required() -> bool:
    return bool(admin_password())


def _key(password: str) -> bytes:
    # Derived from the password, so sessions survive a restart and all end when the password changes.
    return hashlib.sha256(b"hearth-session\0" + password.encode()).digest()


def issue(now: float | None = None) -> str:
    password = admin_password()
    expires = int((now if now is not None else time.time()) + SESSION_SECONDS)
    sig = hmac.new(_key(password), str(expires).encode(), hashlib.sha256).hexdigest()
    return f"{expires}.{sig}"


def valid(token: str, now: float | None = None) -> bool:
    password = admin_password()
    if not password or not token or "." not in token:
        return False
    expires, sig = token.split(".", 1)
    if not expires.isdigit() or int(expires) < (now if now is not None else time.time()):
        return False
    want = hmac.new(_key(password), expires.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)


def cookie_token(header: str | None) -> str:
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            return value
    return ""


def allowed(cookie_header: str | None) -> bool:
    return not required() or valid(cookie_token(cookie_header))


def locked_out(address: str, now: float | None = None) -> bool:
    now = now if now is not None else time.time()
    with _FAILS_LOCK:
        recent = [t for t in _FAILS.get(address, []) if now - t < LOCKOUT_SECONDS]
        _FAILS[address] = recent
        return len(recent) >= LOCKOUT_AFTER


def check_password(address: str, attempt: str, now: float | None = None) -> bool:
    """Constant-time compare, counting failures per address."""
    now = now if now is not None else time.time()
    if locked_out(address, now):
        return False
    good = required() and hmac.compare_digest(attempt.encode(), admin_password().encode())
    with _FAILS_LOCK:
        if good:
            _FAILS.pop(address, None)
        else:
            _FAILS.setdefault(address, []).append(now)
    return good


def set_cookie(token: str, secure: bool) -> str:
    flags = f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS if token else 0}"
    return flags + ("; Secure" if secure else "")
