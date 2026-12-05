"""Admin sign-in: tokens, lockout, and the HTTP gate."""
from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402
from hearth import auth  # noqa: E402


def _call(port: int, method: str, path: str, body: dict | None = None, cookie: str = ""):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), json.loads(err.read() or b"{}")


def test_tokens():
    import os

    old = os.environ.get("HEARTH_ADMIN_PASSWORD")
    os.environ["HEARTH_ADMIN_PASSWORD"] = "correct horse"
    try:
        token = auth.issue(now=1000)
        assert auth.valid(token, now=1001)
        assert not auth.valid(token, now=1000 + auth.SESSION_SECONDS + 1)
        assert not auth.valid(token.replace(".", ".0", 1), now=1001)
        os.environ["HEARTH_ADMIN_PASSWORD"] = "changed"
        assert not auth.valid(token, now=1001), "changing the password ends old sessions"
        assert auth.cookie_token("a=1; hearth_session=xyz; b=2") == "xyz"
        for i in range(auth.LOCKOUT_AFTER):
            assert not auth.check_password("198.51.100.7", "nope", now=50 + i)
        assert auth.locked_out("198.51.100.7", now=60)
        assert not auth.check_password("198.51.100.7", "changed", now=60), "locked out even with the right password"
        assert auth.check_password("198.51.100.7", "changed", now=60 + auth.LOCKOUT_SECONDS)
    finally:
        if old is None:
            os.environ.pop("HEARTH_ADMIN_PASSWORD", None)
        else:
            os.environ["HEARTH_ADMIN_PASSWORD"] = old
        auth._FAILS.clear()


def test_http_gate():
    import os

    old = os.environ.get("HEARTH_ADMIN_PASSWORD")
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        os.environ.pop("HEARTH_ADMIN_PASSWORD", None)
        code, _, body = _call(port, "GET", "/api/session")
        assert code == 200 and body == {"required": False, "signed_in": False}
        code, _, body = _call(port, "GET", "/api/admin")
        assert code == 200 and body["login_required"] is False

        os.environ["HEARTH_ADMIN_PASSWORD"] = "s3cret"
        code, headers, body = _call(port, "GET", "/api/admin")
        assert code == 401 and headers.get("X-Hearth-Login") == "required" and body["login"] is True
        for method, path in [("POST", "/api/admin/unifi"), ("DELETE", "/api/admin/unifi"), ("POST", "/api/dns/host"),
                             ("DELETE", "/api/pihole/allow/example.com"), ("POST", "/api/wireless/ap/abc")]:
            code, headers, _ = _call(port, method, path, {"confirm": True} if method == "POST" else None)
            assert code == 401 and headers.get("X-Hearth-Login") == "required", (method, path, code)
        code, _, _ = _call(port, "GET", "/api/status")
        assert code == 200, "the dashboard stays open"

        code, _, body = _call(port, "POST", "/api/login", {"password": "wrong"})
        assert code == 401 and body["error"] == "Wrong password"
        code, headers, _ = _call(port, "POST", "/api/login", {"password": "s3cret"})
        assert code == 200
        set_cookie = headers.get("Set-Cookie", "")
        assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie and "Secure" not in set_cookie
        cookie = set_cookie.split(";", 1)[0]
        code, _, body = _call(port, "GET", "/api/session", cookie=cookie)
        assert body == {"required": True, "signed_in": True}
        code, _, body = _call(port, "GET", "/api/admin", cookie=cookie)
        assert code == 200 and body["login_required"] is True
        code, headers, _ = _call(port, "POST", "/api/logout", {}, cookie=cookie)
        assert code == 200 and "Max-Age=0" in headers.get("Set-Cookie", "")
    finally:
        server.shutdown()
        auth._FAILS.clear()
        if old is None:
            os.environ.pop("HEARTH_ADMIN_PASSWORD", None)
        else:
            os.environ["HEARTH_ADMIN_PASSWORD"] = old
