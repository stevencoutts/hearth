"""Hearth: core."""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlencode, urlparse

CONFIG_PATH = Path(os.environ.get("HEARTH_CONFIG", "/app/data/hearth.json"))
CONFIG_LOCK = threading.Lock()
WAKE = threading.Event()
SNAPSHOT: dict = {}
# The page already refreshes every 15s. Do not poll the devices faster than that.
POLL_SECONDS = 15
CONNECT_TIMEOUT = 3
HISTORY_LIMIT = 30
# One sample per fresh OPNsense poll. The first throughput slot has no rate.
HISTORY: list[dict] = []
# One sample per fresh UniFi poll. The first switch throughput slot has no rate.
SWITCH_HISTORY: list[dict] = []
# Same poll, access-point byte counters only. The first wireless rate slot is empty.
WIFI_HISTORY: list[dict] = []
# One Wi-Fi experience sample per fresh poll. Counts only, never a padded curve.
EXPERIENCE_HISTORY: list[dict] = []
# One sample per poll of the VPN container's interface counters (see vpn.py).
VPN_HISTORY: list[dict] = []
TIMEOUT = 6
SHELL_PATHS = {"/", "/index.html", "/overview", "/security", "/switching", "/wireless", "/dns", "/storage", "/crowdsec", "/admin"}
APPS = {
    "unifi": {
        "label": "UniFi",
        "env": {
            "url": "UNIFI_URL",
            "site": "UNIFI_SITE",
            "api_key": "UNIFI_API_KEY",
            "user": "UNIFI_USER",
            "password": "UNIFI_PASSWORD",
        },
    },
    "opnsense": {
        "label": "OPNsense",
        "env": {"url": "OPNSENSE_URL", "key": "OPNSENSE_KEY", "secret": "OPNSENSE_SECRET"},
    },
    "unas": {
        "label": "UNAS Pro",
        "env": {
            "url": "UNAS_URL",
            "api_key": "UNAS_API_KEY",
            "user": "UNAS_USER",
            "password": "UNAS_PASSWORD",
        },
    },
    "pihole": {
        "label": "Pi-hole",
        "env": {"url": "PIHOLE_URL", "password": "PIHOLE_PASSWORD", "api_key": "PIHOLE_API_KEY"},
    },
    "crowdsec": {
        "label": "CrowdSec",
        "env": {"url": "CROWDSEC_URL", "api_key": "CROWDSEC_API_KEY", "user": "CROWDSEC_MACHINE_ID", "password": "CROWDSEC_MACHINE_PASSWORD"},
    },
}

# ponytail: TLS verify off. UniFi, OPNsense, UNAS, and Pi-hole ship self-signed certs. Pin a CA when you have one.
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def load_store() -> dict:
    try:
        data = json.loads(CONFIG_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def write_store(data: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(CONFIG_PATH.parent, 0o700)
    except OSError:
        pass
    blob = json.dumps(data, indent=2).encode()
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    tmp.write_bytes(blob)
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG_PATH)
    try:
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass


def field(app: str, name: str, env_name: str, default: str = "") -> str:
    block = SNAPSHOT.get(app)
    if isinstance(block, dict) and name in block:
        return str(block.get(name) or "").strip()
    return env(env_name, default)


def effective_block(app: str) -> dict:
    spec = APPS[app]
    stored = load_store().get(app)
    block = stored if isinstance(stored, dict) else None

    def pick(name: str, default: str = "") -> str:
        if block is not None and name in block:
            return str(block.get(name) or "").strip()
        return env(spec["env"][name], default)

    return {name: pick(name, "default" if name == "site" else "") for name in spec["env"]}


def mask_secret(value: str) -> str:
    text = value.strip()
    if not text:
        return "not set"
    if len(text) <= 4:
        return "••••"
    return "••••" + text[-4:]


def secret_of(app: str, block: dict) -> str:
    if app == "opnsense":
        return str(block.get("secret") or "")
    if app == "pihole":
        return str(block.get("password") or block.get("api_key") or "")
    return str(block.get("api_key") or block.get("password") or "")


def block_configured(app: str, block: dict) -> bool:
    if not str(block.get("url") or "").strip():
        return False
    if app == "opnsense":
        return bool(str(block.get("key") or "").strip() and str(block.get("secret") or "").strip())
    if app == "pihole":
        return bool(str(block.get("password") or "").strip() or str(block.get("api_key") or "").strip())
    return bool(str(block.get("api_key") or "").strip() or (str(block.get("user") or "").strip() and str(block.get("password") or "").strip()))


def connection_public(app: str) -> dict:
    block = effective_block(app)
    url = base_url(block.get("url") or "")
    return {
        "app": app,
        "label": APPS[app]["label"],
        "host": host_of(url) if url else "",
        "secret": mask_secret(secret_of(app, block)),
        "configured": block_configured(app, block),
    }


def wake_poller() -> None:
    WAKE.set()


def base_url(raw: str) -> str:
    raw = raw.strip().rstrip("/")
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def host_of(url: str) -> str:
    return urlparse(url).hostname or url


def tidy_error(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return http_hint(exc.code)
    text = str(exc).strip() or exc.__class__.__name__
    if "timed out" in text.lower():
        return "Timed out"
    if "Connection refused" in text:
        return "Connection refused"
    return text[:180]


def http_hint(code: int) -> str:
    if code == 401:
        return "Login was refused"
    if code == 403:
        return "Missing permission for this read"
    if code == 404:
        return "This firmware has no such path"
    return f"HTTP {code}"


def json_body(raw: bytes):
    if not raw:
        return {}
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return {}


def data_list(payload) -> list:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        return payload["data"]
    return []


def as_float(value) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.search(r"-?\d+(?:\.\d+)?", value)
        if match:
            return float(match.group())
    return None


def trim_num(value: float | None) -> str:
    if value is None:
        return "—"
    if abs(value - round(value)) < 0.05:
        return str(int(round(value)))
    return f"{value:.1f}"


def human_bytes(num: float | None) -> str:
    if num is None:
        return "—"
    size = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if size < 1024 or unit == "PB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return "—"


def human_uptime(value) -> str:
    if isinstance(value, str):
        text = value.strip()
        match = re.match(r"^(?:(\d+)\s+days?,\s*)?(\d+):(\d+):(\d+)$", text)
        if match:
            days = int(match.group(1) or 0)
            hours = int(match.group(2))
            minutes = int(match.group(3))
            if days:
                return f"{days}d {hours}h" if hours else f"{days}d"
            if hours:
                return f"{hours}h {minutes}m"
            return f"{minutes}m"
    seconds = as_float(value)
    if seconds is None:
        text = str(value or "").strip()
        return text or "—"
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h" if hours else f"{days}d"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def cap_rows(rows: list[dict], limit: int) -> list[dict]:
    if len(rows) <= limit:
        return rows
    extra = len(rows) - limit
    return rows[:limit] + [{"name": f"{extra} more", "meta": "", "state": "", "tone": "idle"}]


def card(
    *,
    kicker: str,
    product: str,
    unit: str,
    configured: bool = False,
    ok: bool = False,
    tone: str = "idle",
        status_label: str = "Not set",
        headline: str = "–",
    host: str = "",
    hint: str = "",
    warning: str = "",
    stats: list | None = None,
    groups: list | None = None,
) -> dict:
    return {
        "kicker": kicker,
        "product": product,
        "unit": unit,
        "configured": configured,
        "ok": ok,
        "tone": tone,
        "status_label": status_label,
        "headline": headline,
        "host": host,
        "hint": hint,
        "warning": warning,
        "stats": stats or [],
        "groups": groups or [],
    }


class Client:
    """Small HTTPS client. ProxyHandler({}) keeps LAN calls off an ambient proxy."""

    def __init__(self, headers: dict | None = None):
        self.jar = CookieJar()
        self.csrf = ""
        self.extra = dict(headers or {})
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=SSL_CTX),
            urllib.request.HTTPCookieProcessor(self.jar),
        )

    def call(self, method: str, url: str, body: dict | None = None, timeout: int = TIMEOUT):
        headers = {"Accept": "application/json", **self.extra}
        if self.csrf:
            headers["x-csrf-token"] = self.csrf
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            resp = self.opener.open(req, timeout=timeout)
            raw = resp.read()
            code = resp.status
            hdrs = resp.headers
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            code = exc.code
            hdrs = exc.headers
        token = ""
        if hdrs:
            token = hdrs.get("x-csrf-token") or hdrs.get("X-CSRF-Token") or ""
        if token:
            self.csrf = token
        for cookie in self.jar:
            if cookie.name.lower() in ("csrf_token", "csrf") and cookie.value:
                self.csrf = cookie.value
        return code, raw


def idle_card(kicker: str, product: str, unit: str, hint: str) -> dict:
    return card(kicker=kicker, product=product, unit=unit, hint=hint)


def missing_card(kicker: str, product: str, unit: str, host: str, hint: str) -> dict:
    return card(
        kicker=kicker,
        product=product,
        unit=unit,
        configured=True,
        tone="warn",
        status_label="Needs credentials",
        host=host,
        hint=hint,
    )


def down_card(kicker: str, product: str, unit: str, host: str, hint: str) -> dict:
    return card(
        kicker=kicker,
        product=product,
        unit=unit,
        configured=True,
        tone="bad",
        status_label="Unreachable",
        host=host,
        hint=hint,
    )


def opnsense_get(client: Client, url: str, paths: list[str]):
    last_code, last_raw = 0, b""
    for path in paths:
        code, raw = client.call("GET", url + path)
        last_code, last_raw = code, raw
        if code == 200:
            return json_body(raw), ""
        if code not in (403, 404):
            break
    return {}, http_hint(last_code) if last_code else "No response"


def database_url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def connect():
    """One short-lived connection. The HTTP handler and the poller never share one."""
    import psycopg

    url = database_url()
    if not url:
        raise RuntimeError("DATABASE_URL is not set")
    return psycopg.connect(url, connect_timeout=CONNECT_TIMEOUT, options="-c statement_timeout=3000")


def norm_mac(value) -> str:
    return str(value or "").strip().lower()
