#!/usr/bin/env python3
"""Hearth: one read-only page for UniFi, OPNsense, and UNAS Pro."""

from __future__ import annotations

import base64
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

INDEX = Path(__file__).with_name("index.html")
CONFIG_PATH = Path(os.environ.get("HEARTH_CONFIG", "/app/data/hearth.json"))
POLL_LOCK = threading.Lock()
CACHE: dict = {"at": 0.0, "body": None}
SNAPSHOT: dict = {}
CACHE_SECONDS = 10
HISTORY_LIMIT = 30
# One sample per fresh OPNsense poll. The first throughput slot has no rate.
HISTORY: list[dict] = []
TIMEOUT = 6
SHELL_PATHS = {"/security", "/switching", "/wireless", "/dns", "/storage", "/admin"}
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
}

# ponytail: TLS verify off. These consoles ship self-signed certs. Pin a CA when you have one.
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
    return str(block.get("api_key") or block.get("password") or "")


def block_configured(app: str, block: dict) -> bool:
    if not str(block.get("url") or "").strip():
        return False
    if app == "opnsense":
        return bool(str(block.get("key") or "").strip() and str(block.get("secret") or "").strip())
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


def bust_cache() -> None:
    CACHE["at"] = 0.0
    CACHE["body"] = None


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


def unifi_login(client: Client, url: str, user: str, password: str) -> str:
    # ponytail: login every poll. Cache the cookie if a console rate-limits logins.
    code, _raw = client.call("POST", url + "/api/auth/login", {"username": user, "password": password})
    if code == 200:
        return "os"
    classic, _raw = client.call(
        "POST",
        url + "/api/login",
        {"username": user, "password": password, "remember": False},
    )
    if classic == 200:
        return "classic"
    raise RuntimeError(http_hint(code if code != 404 else classic))


def fetch_json(client: Client, url: str):
    code, raw = client.call("GET", url)
    if code != 200:
        raise RuntimeError(http_hint(code))
    return json_body(raw)


def device_tone(device: dict) -> str:
    state = device.get("state")
    if isinstance(state, str):
        word = state.lower()
        if word in ("online", "connected", "ok"):
            return "ok"
        if word in ("offline", "disconnected", "down"):
            return "bad"
        return "warn"
    if state == 1:
        return "ok"
    if state in (0, 6, 11):
        return "bad"
    return "warn"


def device_state(device: dict) -> str:
    state = device.get("state")
    if isinstance(state, str):
        return state.replace("_", " ").title()
    labels = {
        0: "Offline",
        1: "Online",
        2: "Pending",
        4: "Upgrading",
        5: "Provisioning",
        6: "Heartbeat missed",
        11: "Isolated",
    }
    return labels.get(state, "Unknown" if state is None else f"State {state}")


def device_kind(device: dict) -> str:
    kind = str(device.get("type") or "").lower()
    model = str(device.get("model") or device.get("shortname") or "").upper()
    features = device.get("features") or []
    if isinstance(features, str):
        features = [features]
    feature_text = " ".join(str(item).lower() for item in features)
    if kind in {"usw", "switch"} or "switching" in feature_text:
        return "switch"
    if kind == "uap" or kind.startswith("uap") or "accesspoint" in feature_text.replace(" ", ""):
        return "ap"
    if model.startswith(("USW", "US-", "US8", "US16", "US24", "US48", "USL")):
        return "switch"
    if model.startswith(("U7", "U6", "UAP", "UAL")) or model.startswith("AC-"):
        return "ap"
    return "other"


def device_name(device: dict) -> str:
    return (
        device.get("name")
        or device.get("hostname")
        or device.get("mac")
        or device.get("macAddress")
        or "Unnamed device"
    )


def client_wired(client: dict) -> bool | None:
    if "is_wired" in client:
        return bool(client.get("is_wired"))
    kind = str(client.get("type") or client.get("access") or "").lower()
    if any(word in kind for word in ("wireless", "wifi", "wlan")):
        return False
    if any(word in kind for word in ("wired", "wire", "ethernet")):
        return True
    return None


def present_unifi(health: list, devices: list, clients: list, host: str, total: int | None = None) -> dict:
    by_sub = {}
    for item in health:
        if isinstance(item, dict) and item.get("subsystem"):
            by_sub[item["subsystem"]] = item
    wan = by_sub.get("wan") or {}
    wan_status = str(wan.get("status") or "")
    count = total if total is not None else len(clients)
    wired_flags = [client_wired(item) for item in clients]
    stats = []
    if clients and all(flag is not None for flag in wired_flags) and (total is None or total == len(clients)):
        wired = sum(1 for flag in wired_flags if flag)
        guests = sum(1 for item in clients if item.get("is_guest"))
        stats.append({"label": "Wireless", "value": str(len(clients) - wired)})
        stats.append({"label": "Wired", "value": str(wired)})
        if guests:
            stats.append({"label": "Guests", "value": str(guests)})
    online = sum(1 for item in devices if device_tone(item) == "ok")
    if devices:
        stats.append({"label": "Devices", "value": f"{online}/{len(devices)} online"})
    wan_ip = wan.get("wan_ip") or wan.get("ip") or ""
    wan_name = wan.get("isp_name") or wan.get("gw_name") or ""
    if wan_ip or wan_name:
        stats.insert(0, {"label": "WAN", "value": str(wan_ip or wan_name)})

    if wan_status and wan_status != "ok":
        tone, label = "bad", "WAN down"
    elif any(device_tone(item) == "bad" for item in devices):
        tone, label = "warn", "Device offline"
    elif wan_status == "ok" or devices or clients:
        tone, label = "ok", "WAN online" if wan_status == "ok" else "Online"
    else:
        tone, label = "warn", "No data"

    switches, access_points = [], []
    for item in devices:
        if not isinstance(item, dict):
            continue
        kind = device_kind(item)
        if kind == "other":
            continue
        model = str(item.get("model") or item.get("shortname") or item.get("type") or "").strip()
        bits = [model] if model else []
        clients_here = item.get("num_sta")
        if clients_here is None:
            clients_here = item.get("clientCount")
        ports = item.get("port_table")
        if kind == "switch" and isinstance(ports, list) and ports:
            if any(isinstance(port, dict) and "up" in port for port in ports):
                up = sum(1 for port in ports if isinstance(port, dict) and port.get("up"))
                bits.append(f"{up}/{len(ports)} ports up")
            else:
                bits.append(f"{len(ports)} ports")
        elif kind == "switch":
            port_count = as_float(item.get("num_port") or item.get("port_num"))
            if port_count:
                bits.append(f"{int(port_count)} ports")
        if isinstance(clients_here, (int, float)) and not isinstance(clients_here, bool):
            bits.append(f"{int(clients_here)} clients")
        row = {
            "name": str(device_name(item)),
            "meta": " · ".join(bit for bit in bits if bit),
            "state": device_state(item),
            "tone": device_tone(item),
        }
        (switches if kind == "switch" else access_points).append(row)
    order = {"bad": 0, "warn": 1, "ok": 2, "idle": 3}
    switches.sort(key=lambda row: (order[row["tone"]], row["name"].lower()))
    access_points.sort(key=lambda row: (order[row["tone"]], row["name"].lower()))
    groups = []
    if switches:
        groups.append({"title": "Switches", "rows": cap_rows(switches, 24)})
    if access_points:
        groups.append({"title": "Access points", "rows": cap_rows(access_points, 24)})
    return card(
        kicker="Network",
        product="UniFi",
        unit="clients",
        configured=True,
        ok=True,
        tone=tone,
        status_label=label,
        headline=trim_num(float(count)) if count else "0",
        host=host,
        stats=stats[:8],
        groups=groups,
    )


def gateway_tone(item: dict) -> str:
    status = str(item.get("status") or "").lower()
    # OPNsense status "none" means the gateway is online. No monitor address is not an alarm.
    if status in ("none", "online", "ok"):
        return "ok"
    if status in ("down", "force_down", "offline"):
        return "bad"
    if "loss" in status or "delay" in status:
        return "warn"
    translated = str(item.get("status_translated") or "").lower()
    if translated in ("down", "offline") or "offline" in translated:
        return "bad"
    if "online" in translated or status == "":
        return "ok"
    return "warn"


def gateway_label(item: dict) -> str:
    translated = str(item.get("status_translated") or "").strip()
    if translated and translated.lower() != "none":
        return translated
    status = str(item.get("status") or "").lower()
    if status in ("", "none", "online", "ok"):
        return "Online"
    return status.replace("_", " ").title()


def parse_measure(value) -> float | None:
    text = str(value or "")
    if "~" in text or not text.strip():
        return None
    return as_float(text)


def cpu_percent(resources: dict, sample: float | None = None) -> float | None:
    cpu = resources.get("cpu") if isinstance(resources.get("cpu"), dict) else {}
    used = as_float(cpu.get("used") if isinstance(cpu, dict) else None)
    if used is None and isinstance(cpu, dict):
        used = as_float(cpu.get("usage"))
    idle = as_float(cpu.get("idle")) if isinstance(cpu, dict) else None
    if used is None and idle is not None:
        used = max(0.0, 100 - idle)
    if used is None:
        used = sample
    if used is None:
        return None
    return max(0.0, min(100.0, used))


def memory_percent(resources: dict) -> float | None:
    memory = resources.get("memory") if isinstance(resources.get("memory"), dict) else {}
    if not isinstance(memory, dict):
        return None
    total = as_float(memory.get("total"))
    used = as_float(memory.get("used"))
    if total and used is not None and total > 0:
        return used / total * 100
    return None


def disk_percent(resources: dict, disk_payload) -> float | None:
    devices = None
    disk = resources.get("disk") if isinstance(resources.get("disk"), dict) else None
    if isinstance(disk, dict) and isinstance(disk.get("devices"), list):
        devices = disk["devices"]
    if not devices and isinstance(disk_payload, dict) and isinstance(disk_payload.get("devices"), list):
        devices = disk_payload["devices"]
    if not devices and isinstance(disk_payload, list):
        devices = disk_payload
    if not devices:
        return None
    root = next((item for item in devices if isinstance(item, dict) and item.get("mountpoint") == "/"), None)
    if not isinstance(root, dict):
        root = next((item for item in devices if isinstance(item, dict)), None)
    if not isinstance(root, dict):
        return None
    pct = as_float(root.get("used_pct") or root.get("capacity"))
    if pct is None:
        total = as_float(root.get("total_bytes"))
        used = as_float(root.get("used_bytes"))
        if total and used is not None and total > 0:
            pct = used / total * 100
    if pct is None:
        return None
    return max(0.0, min(100.0, pct))


def load_reading(resources: dict, clock: dict | None) -> tuple[str, str]:
    raw = None
    if isinstance(clock, dict) and clock.get("loadavg") not in (None, ""):
        raw = clock.get("loadavg")
    elif isinstance(resources, dict) and resources.get("loadavg") not in (None, ""):
        raw = resources.get("loadavg")
    elif isinstance(resources, dict) and resources.get("load") not in (None, ""):
        raw = resources.get("load")
    if isinstance(raw, str):
        parts = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, list):
        parts = [f"{as_float(part):.2f}" for part in raw if as_float(part) is not None]
    else:
        number = as_float(raw)
        parts = [f"{number:.2f}"] if number is not None else []
    if not parts:
        return "", ""
    unit = ""
    if len(parts) >= 3:
        unit = f"5m {parts[1]} · 15m {parts[2]}"
    elif len(parts) == 2:
        unit = f"5m {parts[1]}"
    return parts[0], unit


def uptime_text(resources: dict, clock: dict | None) -> str:
    raw = ""
    if isinstance(clock, dict) and clock.get("uptime"):
        raw = clock.get("uptime")
    elif isinstance(resources, dict) and resources.get("uptime"):
        raw = resources.get("uptime")
    if raw in ("", None):
        return ""
    text = human_uptime(raw)
    return "" if text == "—" else text


def state_count(payload) -> tuple[str, str] | None:
    if not isinstance(payload, dict):
        return None
    current = None
    for key in ("current", "count", "states"):
        current = as_float(payload.get(key))
        if current is not None:
            break
    if current is None:
        return None
    limit = as_float(payload.get("limit") or payload.get("max"))
    unit = f"of {trim_num(limit)}" if limit else "states"
    return trim_num(current), unit


def firewall_version(info: dict) -> str:
    if not isinstance(info, dict):
        return ""
    version = str(info.get("product_version") or "").strip()
    if version:
        return version
    versions = info.get("versions")
    if isinstance(versions, list) and versions:
        text = str(versions[0]).strip()
        if text.lower().startswith("opnsense "):
            text = text.split(" ", 1)[1]
        return text
    return ""


def version_lines(info: dict) -> list[str]:
    if not isinstance(info, dict) or not isinstance(info.get("versions"), list):
        return []
    lines = []
    for item in info["versions"][:4]:
        text = str(item).strip()
        if text and "click to" not in text.lower():
            lines.append(text)
    return lines


SKIP_INTERFACES = {"lo0", "enc0", "pflog0", "pfsync0"}


def interface_items(payload) -> list[dict]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict) and isinstance(payload.get("statistics"), dict):
        items = []
        for item in payload["statistics"].values():
            if not isinstance(item, dict):
                continue
            device = str(item.get("name") or "").strip()
            items.append(
                {
                    "device": device,
                    "identifier": device,
                    "description": device,
                    "status": "",
                    "enabled": True,
                    "is_physical": False,
                    "statistics": {
                        "bytes received": item.get("received-bytes"),
                        "bytes transmitted": item.get("sent-bytes"),
                    },
                }
            )
        return items
    return []


def iter_interfaces(payload):
    for item in interface_items(payload):
        device = str(item.get("device") or "").strip()
        if device in SKIP_INTERFACES:
            continue
        ident = str(item.get("identifier") or "").strip()
        physical = bool(item.get("is_physical"))
        if item.get("enabled") is False:
            continue
        if not ident and not physical:
            continue
        desc = str(item.get("description") or "").strip()
        if desc and desc.lower() != "unassigned interface":
            name = desc
        elif ident:
            name = ident
        else:
            name = device or "Interface"
        status = str(item.get("status") or "").strip().lower()
        if status == "up":
            state, tone = "Up", "ok"
        elif status == "no carrier":
            state, tone = "No carrier", "idle"
        elif status == "down":
            state, tone = "Down", "idle"
        elif isinstance(item.get("flags"), list) and "up" in item["flags"]:
            state, tone = "Up", "ok"
        else:
            state, tone = "—", "idle"
        stats = item.get("statistics") if isinstance(item.get("statistics"), dict) else {}
        received = None
        sent = None
        for key in ("bytes received", "received-bytes", "inbytes"):
            received = as_float(stats.get(key))
            if received is not None:
                break
        for key in ("bytes transmitted", "sent-bytes", "outbytes"):
            sent = as_float(stats.get(key))
            if sent is not None:
                break
        yield {
            "name": name,
            "device": device,
            "physical": physical,
            "state": state,
            "tone": tone,
            "rx": received,
            "tx": sent,
        }


def interface_rows(payload) -> list[dict]:
    rows = []
    for item in iter_interfaces(payload):
        bits = []
        if item["device"] and item["device"] != item["name"]:
            bits.append(item["device"])
        if item["rx"] is not None:
            bits.append(f"{human_bytes(item['rx'])} in")
        if item["tx"] is not None:
            bits.append(f"{human_bytes(item['tx'])} out")
        rows.append(
            {
                "name": item["name"],
                "meta": " · ".join(bits),
                "state": item["state"],
                "tone": item["tone"],
            }
        )
    rows.sort(key=lambda row: (row["tone"] != "ok", {"wan": 0, "lan": 1}.get(row["name"].lower(), 2), row["name"].lower()))
    return rows


def interface_counters(payload) -> list[dict]:
    counters = []
    for item in iter_interfaces(payload):
        if item["rx"] is None and item["tx"] is None:
            continue
        ident = item["device"] or item["name"]
        counters.append(
            {
                "id": ident,
                "name": item["name"],
                "device": item["device"] or item["name"],
                "physical": item["physical"],
                "rx": item["rx"],
                "tx": item["tx"],
            }
        )
    return counters


def chart_num(value, places: int = 2):
    if value is None:
        return None
    return round(float(value), places)


def counter_rate(prev, curr, dt: float) -> float | None:
    if prev is None or curr is None or dt <= 0:
        return None
    delta = curr - prev
    if delta < 0:
        return None
    return delta / dt


def push_sample(history: list, sample: dict) -> None:
    history.append(sample)
    overflow = len(history) - HISTORY_LIMIT
    if overflow > 0:
        del history[:overflow]


def _bytes_moved(points: list[tuple]) -> float:
    moved = 0.0
    last = None
    for rx, tx in points:
        if last is not None:
            for prev, curr in ((last[0], rx), (last[1], tx)):
                if prev is not None and curr is not None and curr >= prev:
                    moved += curr - prev
        last = (rx, tx)
    return moved


def choose_iface(history: list[dict]) -> dict | None:
    seen: dict[str, dict] = {}
    for sample in history:
        for iface in sample.get("ifaces") or []:
            if iface.get("rx") is None and iface.get("tx") is None:
                continue
            slot = seen.setdefault(
                iface["id"],
                {"id": iface["id"], "name": iface["name"], "device": iface.get("device") or iface["name"], "physical": False, "points": [], "last_bytes": 0.0},
            )
            slot["name"] = iface["name"]
            slot["device"] = iface.get("device") or slot["device"]
            slot["physical"] = slot["physical"] or bool(iface.get("physical"))
            slot["points"].append((iface.get("rx"), iface.get("tx")))
            slot["last_bytes"] = (iface.get("rx") or 0) + (iface.get("tx") or 0)
    if not seen:
        return None
    pool = [item for item in seen.values() if item["physical"]] or list(seen.values())
    return max(pool, key=lambda item: (_bytes_moved(item["points"]), item["last_bytes"]))


def throughput_series(history: list[dict], chosen: dict) -> tuple[list, list]:
    incoming: list = []
    outgoing: list = []
    prev = None
    prev_t = None
    for sample in history:
        iface = next((item for item in sample.get("ifaces") or [] if item.get("id") == chosen["id"]), None)
        if prev is None or iface is None or prev_t is None:
            incoming.append(None)
            outgoing.append(None)
        else:
            dt = sample["t"] - prev_t
            incoming.append(chart_num(counter_rate(prev.get("rx"), iface.get("rx"), dt)))
            outgoing.append(chart_num(counter_rate(prev.get("tx"), iface.get("tx"), dt)))
        if iface is None:
            prev = None
            prev_t = None
        else:
            prev = iface
            prev_t = sample["t"]
    return incoming, outgoing


def rate_text(value) -> str:
    if value is None:
        return ""
    if 0 < value < 1:
        return f"{value:.2f} B/s"
    return human_bytes(value) + "/s"


def latest_number(values: list):
    for value in reversed(values):
        if value is not None:
            return value
    return None


def firewall_charts(history: list[dict]) -> dict:
    chosen = choose_iface(history)
    throughput = None
    if chosen:
        incoming, outgoing = throughput_series(history, chosen)
        throughput = {
            "name": chosen["name"],
            "device": chosen["device"],
            "in": incoming,
            "out": outgoing,
            "in_text": rate_text(latest_number(incoming)),
            "out_text": rate_text(latest_number(outgoing)),
        }
    return {
        "cpu": [chart_num(sample.get("cpu")) for sample in history],
        "memory": [chart_num(sample.get("mem")) for sample in history],
        "throughput": throughput,
    }


def remember_firewall(cpu, mem, payload) -> dict:
    push_sample(
        HISTORY,
        {"t": time.time(), "cpu": cpu, "mem": mem, "ifaces": interface_counters(payload)},
    )
    return firewall_charts(HISTORY)


def meter(label: str, pct: float | None) -> dict:
    if pct is None:
        return {"label": label, "text": "—"}
    return {"label": label, "pct": round(pct, 1), "text": f"{trim_num(pct)}%"}


def hero(label: str, value: str, unit: str = "", tone: str = "ok", emphasis: bool = False) -> dict:
    item = {"label": label, "value": value, "unit": unit, "tone": tone}
    if emphasis:
        item["emphasis"] = True
    return item


def present_opnsense(
    gateways: list,
    resources: dict,
    info: dict,
    host: str,
    clock: dict | None = None,
    disk: dict | None = None,
    states=None,
    interfaces=None,
    cpu_used: float | None = None,
) -> dict:
    resources = resources if isinstance(resources, dict) else {}
    info = info if isinstance(info, dict) else {}
    rows = []
    delays = []
    for item in gateways:
        if not isinstance(item, dict):
            continue
        delay = parse_measure(item.get("delay"))
        loss = parse_measure(item.get("loss"))
        if delay is not None:
            delays.append(delay)
        bits = []
        if delay is not None:
            bits.append(f"{trim_num(delay)} ms")
        elif str(item.get("delay") or "") == "~" or str(item.get("loss") or "") == "~":
            bits.append("not monitored")
        if loss is not None:
            bits.append(f"{trim_num(loss)}% loss")
        rows.append(
            {
                "name": str(item.get("name") or "Gateway"),
                "meta": " · ".join(bits),
                "state": gateway_label(item),
                "tone": gateway_tone(item),
            }
        )

    used = cpu_percent(resources, cpu_used)
    mem_pct = memory_percent(resources)
    disk_pct = disk_percent(resources, disk)
    uptime = uptime_text(resources, clock)
    load_value, load_unit = load_reading(resources, clock)
    counted = state_count(states)

    stats = []
    if used is not None:
        stats.append({"label": "CPU", "value": f"{trim_num(used)}%"})
    if mem_pct is not None:
        stats.append({"label": "Memory", "value": f"{trim_num(mem_pct)}%"})
    if disk_pct is not None:
        stats.append({"label": "Disk", "value": f"{trim_num(disk_pct)}%"})
    if uptime:
        stats.append({"label": "Uptime", "value": uptime})
    if load_value:
        stats.append({"label": "Load", "value": load_value})
    if counted:
        stats.append({"label": "States", "value": counted[0]})

    down = [row for row in rows if row["tone"] == "bad"]
    warn = [row for row in rows if row["tone"] == "warn"]
    if down:
        tone, label = "bad", "Gateway down"
    elif warn:
        tone, label = "warn", "Gateway degraded"
    elif rows or stats:
        tone, label = "ok", "Online"
    else:
        tone, label = "warn", "No data"
    gateway_tone_name = "bad" if down else "warn" if warn else "ok" if rows else "idle"

    if delays:
        headline, unit = trim_num(delays[0]), "ms"
    elif rows:
        up = sum(1 for row in rows if row["tone"] == "ok")
        headline, unit = str(up), "gateways up"
    else:
        headline, unit = "–", "ms"

    up = sum(1 for row in rows if row["tone"] == "ok")
    figures = [
        hero("Gateways", str(up) if rows else "—", "up" if rows else "", gateway_tone_name),
        hero("CPU", f"{trim_num(used)}%" if used is not None else "—", "used" if used is not None else "", "ok" if used is not None else "idle"),
        hero("Memory", f"{trim_num(mem_pct)}%" if mem_pct is not None else "—", "used" if mem_pct is not None else "", "ok" if mem_pct is not None else "idle"),
        hero("Disk", f"{trim_num(disk_pct)}%" if disk_pct is not None else "—", "used" if disk_pct is not None else "", "ok" if disk_pct is not None else "idle"),
        hero("Uptime", uptime or "—", "", "ok" if uptime else "idle"),
        hero("Load", load_value or "—", load_unit, "ok" if load_value else "idle"),
    ]
    if delays:
        figures.append(hero("Latency", trim_num(max(delays)), "ms", "warn" if warn or down else "ok"))
    if counted:
        figures.append(hero("States", counted[0], counted[1], "ok", True))

    reported = str(info.get("name") or "").strip()
    details = version_lines(info)
    version = firewall_version(info)
    if reported and " " not in reported:
        host = reported
    if details:
        pass
    elif version:
        host = f"{host} · {version}" if host else version

    groups = []
    if rows:
        groups.append({"title": "Gateways", "rows": cap_rows(rows, 8)})
    if interfaces is not None:
        groups.append({"title": "Interfaces", "rows": cap_rows(interface_rows(interfaces), 16)})

    presented = card(
        kicker="Firewall",
        product="OPNsense",
        unit=unit,
        configured=True,
        ok=True,
        tone=tone,
        status_label=label,
        headline=headline,
        host=host,
        stats=stats[:8],
        groups=groups,
    )
    presented["figures"] = figures
    presented["meters"] = [meter("CPU", used), meter("Memory", mem_pct), meter("Disk", disk_pct)]
    presented["details"] = details
    return presented


def raid_label(level: str) -> str:
    text = str(level or "").strip()
    if text.lower().startswith("raid"):
        return "RAID " + text[4:]
    return text or "Pool"


def present_unas(storage: dict | None, info: dict | None, drives: list | None, netio: dict | None, host: str) -> dict:
    storage = storage or {}
    info = info or {}
    pools = [item for item in storage.get("pools") or [] if isinstance(item, dict)]
    disks = [item for item in storage.get("disks") or [] if isinstance(item, dict)]
    pools.sort(key=lambda pool: as_float(pool.get("capacity")) or 0, reverse=True)
    main = pools[0] if pools else None
    used_pct = None
    if main:
        capacity = as_float(main.get("capacity"))
        usage = as_float(main.get("usage"))
        if capacity and usage is not None and capacity > 0:
            used_pct = usage / capacity * 100

    stats = []
    for pool in pools[:2]:
        capacity = as_float(pool.get("capacity"))
        usage = as_float(pool.get("usage"))
        level = raid_label(str(pool.get("preferLevel") or ""))
        number = pool.get("number") or ""
        label = f"Pool {number} · {level}".strip(" ·")
        if capacity and usage is not None:
            value = f"{human_bytes(usage)} of {human_bytes(capacity)}"
        else:
            value = str(pool.get("status") or "—")
        stats.append({"label": label, "value": value})

    cpu = info.get("cpu") if isinstance(info.get("cpu"), dict) else {}
    load = as_float(cpu.get("currentLoad")) if isinstance(cpu, dict) else None
    temp = as_float(cpu.get("temperature")) if isinstance(cpu, dict) else None
    if load is not None:
        cpu_value = f"{trim_num(load)}%"
        if temp is not None:
            cpu_value += f" · {trim_num(temp)}°"
        stats.append({"label": "CPU", "value": cpu_value})
    memory = info.get("memory") if isinstance(info.get("memory"), dict) else {}
    total = as_float(memory.get("total")) if isinstance(memory, dict) else None
    available = as_float(memory.get("available")) if isinstance(memory, dict) else None
    free = as_float(memory.get("free")) if isinstance(memory, dict) else None
    mem_pct = None
    if total and total > 0:
        if available is not None:
            mem_pct = (total - available) / total * 100
        elif free is not None:
            mem_pct = (total - free) / total * 100
    if mem_pct is not None:
        stats.append({"label": "Memory", "value": f"{trim_num(mem_pct)}%"})
    if isinstance(netio, dict):
        receive = as_float(netio.get("receiveKBPS"))
        if receive is not None:
            stats.append({"label": "Receive", "value": human_bytes(receive * 1024) + "/s"})

    disk_rows = []
    for disk in disks:
        state = str(disk.get("state") or "")
        if state.lower() == "empty":
            continue
        slot = disk.get("slotId") or disk.get("location") or "?"
        model = disk.get("model") or disk.get("type") or "Disk"
        temp_c = as_float(disk.get("temperature"))
        meta = str(model)
        if temp_c is not None:
            meta = f"{model} · {trim_num(temp_c)}°"
        tone = "ok" if state.lower() in ("optimal", "healthy", "ok", "normal") else "warn"
        if state.lower() in ("faulted", "failed", "critical", "offline"):
            tone = "bad"
        disk_rows.append(
            {
                "name": f"Bay {slot}",
                "meta": meta,
                "state": state.replace("_", " ").title() if state else "Unknown",
                "tone": tone,
            }
        )
    disk_rows.sort(key=lambda row: row["name"])

    share_rows = []
    for drive in drives or []:
        if not isinstance(drive, dict):
            continue
        usage = as_float(drive.get("usage"))
        quota = as_float(drive.get("quota"))
        meta = human_bytes(usage) if usage is not None else ""
        if quota and usage is not None and quota > 0:
            meta = f"{human_bytes(usage)} of {human_bytes(quota)}"
        status = str(drive.get("status") or "")
        share_rows.append(
            {
                "name": str(drive.get("name") or "Share"),
                "meta": meta,
                "state": status.replace("_", " ").title() if status else "",
                "tone": "ok" if status.lower() in ("", "ok", "healthy", "online", "ready", "active") else "warn",
            }
        )

    pool_status = str((main or {}).get("status") or "").lower()
    bad_disks = [row for row in disk_rows if row["tone"] == "bad"]
    if pool_status in ("degraded", "faulted", "failed", "critical") or bad_disks:
        tone, label = "bad", "Pool needs attention"
    elif pool_status and pool_status not in ("fullyoperational", "optimal", "healthy", "ok"):
        tone, label = "warn", pool_status.replace("_", " ").title()
    elif pools or disk_rows or info:
        tone, label = "ok", "Healthy"
    else:
        tone, label = "warn", "No data"

    if used_pct is not None:
        headline, unit = trim_num(used_pct), "% used"
    elif load is not None:
        headline, unit = trim_num(load), "cpu %"
    else:
        headline, unit = "–", "% used"

    groups = []
    if disk_rows:
        groups.append({"title": "Disks", "rows": cap_rows(disk_rows, 8)})
    if share_rows:
        groups.append({"title": "Shares", "rows": cap_rows(share_rows, 6)})

    name = str(info.get("name") or "")
    model = str(info.get("model") or "")
    if name and model:
        host = f"{name} · {model}"
    elif name:
        host = name
    return card(
        kicker="Storage",
        product="UNAS Pro",
        unit=unit,
        configured=True,
        ok=True,
        tone=tone,
        status_label=label,
        headline=headline,
        host=host,
        stats=stats[:4],
        groups=groups,
    )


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


def collect_unifi() -> dict:
    url = base_url(field("unifi", "url", "UNIFI_URL"))
    user, password, key = field("unifi", "user", "UNIFI_USER"), field("unifi", "password", "UNIFI_PASSWORD"), field("unifi", "api_key", "UNIFI_API_KEY")
    site = field("unifi", "site", "UNIFI_SITE", "default") or "default"
    hint = "Set UNIFI_URL and either UNIFI_API_KEY or UNIFI_USER and UNIFI_PASSWORD."
    if not url:
        return idle_card("Network", "UniFi", "clients", hint)
    if not key and not (user and password):
        return missing_card("Network", "UniFi", "clients", host_of(url), hint)
    client = Client({"X-API-KEY": key} if key else None)
    try:
        mode = "os" if key else unifi_login(client, url, user, password)
        prefixes = ["/proxy/network", ""] if mode == "os" else [""]
        found = None
        last = "UniFi returned nothing"
        for prefix in prefixes:
            root = f"{url}{prefix}/api/s/{site}"
            code, raw = client.call("GET", root + "/stat/health")
            if code == 200:
                found = root
                health = data_list(json_body(raw))
                break
            last = http_hint(code)
        else:
            health = []
        if found:
            devices, clients = [], []
            warning = ""
            try:
                devices = data_list(fetch_json(client, found + "/stat/device"))
            except RuntimeError as exc:
                warning = str(exc)
            try:
                clients = data_list(fetch_json(client, found + "/stat/sta"))
            except RuntimeError as exc:
                warning = warning or str(exc)
            presented = present_unifi(health, devices, clients, host_of(url))
            presented["warning"] = warning
            return presented
        if key:
            return collect_unifi_integration(client, url, site, host_of(url), last)
        return down_card("Network", "UniFi", "clients", host_of(url), last)
    except Exception as exc:  # noqa: BLE001 - one column must not take down the page
        return down_card("Network", "UniFi", "clients", host_of(url), tidy_error(exc))


def collect_unifi_integration(client: Client, url: str, site: str, host: str, fallback: str) -> dict:
    code, raw = client.call("GET", url + "/proxy/network/integration/v1/sites")
    if code != 200:
        return down_card("Network", "UniFi", "clients", host, http_hint(code) if code in (401, 403) else fallback)
    sites = data_list(json_body(raw))
    chosen = None
    for item in sites:
        if not isinstance(item, dict):
            continue
        names = {str(item.get("id") or ""), str(item.get("internalReference") or ""), str(item.get("name") or "")}
        if site in names or chosen is None:
            chosen = item
            if site in names:
                break
    if not chosen or not chosen.get("id"):
        return down_card("Network", "UniFi", "clients", host, "API key worked, but no site was listed")
    site_id = chosen["id"]
    root = f"{url}/proxy/network/integration/v1/sites/{site_id}"
    devices_payload = fetch_json(client, root + "/devices?limit=200&offset=0")
    clients_payload = fetch_json(client, root + "/clients?limit=200&offset=0")
    total = clients_payload.get("totalCount") if isinstance(clients_payload, dict) else None
    return present_unifi([], data_list(devices_payload), data_list(clients_payload), host, as_int_total(total))


def as_int_total(value) -> int | None:
    number = as_float(value)
    if number is None:
        return None
    return int(number)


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


def grid_rows(payload) -> list:
    if isinstance(payload, dict) and isinstance(payload.get("rows"), list):
        return [row for row in payload["rows"] if isinstance(row, dict)]
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    return []


def flag_on(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def dns_card(**kwargs) -> dict:
    kwargs.setdefault("kicker", "DNS & DHCP")
    kwargs.setdefault("product", "Dnsmasq")
    kwargs.setdefault("unit", "leases")
    return card(**kwargs)


def present_dns(status: dict, settings: dict, leases, hosts, ranges, domains, errors: dict, host: str) -> dict:
    status_text = ""
    if isinstance(status, dict) and isinstance(status.get("status"), str):
        status_text = status["status"].strip()
    low = status_text.lower()
    running = "running" in low or low in {"ok", "up"}
    block = settings.get("dnsmasq") if isinstance(settings, dict) else None
    enabled = flag_on(block.get("enabled")) if isinstance(block, dict) and "enabled" in block else None
    status_error = errors.get("status") or ""

    if status_error == "This firmware has no such path" and enabled is None and not running:
        return dns_card(
            configured=True,
            ok=True,
            tone="idle",
            status_label="Not installed",
            host=host,
            hint="This firewall has no Dnsmasq API. Install or enable Services → Dnsmasq DNS & DHCP.",
        )
    if status_error == "Missing permission for this read" and enabled is None and not running:
        return dns_card(
            configured=True,
            ok=False,
            tone="warn",
            status_label="No permission",
            host=host,
            hint="The key needs Services: Dnsmasq DNS/DHCP.",
        )
    if (enabled is False or "disabled" in low) and not running:
        return dns_card(
            configured=True,
            ok=True,
            tone="idle",
            status_label="Not enabled",
            headline="Off",
            host=host,
            hint="Dnsmasq is turned off. Enable it under Services → Dnsmasq DNS & DHCP.",
        )

    if not running and ("not running" in low or low in {"stopped", "stop", "down"}):
        tone, label = "bad", "Stopped"
    elif running:
        tone, label = "ok", "Running"
    elif enabled:
        tone, label = "ok", "Enabled"
    elif status_text:
        tone, label = "warn", status_text[:48]
    else:
        tone, label = "idle", "Not reported"

    lease_rows = []
    for item in grid_rows(leases):
        reserved = flag_on(item.get("is_reserved"))
        address = str(item.get("address") or "")
        name = str(item.get("hostname") or address or item.get("hwaddr") or "Lease")
        where = str(item.get("if_descr") or item.get("if") or "")
        mac = str(item.get("hwaddr") or "")
        meta = " · ".join(bit for bit in (address if address != name else "", where, mac) if bit)
        lease_rows.append({"name": name, "meta": meta, "state": "Reserved" if reserved else "Dynamic", "tone": "ok"})

    host_rows = []
    for item in grid_rows(hosts):
        fqdn = ".".join(part for part in (str(item.get("host") or ""), str(item.get("domain") or "")) if part)
        fqdn = fqdn or str(item.get("descr") or "Host")
        host_rows.append({"name": fqdn, "meta": str(item.get("ip") or ""), "state": "Host", "tone": "ok"})

    range_rows = []
    for item in grid_rows(ranges):
        start = str(item.get("start_addr") or item.get("start") or "")
        end = str(item.get("end_addr") or item.get("end") or "")
        span = f"{start} – {end}" if start and end else start or end
        range_rows.append(
            {
                "name": str(item.get("%interface") or item.get("interface") or "Pool"),
                "meta": span,
                "state": "Range",
                "tone": "ok",
            }
        )

    forward_rows = []
    for item in grid_rows(domains):
        forward_rows.append(
            {
                "name": str(item.get("domain") or item.get("description") or "Domain"),
                "meta": str(item.get("server") or item.get("ip") or ""),
                "state": "Forward",
                "tone": "ok",
            }
        )

    stats = [{"label": "Hosts", "value": str(len(host_rows))}, {"label": "Ranges", "value": str(len(range_rows))}]
    port = str(block.get("port") or "") if isinstance(block, dict) else ""
    if port:
        stats.append({"label": "Port", "value": port})
    groups = []
    if lease_rows:
        groups.append({"title": "Leases", "rows": cap_rows(lease_rows, 12)})
    if range_rows:
        groups.append({"title": "Ranges", "rows": cap_rows(range_rows, 6)})
    if host_rows:
        groups.append({"title": "Hosts", "rows": cap_rows(host_rows, 8)})
    if forward_rows:
        groups.append({"title": "Forwards", "rows": cap_rows(forward_rows, 6)})
    notes = []
    if errors.get("leases") and (running or enabled):
        notes.append("Leases: " + errors["leases"])
    return dns_card(
        configured=True,
        ok=tone != "bad",
        tone=tone,
        status_label=label,
        headline=str(len(lease_rows)) if tone != "bad" else "–",
        host=host,
        warning=" ".join(notes),
        stats=stats if tone != "bad" else [],
        groups=groups if tone != "bad" else [],
    )


def opnsense_search(client: Client, url: str, paths: list[str]):
    last_error = "No response"
    for path in paths:
        payload, error = opnsense_get(client, url, [path])
        if error:
            last_error = error
            if error not in ("This firmware has no such path", "Missing permission for this read"):
                break
            continue
        body = payload if isinstance(payload, dict) else {}
        if grid_rows(body):
            return body, ""
        code, raw = client.call("POST", url + path, {"current": 1, "rowCount": 200, "sort": {}, "searchPhrase": ""})
        if code == 200:
            posted = json_body(raw)
            if isinstance(posted, dict):
                return posted, ""
        return body, ""
    return {}, last_error


def read_dns(client: Client, url: str, host: str) -> dict:
    status, status_error = opnsense_get(client, url, ["/api/dnsmasq/service/status"])
    if status_error == "This firmware has no such path":
        return present_dns({}, {}, {}, {}, {}, {}, {"status": status_error}, host)
    settings, _settings_error = opnsense_get(client, url, ["/api/dnsmasq/settings/get"])
    leases, leases_error = opnsense_search(client, url, ["/api/dnsmasq/leases/search"])
    hosts, _hosts_error = opnsense_search(client, url, ["/api/dnsmasq/settings/search_host", "/api/dnsmasq/settings/searchHost"])
    ranges, _ranges_error = opnsense_search(client, url, ["/api/dnsmasq/settings/search_range", "/api/dnsmasq/settings/searchRange"])
    domains, _domains_error = opnsense_search(client, url, ["/api/dnsmasq/settings/search_domain", "/api/dnsmasq/settings/searchDomain"])
    errors = {}
    if status_error:
        errors["status"] = status_error
    if leases_error:
        errors["leases"] = leases_error
    return present_dns(
        status if isinstance(status, dict) else {},
        settings if isinstance(settings, dict) else {},
        leases,
        hosts,
        ranges,
        domains,
        errors,
        host,
    )


def fetch_opnsense(url: str, token: str, paths: list[str]):
    client = Client({"Authorization": f"Basic {token}"})
    try:
        return opnsense_get(client, url, paths)
    except Exception as exc:  # noqa: BLE001 - one optional read must not blank the page
        return {}, tidy_error(exc)


def read_cpu_used(url: str, token: str) -> float | None:
    """One sample from the CPU event stream. 403/404 and timeouts return nothing."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=SSL_CTX),
    )
    req = urllib.request.Request(
        url + "/api/diagnostics/cpu_usage/stream",
        headers={"Accept": "text/event-stream", "Authorization": f"Basic {token}"},
        method="GET",
    )
    resp = None
    try:
        resp = opener.open(req, timeout=3)
        if getattr(resp, "status", 200) != 200:
            return None
        source = getattr(resp, "fp", resp)
        for _ in range(16):
            line = source.readline(8192)
            if not line or b"data:" not in line:
                if not line:
                    return None
                continue
            text = line.split(b"data:", 1)[1].decode("utf-8", "replace")
            start, end = text.find("{"), text.rfind("}")
            if start < 0 or end <= start:
                return None
            payload = json_body(text[start : end + 1].encode())
            if not isinstance(payload, dict):
                return None
            total = as_float(payload.get("total"))
            if total is None and as_float(payload.get("idle")) is not None:
                total = 100 - as_float(payload.get("idle"))
            if total is None:
                return None
            return max(0.0, min(100.0, total))
    except Exception:
        return None
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
    return None


def vip_records(payload) -> list:
    found = []
    if isinstance(payload, list):
        found.extend(item for item in payload if isinstance(item, dict))
    elif isinstance(payload, dict):
        for key in ("rows", "items", "vips", "vip"):
            if isinstance(payload.get(key), list):
                found.extend(item for item in payload[key] if isinstance(item, dict))
    return found


def vip_role(item: dict) -> str:
    for key in ("status", "state", "role", "carpstatus"):
        value = str(item.get(key) or "").strip()
        if value and value.lower() not in {"ok", "enabled", "disabled"}:
            return value.upper()
    return ""


def vip_is_real(item: dict) -> bool:
    return bool(vip_role(item) or item.get("vhid") or item.get("address") or item.get("subnet"))


def ha_role_tone(role: str) -> str:
    word = role.upper()
    if word in {"MASTER", "BACKUP"}:
        return "ok"
    if any(part in word for part in ("INIT", "DOWN", "FAULT", "FAIL")):
        return "bad"
    return "warn" if word else "idle"


def ha_label(role: str) -> str:
    word = role.upper()
    if word == "MASTER":
        return "Master"
    if word == "BACKUP":
        return "Backup"
    if word == "INIT":
        return "Init"
    return role.title() if role else "Off"


def present_ha(payloads: list, denied: bool) -> dict:
    vips = []
    for payload in payloads:
        if isinstance(payload, dict):
            status = str(payload.get("status") or payload.get("carp") or "").lower()
            if status in {"disabled", "off"} and not vip_records(payload):
                continue
        for item in vip_records(payload):
            if vip_is_real(item):
                vips.append(item)
    if not vips:
        return {
            "enabled": False,
            "disagree": False,
            "note": "The key needs Status: Interfaces." if denied else "HA not enabled",
            "figure": hero("HA", "Off", "", "idle"),
            "rows": [],
        }
    rows = []
    roles = []
    for item in vips:
        role = vip_role(item)
        roles.append(role)
        iface = str(item.get("interface") or item.get("intf") or "")
        name = f"VHID {item.get('vhid')}" if item.get("vhid") else (iface or "VIP")
        address = str(item.get("address") or item.get("subnet") or item.get("vip") or "")
        meta = " · ".join(bit for bit in (address, iface if item.get("vhid") else "") if bit)
        rows.append({"name": name, "meta": meta, "state": ha_label(role), "tone": ha_role_tone(role)})
    bad = [role for role in roles if ha_role_tone(role) == "bad"]
    masters = [role for role in roles if role == "MASTER"]
    disagree = bool(masters and bad)
    primary = roles[0]
    figure_tone = "warn" if disagree else ha_role_tone(primary)
    return {
        "enabled": True,
        "disagree": disagree,
        "note": "",
        "figure": hero("HA", ha_label(primary), "", figure_tone),
        "rows": cap_rows(rows, 8),
    }


def log_entries(payload) -> list:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("rows", "items", "log", "entries"):
            if isinstance(payload.get(key), list):
                return [item for item in payload[key] if isinstance(item, dict)]
    return []


def log_time(item: dict) -> str:
    for key in ("timestamp", "__timestamp__", "time", "datetime", "rulenr"):
        if key == "rulenr":
            continue
        value = str(item.get(key) or "").strip()
        if value:
            return value
    return ""


def present_firewall_log(payload, error: str) -> dict:
    if error == "Missing permission for this read":
        return {"note": "The key needs Diagnostics: Logs: Firewall: Live View.", "rows": [], "pass": 0, "block": 0}
    if error:
        return {"note": error, "rows": [], "pass": 0, "block": 0}
    entries = log_entries(payload)
    stamped = [item for item in entries if log_time(item)]
    if len(stamped) == len(entries) and entries:
        ordered = sorted(entries, key=log_time, reverse=True)
    else:
        ordered = list(reversed(entries))
    rows = []
    for item in ordered[:15]:
        action = str(item.get("action") or item.get("act") or "").strip()
        src = str(item.get("src") or item.get("source") or "")
        dst = str(item.get("dst") or item.get("dest") or item.get("destination") or "")
        src_port = str(item.get("srcport") or item.get("src_port") or "")
        dst_port = str(item.get("dstport") or item.get("dst_port") or "")
        if src and src_port:
            src = f"{src}:{src_port}"
        if dst and dst_port:
            dst = f"{dst}:{dst_port}"
        proto = str(item.get("protoname") or item.get("proto") or item.get("protocol") or "")
        iface = str(item.get("interface") or item.get("realint") or item.get("if") or "")
        when = log_time(item)
        word = action.lower()
        if word in {"block", "reject", "drop"}:
            tone = "bad"
        elif word in {"pass", "accept", "allow"}:
            tone = "ok"
        else:
            tone = "idle"
        name = " → ".join(bit for bit in (src, dst) if bit) or action or "log"
        meta = " · ".join(bit for bit in (when, iface, proto) if bit)
        rows.append({"name": name, "meta": meta, "state": action.lower() or "", "tone": tone})
    passed = sum(1 for row in rows if row["tone"] == "ok")
    blocked = sum(1 for row in rows if row["tone"] == "bad")
    return {"note": "" if rows else "No firewall log lines", "rows": rows, "pass": passed, "block": blocked}


def attach_ha(presented: dict, view: dict) -> None:
    presented.setdefault("figures", []).append(view["figure"])
    presented["ha_note"] = view["note"]
    presented.setdefault("groups", []).append({"title": "High availability", "rows": view["rows"]})
    if view.get("disagree") and presented.get("tone") == "ok":
        presented["tone"] = "warn"


def attach_firewall_log(presented: dict, view: dict) -> None:
    presented["log_note"] = view["note"]
    presented["log_pass"] = view.get("pass", 0)
    presented["log_block"] = view.get("block", 0)
    presented.setdefault("groups", []).append({"title": "Firewall log", "rows": view["rows"]})


def collect_opnsense() -> dict:
    url = base_url(field("opnsense", "url", "OPNSENSE_URL"))
    key, secret = field("opnsense", "key", "OPNSENSE_KEY"), field("opnsense", "secret", "OPNSENSE_SECRET")
    hint = "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET. The key needs Dashboard and Gateways."
    if not url:
        return idle_card("Firewall", "OPNsense", "ms", hint)
    if not key or not secret:
        return missing_card("Firewall", "OPNsense", "ms", host_of(url), hint)
    token = base64.b64encode(f"{key}:{secret}".encode()).decode()
    host = host_of(url)
    paths = {
        "gateways": ["/api/routes/gateway/status"],
        "resources": ["/api/diagnostics/system/system_resources", "/api/diagnostics/system/systemResources"],
        "info": ["/api/diagnostics/system/system_information", "/api/diagnostics/system/systemInformation"],
        "clock": ["/api/diagnostics/system/system_time", "/api/diagnostics/system/systemTime"],
        "disk": ["/api/diagnostics/system/system_disk", "/api/diagnostics/system/systemDisk"],
        "states": ["/api/diagnostics/firewall/pf_states", "/api/diagnostics/firewall/pfStates"],
        "interfaces": ["/api/interfaces/overview/export"],
        "ha_vip": ["/api/diagnostics/interface/get_vip_status", "/api/diagnostics/interface/getVipStatus"],
        "ha_carp": ["/api/diagnostics/interface/get_carp_status", "/api/diagnostics/interface/getCarpStatus"],
        "fwlog": ["/api/diagnostics/firewall/log"],
    }
    try:
        with ThreadPoolExecutor(max_workers=len(paths) + 1) as pool:
            jobs = {name: pool.submit(fetch_opnsense, url, token, spec) for name, spec in paths.items()}
            dns_job = pool.submit(read_dns, Client({"Authorization": f"Basic {token}"}), url, host)
            got = {name: job.result() for name, job in jobs.items()}
            dns = dns_job.result()
        gateways, gw_err = got["gateways"]
        resources, res_err = got["resources"]
        info, _info_err = got["info"]
        clock, _clock_err = got["clock"]
        disk, _disk_err = got["disk"]
        states, _states_err = got["states"]
        interfaces, _iface_err = got["interfaces"]
        if not (isinstance(interfaces, list) and interfaces) and not (
            isinstance(interfaces, dict) and isinstance(interfaces.get("statistics"), dict) and interfaces["statistics"]
        ):
            interfaces, _alt_err = fetch_opnsense(
                url,
                token,
                ["/api/diagnostics/interface/get_interface_statistics", "/api/diagnostics/interface/getInterfaceStatistics"],
            )
        items = []
        if isinstance(gateways, dict):
            items = gateways.get("items") if isinstance(gateways.get("items"), list) else []
        elif isinstance(gateways, list):
            items = gateways
        resources = resources if isinstance(resources, dict) else {}
        if not items and not resources:
            failed = down_card("Firewall", "OPNsense", "ms", host, gw_err or res_err or "No data")
            failed["dns"] = dns
            return failed
        cpu_used = cpu_percent(resources)
        if cpu_used is None:
            cpu_used = read_cpu_used(url, token)
        presented = present_opnsense(
            items,
            resources,
            info if isinstance(info, dict) else {},
            host,
            clock if isinstance(clock, dict) else {},
            disk if isinstance(disk, (dict, list)) else {},
            states,
            interfaces if interfaces else [],
            cpu_used,
        )
        presented["charts"] = remember_firewall(
            cpu_percent(resources, cpu_used),
            memory_percent(resources),
            interfaces if interfaces else [],
        )
        notes = []
        if gw_err and not items:
            notes.append("Gateways: " + gw_err)
        if res_err and not resources:
            notes.append("System: " + res_err)
        presented["warning"] = " ".join(notes)
        vip_payload, vip_err = got["ha_vip"]
        carp_payload, carp_err = got["ha_carp"]
        ha_payloads = []
        denied = False
        for payload, error in ((vip_payload, vip_err), (carp_payload, carp_err)):
            if error == "Missing permission for this read":
                denied = True
            elif not error:
                ha_payloads.append(payload)
        attach_ha(presented, present_ha(ha_payloads, denied and not ha_payloads))
        log_payload, log_err = got["fwlog"]
        attach_firewall_log(presented, present_firewall_log(log_payload, log_err))
        presented["dns"] = dns
        return presented
    except Exception as exc:  # noqa: BLE001
        return down_card("Firewall", "OPNsense", "ms", host, tidy_error(exc))


def collect_unas() -> dict:
    url = base_url(field("unas", "url", "UNAS_URL"))
    user, password, key = field("unas", "user", "UNAS_USER"), field("unas", "password", "UNAS_PASSWORD"), field("unas", "api_key", "UNAS_API_KEY")
    hint = "Set UNAS_URL and UNAS_API_KEY, or UNAS_USER and UNAS_PASSWORD."
    if not url:
        return idle_card("Storage", "UNAS Pro", "% used", hint)
    if not key and not (user and password):
        return missing_card("Storage", "UNAS Pro", "% used", host_of(url), hint)
    # A local user can list shares. An API key can read pools and disks only.
    client = Client(None if user and password else {"X-API-Key": key})
    try:
        if user and password:
            unifi_login(client, url, user, password)
        storage = info = netio = None
        drives = None
        errors = []
        for label, path, assign in (
            ("storage", "/proxy/drive/api/v2/storage", "storage"),
            ("device", "/proxy/drive/api/v2/systems/device-info", "info"),
            ("throughput", "/proxy/drive/api/v2/systems/network-io", "netio"),
        ):
            code, raw = client.call("GET", url + path)
            if code != 200:
                errors.append(f"{label}: {http_hint(code)}")
                continue
            payload = json_body(raw)
            if assign == "storage":
                storage = payload if isinstance(payload, dict) else {}
            elif assign == "info":
                info = payload if isinstance(payload, dict) else {}
            else:
                netio = payload if isinstance(payload, dict) else {}
        if user and password:
            code, raw = client.call("GET", url + "/proxy/drive/api/v2/drives")
            if code == 200:
                payload = json_body(raw)
                drives = payload.get("drives") if isinstance(payload, dict) else []
            elif not key:
                errors.append("shares: " + http_hint(code))
        if storage is None and info is None:
            return down_card("Storage", "UNAS Pro", "% used", host_of(url), errors[0] if errors else "No data")
        presented = present_unas(storage, info, drives, netio, host_of(url))
        if errors and (storage or info):
            presented["warning"] = errors[0]
        return presented
    except Exception as exc:  # noqa: BLE001
        return down_card("Storage", "UNAS Pro", "% used", host_of(url), tidy_error(exc))


def summarize(sources: dict) -> dict:
    configured = [item for item in sources.values() if item.get("configured")]
    if not configured:
        return {"label": "Waiting on credentials", "tone": "idle"}
    firewall = sources.get("opnsense") if isinstance(sources.get("opnsense"), dict) else {}
    # Degraded is a gateway down, a loss or delay alarm, or a firewall that did not answer.
    if firewall.get("configured") and (firewall.get("tone") in ("bad", "warn") or not firewall.get("ok")):
        tone = "bad" if firewall.get("tone") == "bad" or not firewall.get("ok") else "warn"
        return {"label": "Degraded", "tone": tone}
    if any(item.get("tone") == "bad" or not item.get("ok") for item in configured):
        return {"label": "Needs a look", "tone": "bad"}
    if any(item.get("tone") == "warn" for item in configured):
        return {"label": "Degraded", "tone": "warn"}
    return {"label": "All quiet", "tone": "ok"}


def text_field(body: dict, name: str) -> str:
    value = body.get(name)
    return value.strip() if isinstance(value, str) else ""


def clean_connection(app: str, body: dict) -> dict:
    if app not in APPS or not isinstance(body, dict):
        raise ValueError("Unknown app")
    url = text_field(body, "url")
    if not url:
        raise ValueError("URL is required")
    if app == "unifi":
        api_key, user, password = text_field(body, "api_key"), text_field(body, "user"), text_field(body, "password")
        if not api_key and not (user and password):
            raise ValueError("Add an API key, or a username and password")
        return {"url": url, "site": text_field(body, "site") or "default", "api_key": api_key, "user": user, "password": password}
    if app == "opnsense":
        key, secret = text_field(body, "key"), text_field(body, "secret")
        if not key or not secret:
            raise ValueError("API key and API secret are both required")
        return {"url": url, "key": key, "secret": secret}
    api_key, user, password = text_field(body, "api_key"), text_field(body, "user"), text_field(body, "password")
    if not api_key and not (user and password):
        raise ValueError("Add an API key, or a username and password")
    return {"url": url, "api_key": api_key, "user": user, "password": password}


def save_connection(app: str, body: dict) -> dict:
    cleaned = clean_connection(app, body)
    with POLL_LOCK:
        store = load_store()
        store[app] = cleaned
        write_store(store)
        bust_cache()
    return connection_public(app)


def delete_connection(app: str) -> dict:
    if app not in APPS:
        raise ValueError("Unknown app")
    with POLL_LOCK:
        store = load_store()
        store.pop(app, None)
        write_store(store)
        bust_cache()
    return connection_public(app)


def admin_payload() -> dict:
    return {
        "notice": "Anyone who can open this port can change these keys.",
        "connections": [connection_public(app) for app in APPS],
    }


def collect() -> dict:
    # ponytail: one global lock around the poll. Fine for a single homelab page.
    global SNAPSHOT
    with POLL_LOCK:
        now = time.time()
        if CACHE["body"] is not None and now - CACHE["at"] < CACHE_SECONDS:
            return CACHE["body"]
        SNAPSHOT = load_store()
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = {
                "unifi": pool.submit(collect_unifi),
                "opnsense": pool.submit(collect_opnsense),
                "unas": pool.submit(collect_unas),
            }
            sources = {name: future.result() for name, future in futures.items()}
        dns = sources["opnsense"].pop("dns", None)
        if dns is None:
            firewall = sources["opnsense"]
            if firewall.get("configured"):
                dns = down_card("DNS & DHCP", "Dnsmasq", "leases", firewall.get("host") or "", firewall.get("hint") or "OPNsense did not answer")
            else:
                dns = idle_card("DNS & DHCP", "Dnsmasq", "leases", "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET.")
        sources["dns"] = dns
        body = {
            "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "summary": summarize(sources),
            "sources": sources,
        }
        CACHE["at"] = time.time()
        CACHE["body"] = body
        bits = []
        for name, source in sources.items():
            if not source.get("configured"):
                bits.append(f"{name}=idle")
            elif source.get("ok"):
                bits.append(f"{name}={source.get('tone')}")
            else:
                bits.append(f"{name}=down")
        print("hearth " + " ".join(bits), flush=True)
        return body


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self.send_response(302)
            self.send_header("Location", "/security")
            self.end_headers()
            return
        if path == "/api/status":
            self._json(200, collect())
            return
        if path == "/api/admin":
            self._json(200, admin_payload())
            return
        if path in SHELL_PATHS:
            self._send(200, "text/html; charset=utf-8", INDEX.read_bytes())
            return
        self._send(404, "text/plain; charset=utf-8", b"Not found")

    def do_POST(self):  # noqa: N802
        app = self._admin_app()
        if not app:
            self._json(404, {"error": "Unknown app"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 65536:
            self._json(400, {"error": "Expected a small JSON body"})
            return
        try:
            body = json.loads(self.rfile.read(length).decode())
            saved = save_connection(app, body)
        except (json.JSONDecodeError, ValueError) as exc:
            self._json(400, {"error": str(exc) or "Could not save"})
            return
        self._json(200, saved)

    def do_DELETE(self):  # noqa: N802
        app = self._admin_app()
        if not app:
            self._json(404, {"error": "Unknown app"})
            return
        try:
            cleared = delete_connection(app)
        except ValueError as exc:
            self._json(400, {"error": str(exc)})
            return
        self._json(200, cleared)

    def _admin_app(self) -> str:
        parts = [part for part in urlparse(self.path).path.split("/") if part]
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "admin" and parts[2] in APPS:
            return parts[2]
        return ""

    def _json(self, code: int, payload: dict):
        self._send(code, "application/json", json.dumps(payload).encode())

    def _send(self, code: int, content_type: str, payload: bytes):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args):
        return


def serve() -> None:
    port = 8080
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"hearth listening on {port}", flush=True)
    server.serve_forever()


def self_test() -> None:
    assert human_bytes(23991544709120).endswith("TB")
    assert human_uptime(90061) == "1d 1h"
    assert human_uptime("4 days, 04:00:45") == "4d 4h"
    assert trim_num(8.0) == "8"
    assert trim_num(8.44) == "8.4"

    unifi = present_unifi(
        [{"subsystem": "wan", "status": "ok", "wan_ip": "203.0.113.4"}],
        [{"name": "Loft", "model": "U7-Pro", "state": 1, "num_sta": 3}, {"name": "Hall", "model": "U6+", "state": 0, "num_sta": 0}],
        [{"is_wired": False}, {"is_wired": True, "is_guest": True}],
        "udm.lan",
    )
    assert unifi["headline"] == "2"
    assert unifi["tone"] == "warn"
    assert unifi["groups"][0]["title"] == "Access points"
    assert unifi["groups"][0]["rows"][0]["name"] == "Hall"
    split = present_unifi(
        [],
        [
            {"name": "Rack", "type": "usw", "model": "USW-24", "state": 1, "port_table": [{"up": True}, {"up": False}], "num_sta": 4},
            {"name": "Loft", "type": "uap", "model": "U7-Pro", "state": 1, "num_sta": 3},
        ],
        [],
        "udm.lan",
    )
    assert split["groups"][0]["title"] == "Switches"
    assert "1/2 ports up" in split["groups"][0]["rows"][0]["meta"]
    assert split["groups"][1]["title"] == "Access points"
    assert "Loft" not in {row["name"] for row in split["groups"][0]["rows"]}
    off = present_dns({}, {"dnsmasq": {"enabled": "0"}}, {}, {}, {}, {}, {}, "fw.lan")
    assert off["tone"] == "idle"
    assert off["status_label"] == "Not enabled"
    assert off["headline"] == "Off"
    missing = present_dns({}, {}, {}, {}, {}, {}, {"status": "This firmware has no such path"}, "fw.lan")
    assert missing["status_label"] == "Not installed"
    denied = present_dns({}, {}, {}, {}, {}, {}, {"status": "Missing permission for this read"}, "fw.lan")
    assert denied["status_label"] == "No permission"
    running = present_dns(
        {"status": "running"},
        {"dnsmasq": {"enabled": "1", "port": "53"}},
        {"rows": [{"hostname": "desktop", "address": "192.168.1.10", "hwaddr": "00:11:22:33:44:55", "if_descr": "LAN", "is_reserved": "1"}]},
        {"rows": [{"host": "printer", "domain": "lan", "ip": "192.168.1.20"}]},
        {"rows": [{"%interface": "LAN", "start_addr": "192.168.1.100", "end_addr": "192.168.1.200"}]},
        {"rows": [{"domain": "example.com", "server": "192.0.2.1"}]},
        {},
        "fw.lan",
    )
    assert running["headline"] == "1"
    assert running["tone"] == "ok"
    assert running["product"] == "Dnsmasq"
    assert running["groups"][0]["rows"][0]["state"] == "Reserved"
    assert running["groups"][2]["rows"][0]["name"] == "printer.lan"
    assert running["groups"][3]["rows"][0]["meta"] == "192.0.2.1"
    stopped = present_dns({"status": "stopped"}, {"dnsmasq": {"enabled": "1"}}, {}, {}, {}, {}, {}, "fw.lan")
    assert stopped["tone"] == "bad"
    ha_on = present_ha(
        [{"rows": [
            {"vhid": "1", "interface": "lan", "address": "192.168.1.1/24", "status": "MASTER"},
            {"vhid": "2", "interface": "opt1", "address": "10.0.0.1/24", "status": "BACKUP"},
        ]}],
        False,
    )
    assert ha_on["enabled"] is True
    assert ha_on["figure"]["value"] == "Master"
    assert ha_on["rows"][0]["tone"] == "ok"
    assert ha_on["rows"][1]["state"] == "Backup"
    ha_split = present_ha(
        [{"rows": [
            {"vhid": "1", "interface": "lan", "address": "192.168.1.1/24", "status": "MASTER"},
            {"vhid": "1", "interface": "lan", "address": "192.168.1.1/24", "status": "INIT"},
        ]}],
        False,
    )
    assert ha_split["disagree"] is True
    assert ha_split["figure"]["tone"] == "warn"
    ha_off = present_ha([{"status": "disabled", "rows": []}], False)
    assert ha_off["enabled"] is False
    assert ha_off["figure"]["value"] == "Off"
    assert ha_off["note"] == "HA not enabled"
    ha_denied = present_ha([], True)
    assert "Status: Interfaces" in ha_denied["note"]
    logged = present_firewall_log(
        [{"action": "block", "interface": "wan", "src": "203.0.113.8", "srcport": "51514", "dst": "198.51.100.10", "dstport": "443", "protoname": "tcp", "timestamp": "2026-11-29T12:00:02"},
         {"act": "pass", "interface": "lan", "src": "192.168.1.20", "dst": "1.1.1.1", "protoname": "udp", "timestamp": "2026-11-29T12:00:09"}],
        "",
    )
    assert logged["rows"][0]["state"] == "pass"
    assert logged["rows"][0]["tone"] == "ok"
    assert "198.51.100.10:443" in logged["rows"][1]["name"]
    assert present_firewall_log({}, "Missing permission for this read")["note"].startswith("The key needs Diagnostics")

    firewall = present_opnsense(
        [{"name": "WAN", "status": "none", "status_translated": "Online", "delay": "8.4 ms", "loss": "0.0 %"}],
        {"cpu": {"used": "12"}, "memory": {"used": 4, "total": 10}, "uptime": "3600"},
        {"product_version": "25.7"},
        "fw.lan",
    )
    assert firewall["headline"] == "8.4"
    assert firewall["tone"] == "ok"
    assert firewall["stats"][0]["value"] == "12%"

    down = present_opnsense(
        [{"name": "WAN", "status": "down", "status_translated": "Offline", "delay": "~", "loss": "~"}],
        {},
        {},
        "fw.lan",
    )
    assert down["tone"] == "bad"
    assert summarize({"opnsense": down})["label"] == "Degraded"
    assert summarize({"opnsense": down_card("Firewall", "OPNsense", "ms", "fw.lan", "Timed out")})["label"] == "Degraded"

    quiet_fw = present_opnsense(
        [{"name": "WAN_PPPOE", "status": "none", "delay": "~", "loss": "~"}],
        {"memory": {"used": 28, "total": 100}},
        {"name": "fw-pri.example", "versions": ["OPNsense 26.7.10-amd64", "FreeBSD 15.1"]},
        "fw.example",
        clock={"uptime": "4 days, 04:00:45", "loadavg": "0.59, 0.52, 0.46"},
        disk={"devices": [{"mountpoint": "/", "used_pct": 3, "device": "zroot"}]},
        states={"current": "2106", "limit": "797400"},
        interfaces=[
            {"identifier": "lan", "description": "LAN", "device": "igc0", "enabled": True, "status": "up", "is_physical": True, "statistics": {"bytes received": "1024", "bytes transmitted": "2048"}},
            {"identifier": "lo0", "description": "Loopback", "device": "lo0", "enabled": True, "status": "up", "statistics": {"bytes received": "1", "bytes transmitted": "1"}},
            {"identifier": "", "description": "Unassigned Interface", "device": "igc2", "enabled": None, "status": "no carrier", "is_physical": True, "statistics": {"bytes received": "0", "bytes transmitted": "0"}},
        ],
        cpu_used=10,
    )
    assert quiet_fw["tone"] == "ok"
    assert quiet_fw["groups"][0]["rows"][0]["meta"] == "not monitored"
    assert quiet_fw["groups"][0]["rows"][0]["state"] == "Online"
    assert quiet_fw["groups"][0]["rows"][0]["tone"] == "ok"
    assert quiet_fw["host"] == "fw-pri.example"
    assert "26.7.10-amd64" in quiet_fw["details"][0]
    assert any(item["label"] == "States" and item["value"] == "2106" for item in quiet_fw["figures"])
    assert any(item["label"] == "Load" and item["value"] == "0.59" for item in quiet_fw["figures"])
    assert any(item["label"] == "Uptime" and item["value"] == "4d 4h" for item in quiet_fw["figures"])
    assert any(item["label"] == "Latency" for item in quiet_fw["figures"]) is False
    assert quiet_fw["meters"][2]["text"] == "3%"
    assert quiet_fw["meters"][0]["text"] == "10%"
    iface_names = [row["name"] for row in quiet_fw["groups"][1]["rows"]]
    assert iface_names[0] == "LAN"
    assert "Loopback" not in iface_names
    assert "igc2" in iface_names
    assert quiet_fw["groups"][1]["rows"][0]["meta"] == "igc0 · 1.0 KB in · 2.0 KB out"
    assert next(row for row in quiet_fw["groups"][1]["rows"] if row["name"] == "igc2")["tone"] == "idle"
    assert summarize({"opnsense": quiet_fw, "dns": off})["label"] == "All quiet"

    storage = present_unas(
        {"pools": [{"number": 1, "preferLevel": "raid1", "status": "fullyOperational", "capacity": 1000, "usage": 250}], "disks": [{"slotId": "1", "model": "WDC", "state": "optimal", "temperature": 41}]},
        {"name": "nas", "model": "UNAS Pro", "cpu": {"currentLoad": 7, "temperature": 48}, "memory": {"total": 100, "available": 40}},
        [{"name": "media", "status": "ok", "usage": 100, "quota": 400}],
        {"receiveKBPS": 1024},
        "unas.lan",
    )
    assert storage["headline"] == "25"
    assert storage["host"] == "nas · UNAS Pro"
    assert storage["groups"][0]["rows"][0]["name"] == "Bay 1"
    assert storage["groups"][1]["rows"][0]["name"] == "media"
    assert summarize({"unifi": unifi, "opnsense": firewall, "unas": storage})["label"] == "Degraded"
    quiet = dict(unifi)
    quiet["tone"] = "ok"
    assert summarize({"unifi": quiet, "opnsense": firewall, "unas": storage})["label"] == "All quiet"
    assert mask_secret("") == "not set"
    assert mask_secret("abcd1234wxyz") == "••••wxyz"
    assert "abcd1234" not in mask_secret("abcd1234wxyz")
    assert logged["pass"] == 1
    assert logged["block"] == 1
    assert present_firewall_log({}, "Missing permission for this read")["pass"] == 0

    wan = {"id": "igc0", "name": "WAN", "device": "igc0", "physical": True, "rx": 1000.0, "tx": 400.0}
    lan = {"id": "igc1", "name": "LAN", "device": "igc1", "physical": True, "rx": 5000.0, "tx": 5000.0}
    virt = {"id": "vlan09", "name": "VLAN", "device": "vlan09", "physical": False, "rx": 9e12, "tx": 9e12}
    one = firewall_charts([{"t": 100.0, "cpu": 10, "mem": 30.7, "ifaces": [wan, virt]}])
    assert one["cpu"] == [10]
    assert one["memory"] == [30.7]
    assert one["throughput"]["name"] == "WAN"
    assert one["throughput"]["in"] == [None]
    assert one["throughput"]["out"] == [None]
    assert one["throughput"]["in_text"] == ""
    wan_later = dict(wan, rx=3500.0, tx=900.0)
    two = firewall_charts([
        {"t": 100.0, "cpu": 10, "mem": 30, "ifaces": [dict(wan), dict(lan), dict(virt)]},
        {"t": 110.0, "cpu": 12.2, "mem": 31, "ifaces": [wan_later, dict(lan, rx=5100.0, tx=5200.0), dict(virt, rx=virt["rx"] + 1e9)]},
    ])
    assert two["throughput"]["name"] == "WAN"
    assert two["throughput"]["in"] == [None, 250]
    assert two["throughput"]["out"] == [None, 50]
    assert two["throughput"]["in_text"] == "250 B/s"
    rewound = dict(wan_later, rx=10.0, tx=wan_later["tx"] + 1000)
    three = firewall_charts([
        {"t": 100.0, "cpu": 1, "mem": 1, "ifaces": [dict(wan)]},
        {"t": 110.0, "cpu": 1, "mem": 1, "ifaces": [wan_later]},
        {"t": 120.0, "cpu": 1, "mem": 1, "ifaces": [rewound]},
    ])
    assert three["throughput"]["in"][2] is None
    assert three["throughput"]["out"][2] == 100
    only_virt = firewall_charts([
        {"t": 1.0, "cpu": None, "mem": 4, "ifaces": [dict(virt)]},
        {"t": 11.0, "cpu": None, "mem": 4, "ifaces": [dict(virt, rx=virt["rx"] + 1024 * 1024)]},
    ])
    assert only_virt["cpu"] == [None, None]
    assert only_virt["throughput"]["name"] == "VLAN"
    assert only_virt["throughput"]["in"][1] == round(1024 * 1024 / 10, 2)
    kept = []
    for i in range(34):
        push_sample(kept, {"t": i, "cpu": i, "mem": i, "ifaces": []})
    assert len(kept) == 30
    assert kept[0]["t"] == 4
    assert firewall_charts(kept)["throughput"] is None
    counters = interface_counters([
        {"identifier": "lan", "description": "LAN", "device": "igc0", "enabled": True, "status": "up", "is_physical": True, "statistics": {"bytes received": "1024", "bytes transmitted": "2048"}},
        {"identifier": "lo0", "description": "Loopback", "device": "lo0", "enabled": True, "status": "up", "statistics": {"bytes received": "1", "bytes transmitted": "1"}},
    ])
    assert counters[0]["id"] == "igc0" and counters[0]["physical"] is True and counters[0]["name"] == "LAN"
    assert all(item["id"] != "lo0" for item in counters)
    import tempfile
    global CONFIG_PATH
    previous = CONFIG_PATH
    CONFIG_PATH = Path(tempfile.mkdtemp()) / "hearth.json"
    try:
        saved = save_connection("unifi", {"url": "https://127.0.0.1:9", "api_key": "abcd1234wxyz", "site": "default"})
        assert saved["host"] == "127.0.0.1"
        assert saved["secret"] == "••••wxyz"
        assert "abcd1234wxyz" not in json.dumps(admin_payload())
        assert CONFIG_PATH.stat().st_mode & 0o777 == 0o600
        cleared = delete_connection("unifi")
        assert cleared["configured"] is False
        assert "unifi" not in load_store()
    finally:
        CONFIG_PATH = previous
    print("ok")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    else:
        serve()
