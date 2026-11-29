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
    if status in ("down", "force_down", "offline"):
        return "bad"
    if status in ("loss", "delay", "highloss", "highdelay"):
        return "warn"
    translated = str(item.get("status_translated") or "").lower()
    if "down" in translated or "offline" in translated:
        return "bad"
    if status in ("none", "online", "ok", "") and "online" in translated or status in ("none", "online", "ok"):
        return "ok"
    if "online" in translated:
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


def present_opnsense(gateways: list, resources: dict, info: dict, host: str) -> dict:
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
        elif str(item.get("delay") or "") == "~":
            bits.append("not monitored")
        if loss is not None:
            bits.append(f"{trim_num(loss)}% loss")
        rows.append(
            {
                "name": str(item.get("name") or item.get("address") or "Gateway"),
                "meta": " · ".join(bits),
                "state": gateway_label(item),
                "tone": gateway_tone(item),
            }
        )

    cpu = resources.get("cpu") if isinstance(resources.get("cpu"), dict) else {}
    used = as_float(cpu.get("used") if isinstance(cpu, dict) else None)
    if used is None and isinstance(cpu, dict):
        used = as_float(cpu.get("usage"))
    idle = as_float(cpu.get("idle")) if isinstance(cpu, dict) else None
    if used is None and idle is not None:
        used = max(0.0, 100 - idle)
    memory = resources.get("memory") if isinstance(resources.get("memory"), dict) else {}
    mem_total = as_float(memory.get("total")) if isinstance(memory, dict) else None
    mem_used = as_float(memory.get("used")) if isinstance(memory, dict) else None
    mem_pct = (mem_used / mem_total * 100) if mem_total and mem_used is not None and mem_total > 0 else None

    disk_pct = None
    disk = resources.get("disk") if isinstance(resources.get("disk"), dict) else {}
    devices = disk.get("devices") if isinstance(disk, dict) else None
    if isinstance(devices, list) and devices:
        root = next((item for item in devices if isinstance(item, dict) and item.get("mountpoint") == "/"), devices[0])
        if isinstance(root, dict):
            disk_pct = as_float(root.get("used_pct") or root.get("capacity"))

    stats = []
    if used is not None:
        stats.append({"label": "CPU", "value": f"{trim_num(used)}%"})
    if mem_pct is not None:
        stats.append({"label": "Memory", "value": f"{trim_num(mem_pct)}%"})
    if disk_pct is not None:
        stats.append({"label": "Disk", "value": f"{trim_num(disk_pct)}%"})
    uptime = resources.get("uptime")
    if uptime:
        stats.append({"label": "Uptime", "value": human_uptime(uptime)})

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

    if delays:
        headline, unit = trim_num(delays[0]), "ms"
    elif rows:
        up = sum(1 for row in rows if row["tone"] == "ok")
        headline, unit = str(up), "gateways up"
    else:
        headline, unit = "–", "ms"

    version = ""
    if isinstance(info, dict):
        version = str(info.get("product_version") or "")
    if version:
        host = f"{host} · {version}" if host else version

    return card(
        kicker="Firewall",
        product="OPNsense",
        unit=unit,
        configured=True,
        ok=True,
        tone=tone,
        status_label=label,
        headline=headline,
        host=host,
        stats=stats[:4],
        groups=[{"title": "Gateways", "rows": cap_rows(rows, 6)}] if rows else [],
    )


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


def present_dns(payload: dict, error: str, host: str) -> dict:
    raw = payload.get("status") if isinstance(payload, dict) else ""
    status = raw.strip() if isinstance(raw, str) else ""
    low = status.lower()
    if not status:
        return card(
            kicker="DNS",
            product="Unbound",
            unit="status",
            configured=True,
            ok=True,
            tone="idle",
            status_label="Not reported",
            host=host,
            hint=error or "This firewall did not return Unbound status.",
        )
    if "not running" in low or low in {"stopped", "stop", "down"}:
        tone, label = "bad", "Stopped"
    elif "running" in low or low in {"ok", "up"}:
        tone, label = "ok", "Running"
    else:
        tone, label = "warn", status[:48]
    return card(
        kicker="DNS",
        product="Unbound",
        unit="status",
        configured=True,
        ok=tone != "bad",
        tone=tone,
        status_label=label,
        headline=label,
        host=host,
        stats=[{"label": "Service", "value": "Unbound"}, {"label": "Reported", "value": status[:80]}],
    )


def read_dns(client: Client, url: str, host: str) -> dict:
    payload, error = opnsense_get(client, url, ["/api/unbound/service/status"])
    return present_dns(payload if isinstance(payload, dict) else {}, error, host)


def collect_opnsense() -> dict:
    url = base_url(field("opnsense", "url", "OPNSENSE_URL"))
    key, secret = field("opnsense", "key", "OPNSENSE_KEY"), field("opnsense", "secret", "OPNSENSE_SECRET")
    hint = "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET. The key needs Dashboard and Gateways."
    if not url:
        return idle_card("Firewall", "OPNsense", "ms", hint)
    if not key or not secret:
        return missing_card("Firewall", "OPNsense", "ms", host_of(url), hint)
    token = base64.b64encode(f"{key}:{secret}".encode()).decode()
    client = Client({"Authorization": f"Basic {token}"})
    try:
        gateways, gw_err = opnsense_get(client, url, ["/api/routes/gateway/status"])
        resources, res_err = opnsense_get(
            client,
            url,
            ["/api/diagnostics/system/system_resources", "/api/diagnostics/system/systemResources"],
        )
        info, _info_err = opnsense_get(
            client,
            url,
            ["/api/diagnostics/system/system_information", "/api/diagnostics/system/systemInformation"],
        )
        items = []
        if isinstance(gateways, dict):
            items = gateways.get("items") if isinstance(gateways.get("items"), list) else []
        elif isinstance(gateways, list):
            items = gateways
        dns = read_dns(client, url, host_of(url))
        if not items and not resources:
            failed = down_card("Firewall", "OPNsense", "ms", host_of(url), gw_err or res_err or "No data")
            failed["dns"] = dns
            return failed
        presented = present_opnsense(items, resources if isinstance(resources, dict) else {}, info if isinstance(info, dict) else {}, host_of(url))
        notes = []
        if gw_err and not items:
            notes.append("Gateways: " + gw_err)
        if res_err and not resources:
            notes.append("System: " + res_err)
        presented["warning"] = " ".join(notes)
        presented["dns"] = dns
        return presented
    except Exception as exc:  # noqa: BLE001
        return down_card("Firewall", "OPNsense", "ms", host_of(url), tidy_error(exc))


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
                dns = down_card("DNS", "Unbound", "status", firewall.get("host") or "", firewall.get("hint") or "OPNsense did not answer")
            else:
                dns = idle_card("DNS", "Unbound", "status", "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET.")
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
    stopped = present_dns({"status": "unbound is not running"}, "", "fw.lan")
    assert stopped["tone"] == "bad"
    missing = present_dns({}, "Missing permission for this read", "fw.lan")
    assert missing["status_label"] == "Not reported"
    running = present_dns({"status": "running"}, "", "fw.lan")
    assert running["headline"] == "Running"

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
