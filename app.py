#!/usr/bin/env python3
"""Hearth: one page for UniFi, OPNsense, Pi-hole, and UNAS Pro."""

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

INDEX = Path(__file__).with_name("index.html")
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


def mac_of(device: dict) -> str:
    return str(device.get("mac") or device.get("macAddress") or "").strip().lower()


def device_id(device: dict) -> str:
    mac = mac_of(device)
    if mac:
        return mac
    return "name:" + str(device_name(device)).lower()


def norm_mac(value) -> str:
    return str(value or "").strip().lower()


def port_text(value) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    if not text or text.lower() in {"none", "null"}:
        return ""
    return text


def link_speed(value):
    speed = as_float(value)
    if speed is None or speed <= 0:
        return None
    if speed == int(speed):
        return int(speed)
    return speed


def port_entries(device: dict) -> list[dict]:
    ports = device.get("port_table")
    if not isinstance(ports, list):
        return []
    return [port for port in ports if isinstance(port, dict)]


def sorted_ports(ports: list[dict]) -> list[dict]:
    def key(pair: tuple[int, dict]):
        index, port = pair
        idx = port.get("port_idx")
        number = None if isinstance(idx, bool) or idx is None else as_float(idx)
        if number is None:
            return (1, index, 0)
        return (0, number, index)

    return [port for _, port in sorted(enumerate(ports), key=key)]


def upstream_kind(device: dict) -> str:
    kind = device_kind(device)
    if kind != "other":
        return kind
    type_name = str(device.get("type") or "").lower()
    model = str(device.get("model") or "").lower()
    if type_name.startswith(("udm", "ugw", "uxg", "udr")) or model.startswith(("udm", "ugw", "uxg")):
        return "gateway"
    return "uplink"


def client_count(device: dict) -> int | None:
    value = device.get("num_sta")
    if value is None:
        value = device.get("clientCount")
    number = as_float(value)
    if number is None:
        return None
    return int(number)


def port_strip(device: dict) -> list[bool] | None:
    ports = sorted_ports(port_entries(device))
    if not ports or not any("up" in port for port in ports):
        return None
    return [bool(port.get("up")) for port in ports]


def port_info(device: dict) -> list[dict]:
    """Per-port facts for the hover card, in the same order as port_strip."""
    out = []
    for entry in sorted_ports(port_entries(device)):
        name = str(entry.get("name") or "").strip()
        if re.fullmatch(r"(?i)port\s*\d+", name):
            name = ""
        poe = as_float(entry.get("poe_power"))
        info = {
            "idx": port_text(entry.get("port_idx")),
            "name": name,
            "up": bool(entry.get("up")),
            "speed": link_speed(entry.get("speed")) if entry.get("up") else None,
            "duplex": ("full" if entry.get("full_duplex") else "half") if entry.get("up") and "full_duplex" in entry else "",
            "media": str(entry.get("media") or ""),
            "poe": f"{poe:.1f} W" if poe else "",
            "rx": human_bytes(as_float(entry.get("rx_bytes"))) if entry.get("rx_bytes") is not None else "",
            "tx": human_bytes(as_float(entry.get("tx_bytes"))) if entry.get("tx_bytes") is not None else "",
            "stp": str(entry.get("stp_state") or ""),
            "disabled": entry.get("enable") is False,
        }
        out.append({k: v for k, v in info.items() if v not in ("", None, False) or k == "up"})
    return out


def switch_bytes(device: dict) -> tuple[float | None, float | None]:
    rx = as_float(device.get("rx_bytes") if "rx_bytes" in device else device.get("rxBytes"))
    tx = as_float(device.get("tx_bytes") if "tx_bytes" in device else device.get("txBytes"))
    if rx is not None or tx is not None:
        return rx, tx
    rx_sum = tx_sum = None
    for port in port_entries(device):
        received = as_float(port.get("rx_bytes") if "rx_bytes" in port else port.get("rxBytes"))
        sent = as_float(port.get("tx_bytes") if "tx_bytes" in port else port.get("txBytes"))
        if received is not None:
            rx_sum = (rx_sum or 0) + received
        if sent is not None:
            tx_sum = (tx_sum or 0) + sent
    return rx_sum, tx_sum


def live_uplink(device: dict) -> dict | None:
    raw = device.get("uplink")
    uplink = raw if isinstance(raw, dict) else {}
    own = mac_of(device)
    mac = norm_mac(device.get("uplink_mac") or device.get("uplinkMac") or uplink.get("uplink_mac") or uplink.get("uplinkMac"))
    if mac == own:
        mac = ""
    local = port_text(uplink.get("port_idx"))
    if not local:
        for port in sorted_ports(port_entries(device)):
            if port.get("is_uplink"):
                local = port_text(port.get("port_idx"))
                if local:
                    break
    remote = port_text(device.get("uplink_remote_port") or uplink.get("uplink_remote_port"))
    speed = link_speed(uplink.get("speed"))
    up = uplink.get("up") if "up" in uplink else None
    if not mac and not local and not remote and speed is None and up is None:
        return None
    return {"mac": mac, "source": "uplink", "local": local, "remote": remote, "speed": speed, "up": up}


def remembered_uplink(device: dict) -> dict | None:
    last = device.get("last_uplink") if isinstance(device.get("last_uplink"), dict) else {}
    mac = norm_mac(last.get("uplink_mac") or last.get("uplinkMac"))
    if not mac or mac == mac_of(device):
        return None
    return {
        "mac": mac,
        "source": "last_uplink",
        "local": port_text(last.get("port_idx")),
        "remote": port_text(last.get("uplink_remote_port")),
        "speed": link_speed(last.get("speed")),
        "up": None,
    }


def candidate_link(device: dict) -> dict | None:
    # A current uplink with no parent MAC is still a live link. Do not replace it with last_uplink.
    live = live_uplink(device)
    if live and live["mac"]:
        return live
    if live:
        return None
    return remembered_uplink(device)


def cycle_members(links: dict[str, dict]) -> set[str]:
    visiting: set[str] = set()
    visited: set[str] = set()
    members: set[str] = set()

    def walk(node: str, stack: list[str]) -> None:
        visiting.add(node)
        stack.append(node)
        parent = links.get(node, {}).get("mac") or ""
        if parent and parent in visiting:
            members.update(stack[stack.index(parent):])
        elif parent and parent in links and parent not in visited:
            walk(parent, stack)
        stack.pop()
        visiting.remove(node)
        visited.add(node)

    for node in list(links):
        if node not in visited:
            walk(node, [])
    return members


def accepted_links(switches: list[dict]) -> dict[str, dict]:
    links: dict[str, dict] = {}
    for device in switches:
        facts = candidate_link(device)
        if facts and facts["mac"]:
            links[device_id(device)] = facts
    while True:
        cycle = cycle_members(links)
        if not cycle:
            return links
        stale = [ident for ident in cycle if links.get(ident, {}).get("source") == "last_uplink"]
        if not stale:
            for ident in cycle:
                links.pop(ident, None)
            return links
        for ident in stale:
            links.pop(ident, None)


def compose_uplink_note(local: str, parent: str, remote: str, speed, via: str, unresolved: bool, loop: bool, down: bool) -> str:
    lead = "Last uplink" if via == "last_uplink" else "Uplink"
    if down and lead == "Uplink":
        lead = "Uplink down"
    if local:
        lead += f" port {local}"
    if loop:
        return lead + " · uplink loop, not drawn"
    if parent:
        dest = parent + (f" port {remote}" if remote else "")
        speed_bit = f"{speed} Mb/s" if speed is not None else ""
        mid = f" · {speed_bit}" if speed_bit else ""
        return f"{lead}{mid} → {dest}"
    extras = []
    if unresolved:
        extras.append("upstream not listed")
    if speed is not None:
        extras.append(f"{speed} Mb/s")
    if not local and not extras and lead == "Uplink":
        return "No uplink"
    if extras:
        return lead + " · " + " · ".join(extras)
    if local or via == "last_uplink":
        return lead
    return "No uplink"


def lag_members(device: dict, port: str) -> list[int]:
    for entry in port_entries(device):
        if port_text(entry.get("port_idx")) == port and isinstance(entry.get("aggregate_members"), list):
            return [int(m) for m in entry["aggregate_members"] if isinstance(m, (int, float))]
    return []


def switching_graph(devices: list) -> dict:
    devices = [item for item in devices if isinstance(item, dict)]
    by_mac = {mac: device for device in devices if (mac := mac_of(device))}
    switches = [device for device in devices if device_kind(device) == "switch"]
    links = accepted_links(switches)
    nodes = []
    rows = []
    counters = []
    raw_edges = []
    seen: set[str] = set()

    for device in switches:
        ident = device_id(device)
        seen.add(ident)
        live = live_uplink(device)
        remembered = None if live else remembered_uplink(device)
        facts = live or remembered
        link = links.get(ident)
        parent_device = None
        parent_name = ""
        local = ""
        remote = ""
        speed = None
        via = ""
        loop = False
        unresolved = False
        if link:
            local = link["local"]
            remote = link["remote"]
            speed = link["speed"]
            via = link["source"]
            parent_device = by_mac.get(link["mac"])
            if parent_device is not None and device_id(parent_device) != ident:
                parent_name = str(device_name(parent_device))
                edge = {"from": device_id(parent_device), "to": ident, "parent": parent_device}
                if remote:
                    edge["port"] = remote
                if speed is not None:
                    edge["speed"] = speed
                members = lag_members(device, local) if local else []
                far = lag_members(parent_device, remote) if remote else []
                if max(len(members), len(far)) > 1:
                    edge["lag"] = max(len(members), len(far))
                    edge["members"] = members
                    edge["far_members"] = far
                if via == "last_uplink":
                    edge["via"] = "last_uplink"
                if link.get("up") is False:
                    edge["down"] = True
                raw_edges.append(edge)
            elif link["mac"]:
                unresolved = True
        elif facts and facts["mac"]:
            loop = True
            local = facts["local"]
            via = facts["source"]
            speed = facts["speed"]
        elif facts:
            local = facts["local"]
            speed = facts["speed"]
            via = facts["source"]
            unresolved = True
        down = bool(facts and facts.get("up") is False and not parent_name)
        note = compose_uplink_note(local, parent_name, remote if parent_name else "", speed, via, unresolved, loop, down)
        flags = port_strip(device)
        clients = client_count(device)
        model = str(device.get("model") or device.get("shortname") or "").strip()
        if flags is not None:
            ports_phrase = f"{sum(1 for flag in flags if flag)}/{len(flags)} ports up"
        elif port_entries(device):
            ports_phrase = f"{len(port_entries(device))} ports"
        else:
            port_count = as_float(device.get("num_port") or device.get("port_num"))
            ports_phrase = f"{int(port_count)} ports" if port_count else ""
        bits = [bit for bit in (model, ports_phrase) if bit]
        if clients is not None:
            bits.append(f"{clients} client" if clients == 1 else f"{clients} clients")
        if note:
            bits.append(note)
        name = str(device_name(device))
        tone = device_tone(device)
        state = device_state(device)
        nodes.append(
            {
                "id": ident,
                "name": name,
                "model": model,
                "kind": "switch",
                "state": state,
                "tone": tone,
                "clients": clients,
                "ports_up": sum(1 for flag in flags if flag) if flags is not None else None,
                "ports": len(flags) if flags is not None else None,
                "uplink_note": note,
                "strip": flags or [],
                "port_info": port_info(device) if flags is not None else [],
            }
        )
        rows.append({"name": name, "meta": " · ".join(bits), "state": state, "tone": tone, "strip": flags or []})
        rx, tx = switch_bytes(device)
        if rx is not None or tx is not None:
            counters.append({"id": ident, "name": name, "model": model, "rx": rx, "tx": tx})

    edges = []
    for edge in raw_edges:
        parent = edge.pop("parent", None)
        edges.append(edge)
        if not isinstance(parent, dict) or device_kind(parent) == "switch":
            continue
        ident = device_id(parent)
        if ident in seen:
            continue
        seen.add(ident)
        nodes.append(
            {
                "id": ident,
                "name": str(device_name(parent)),
                "model": str(parent.get("model") or parent.get("shortname") or "").strip(),
                "kind": upstream_kind(parent),
                "state": device_state(parent),
                "tone": device_tone(parent),
                "clients": client_count(parent),
                "ports_up": None,
                "ports": None,
                "uplink_note": "",
                "strip": [],
            }
        )

    order = {"bad": 0, "warn": 1, "ok": 2, "idle": 3}
    rows.sort(key=lambda row: (order[row["tone"]], row["name"].lower()))
    tones = [row["tone"] for row in rows]
    if any(tone == "bad" for tone in tones):
        page_tone = "bad"
    elif any(tone == "warn" for tone in tones):
        page_tone = "warn"
    elif rows:
        page_tone = "ok"
    else:
        page_tone = "idle"
    known = [node for node in nodes if node["kind"] == "switch" and node["ports"] is not None]
    counted = [node["clients"] for node in nodes if node["kind"] == "switch" and node["clients"] is not None]
    return {
        "tone": page_tone,
        "ports_up": sum(node["ports_up"] or 0 for node in known),
        "ports": sum(node["ports"] or 0 for node in known),
        "clients": sum(counted) if counted else None,
        "nodes": nodes,
        "edges": edges,
        "rows": rows,
        "counters": counters,
        "throughput": None,
    }


RADIO_BANDS = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz"}
CLIENT_CAP = 24
AP_CLIENT_CAP = 40


def radio_label(radio: dict) -> str:
    code = str(radio.get("radio") or "").strip()
    band = RADIO_BANDS.get(code.lower(), code)
    channel = radio.get("channel")
    if isinstance(channel, bool) or channel is None:
        text = ""
    else:
        if isinstance(channel, float) and channel.is_integer():
            channel = int(channel)
        text = str(channel).strip()
        if text.lower() in {"", "none", "null"}:
            text = ""
    if band and text:
        return f"{band} ch {text}"
    if text:
        return f"ch {text}"
    return band


def radio_table_of(device: dict) -> list:
    table = device.get("radio_table")
    if isinstance(table, list) and any(isinstance(item, dict) and ("radio" in item or "channel" in item) for item in table):
        return table
    stats = device.get("radio_table_stats")
    if isinstance(stats, list) and any(isinstance(item, dict) and ("radio" in item or "channel" in item) for item in stats):
        return stats
    return []


def channel_labels(table) -> list[str]:
    seen: list[str] = []
    if not isinstance(table, list):
        return seen
    for item in table:
        if not isinstance(item, dict) or ("radio" not in item and "channel" not in item):
            continue
        label = radio_label(item)
        if label and label not in seen:
            seen.append(label)
    return seen


def ap_channel_text(device: dict) -> str:
    labels = channel_labels(radio_table_of(device))
    if not labels:
        labels = channel_labels(device.get("vap_table"))
    if labels:
        return " · ".join(labels)
    if "radio" in device or "channel" in device:
        return radio_label(device)
    return ""


def client_channel_text(client: dict) -> str:
    if "radio" in client or "channel" in client:
        label = radio_label(client)
        if label:
            return label
    if "radio_name" in client:
        return str(client.get("radio_name") or "").strip()
    return ""


def client_display_name(client: dict) -> str:
    for key in ("hostname", "name", "name_override", "displayName"):
        if key not in client:
            continue
        text = str(client.get(key) or "").strip()
        if text:
            return text
    return ""


def client_signal_dbm(client: dict) -> float | None:
    """UniFi `signal` is dBm. RSSI and empty readings are not a bucket."""
    if "signal" not in client or client.get("signal") is None:
        return None
    number = as_float(client.get("signal"))
    if number is None or number > 0:
        return None
    return number


def experience_counts(clients: list) -> dict:
    counts = {"excellent": 0, "good": 0, "fair": 0, "poor": 0}
    for client in clients:
        if not isinstance(client, dict) or client_wired(client) is not False:
            continue
        dbm = client_signal_dbm(client)
        if dbm is None:
            continue
        if dbm >= -60:
            counts["excellent"] += 1
        elif dbm >= -75:
            counts["good"] += 1
        elif dbm >= -85:
            counts["fair"] += 1
        else:
            counts["poor"] += 1
    return counts


def client_signal_text(client: dict) -> str:
    if "signal" in client and client.get("signal") is not None:
        number = as_float(client.get("signal"))
        if number is None:
            return str(client.get("signal")).strip()
        shown = str(int(number)) if number == int(number) else trim_num(number)
        return shown + " dBm"
    if "rssi" in client and client.get("rssi") is not None:
        number = as_float(client.get("rssi"))
        if number is None:
            return str(client.get("rssi")).strip()
        return str(int(number)) if number == int(number) else trim_num(number)
    return ""


def wireless_client_total(clients: list, aps: list) -> tuple[int | None, str]:
    if not clients:
        return 0, "wireless"
    flags = [client_wired(item) for item in clients]
    if any(flag is None for flag in flags):
        counts = [client_count(device) for device in aps]
        if counts and all(count is not None for count in counts):
            return sum(counts), "on access points"
        return None, "wireless"
    return sum(1 for flag in flags if not flag), "wireless"


def wireless_status(aps: list) -> tuple[str, str, str]:
    if not aps:
        return "idle", "–", ""
    worst = min(aps, key=lambda device: ({"bad": 0, "warn": 1, "ok": 2}.get(device_tone(device), 1), str(device_name(device)).lower()))
    tone = device_tone(worst)
    if tone == "ok":
        return "ok", "Online", "every access point"
    if tone == "bad":
        return "bad", "Offline", "access point"
    return "warn", device_state(worst), ""


def useful_port(value: str) -> str:
    # UniFi uses port_idx -1 on a wireless uplink. That is not a switch port.
    if value.lstrip("-").isdigit() and int(value) < 1:
        return ""
    return value


def placement_note(linked: bool, uplink: str, channel: str) -> str:
    if linked:
        return channel
    if not uplink or uplink == "No uplink":
        return "No uplink · " + channel if channel else "No uplink"
    if channel:
        return uplink + " · " + channel
    return uplink


def client_byte_totals(clients: list, ap_macs: set[str]) -> dict[str, tuple[float | None, float | None]]:
    found: dict[str, list] = {}
    for client in clients:
        if client_wired(client) is not False:
            continue
        mac = norm_mac(client.get("ap_mac") or client.get("apMac"))
        if mac not in ap_macs:
            continue
        rx = as_float(client.get("rx_bytes")) if "rx_bytes" in client else None
        if rx is None and "rxBytes" in client:
            rx = as_float(client.get("rxBytes"))
        tx = as_float(client.get("tx_bytes")) if "tx_bytes" in client else None
        if tx is None and "txBytes" in client:
            tx = as_float(client.get("txBytes"))
        if rx is None and tx is None:
            continue
        slot = found.setdefault(mac, [None, None])
        if rx is not None:
            slot[0] = (slot[0] or 0) + rx
        if tx is not None:
            slot[1] = (slot[1] or 0) + tx
    return {mac: (slot[0], slot[1]) for mac, slot in found.items()}


def plain_field(device: dict, *keys: str) -> str:
    for key in keys:
        if key not in device or device.get(key) is None:
            continue
        text = str(device.get(key)).strip()
        if text and text.lower() not in {"none", "null"}:
            return text
    return ""


def percent_field(source: dict, key: str) -> str:
    if not isinstance(source, dict) or key not in source or source.get(key) is None:
        return ""
    number = as_float(source.get(key))
    if number is None:
        return str(source.get(key)).strip()
    return trim_num(number) + "%"


def channel_field(value) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int):
        return str(value)
    text = str(value).strip()
    if not text or text.lower() in {"none", "null"}:
        return ""
    return text


def width_field(value) -> str:
    text = channel_field(value)
    if text.isdigit():
        return text + " MHz"
    return text


def radio_rows(device: dict) -> list[dict]:
    table = device.get("radio_table") if isinstance(device.get("radio_table"), list) else []
    stats = device.get("radio_table_stats") if isinstance(device.get("radio_table_stats"), list) else []
    by_name: dict[str, dict] = {}
    by_radio: dict[str, dict] = {}
    for item in stats:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if name:
            by_name[name] = item
        code = str(item.get("radio") or "")
        if code and code not in by_radio:
            by_radio[code] = item
    source = [item for item in table if isinstance(item, dict)] or [item for item in stats if isinstance(item, dict)]
    rows = []
    for item in source:
        stat = by_name.get(str(item.get("name") or "")) or by_radio.get(str(item.get("radio") or "")) or {}
        row: dict = {}
        code = str(item.get("radio") or stat.get("radio") or "").strip()
        band = RADIO_BANDS.get(code.lower(), code)
        if band:
            row["band"] = band
        channel = channel_field(item.get("channel")) if "channel" in item else channel_field(stat.get("channel")) if "channel" in stat else ""
        if channel:
            row["channel"] = channel
        if "ht" in item:
            width = width_field(item.get("ht"))
        elif "bw" in item:
            width = width_field(item.get("bw"))
        elif "bw" in stat:
            width = width_field(stat.get("bw"))
        else:
            width = ""
        if width:
            row["width"] = width
        power_source = stat if "tx_power" in stat and stat.get("tx_power") is not None else item
        if "tx_power" in power_source and power_source.get("tx_power") is not None:
            power = as_float(power_source.get("tx_power"))
            if power is not None:
                row["tx_power"] = trim_num(power) + " dBm"
        if "cu_total" in stat and stat.get("cu_total") is not None:
            used = as_float(stat.get("cu_total"))
            if used is not None:
                row["utilization"] = trim_num(used) + "%"
        if "num_sta" in stat and stat.get("num_sta") is not None:
            stations = as_float(stat.get("num_sta"))
            if stations is not None:
                row["clients"] = int(stations)
        if row:
            rows.append(row)
    return rows


def ap_uplink_text(device: dict, parent, note: str) -> str:
    uplink = device.get("uplink") if isinstance(device.get("uplink"), dict) else {}
    kind = str(uplink.get("type") or "").lower()
    port_num = as_float(uplink.get("port_idx")) if "port_idx" in uplink and not isinstance(uplink.get("port_idx"), bool) else None
    # port_idx below 1 is UniFi's wireless uplink, not a switch port.
    meshed = kind == "wireless" or (port_num is not None and port_num < 1 and parent is not None)
    if meshed:
        if parent is not None:
            text = "Meshed to " + str(device_name(parent))
        else:
            named = str(uplink.get("uplink_device_name") or "").strip()
            text = "Meshed to " + named if named else "Meshed"
        if "speed" in uplink:
            speed = link_speed(uplink.get("speed"))
            if speed is not None:
                text += f" · {speed} Mb/s"
        return text
    if note and note != "No uplink":
        return note
    return ""


def ap_client_rows(device: dict, clients: list) -> tuple[list[dict], int]:
    mac = mac_of(device)
    found = []
    if not mac:
        return [], 0
    for client in clients:
        if not isinstance(client, dict) or client_wired(client) is not False:
            continue
        if norm_mac(client.get("ap_mac") or client.get("apMac")) != mac:
            continue
        row = {}
        name = client_display_name(client)
        if name:
            row["hostname"] = name
        dbm = client_signal_dbm(client)
        if dbm is not None:
            shown = str(int(dbm)) if dbm == int(dbm) else trim_num(dbm)
            row["signal"] = shown + " dBm"
        if row:
            found.append(row)
    found.sort(key=lambda row: row.get("hostname", "").lower())
    return found[:AP_CLIENT_CAP], len(found)


def ap_detail(device: dict, ident: str, parent, note: str, clients: list) -> dict:
    detail = {"id": ident, "name": str(device_name(device)), "state": device_state(device), "tone": device_tone(device)}
    model = str(device.get("model") or device.get("shortname") or "").strip()
    if model:
        detail["model"] = model
    for key, label in (("version", "firmware"), ("ip", "ip")):
        text = plain_field(device, key)
        if text:
            detail[label] = text
    mac = plain_field(device, "mac", "macAddress")
    if mac:
        detail["mac"] = mac
    if "uptime" in device and device.get("uptime") is not None:
        detail["uptime"] = human_uptime(device.get("uptime"))
    stats = device.get("system-stats") if isinstance(device.get("system-stats"), dict) else {}
    cpu = percent_field(stats, "cpu")
    if cpu:
        detail["cpu"] = cpu
    memory = percent_field(stats, "mem")
    if memory:
        detail["memory"] = memory
    radios = radio_rows(device)
    if radios:
        detail["radios"] = radios
    uplink = ap_uplink_text(device, parent, note)
    if uplink:
        detail["uplink"] = uplink
    rows, total = ap_client_rows(device, clients)
    detail["clients"] = rows
    if total > len(rows):
        detail["clients_total"] = total
    return detail


def station_ap_name(client: dict, ap_by_mac: dict, aps: list) -> str:
    device = ap_by_mac.get(norm_mac(client.get("ap_mac") or client.get("apMac")))
    if device is not None:
        return str(device_name(device))
    last = str(client.get("last_uplink_name") or "").strip()
    if last and any(str(device_name(device)) == last for device in aps):
        return last
    return ""


def wireless_view(devices: list, clients: list) -> dict:
    devices = [item for item in devices if isinstance(item, dict)]
    clients = [item for item in clients if isinstance(item, dict)]
    by_mac = {mac: device for device in devices if (mac := mac_of(device))}
    aps = [device for device in devices if device_kind(device) == "ap"]
    ap_by_mac = {mac: device for device in aps if (mac := mac_of(device))}
    resolved: dict[str, dict] = {}
    for device in aps:
        ident = device_id(device)
        live = live_uplink(device)
        facts = live if live else remembered_uplink(device)
        parent = None
        if facts and facts.get("mac"):
            found = by_mac.get(facts["mac"])
            if found is not None and device_id(found) != ident and device_kind(found) in {"switch", "ap"}:
                parent = found
        resolved[ident] = {"facts": facts, "parent": parent}
    linked = {
        ident: item["facts"]
        for ident, item in resolved.items()
        if item["parent"] is not None and item["facts"] and item["facts"].get("mac")
    }
    looped = cycle_members(linked)
    for ident in looped:
        linked.pop(ident, None)

    nodes = []
    edges = []
    rows = []
    details = []
    seen_switch: set[str] = set()
    device_bytes = False
    counters = []
    ranked = sorted(aps, key=lambda device: ({"bad": 0, "warn": 1, "ok": 2}.get(device_tone(device), 1), str(device_name(device)).lower()))
    for device in ranked:
        ident = device_id(device)
        facts = resolved[ident]["facts"]
        parent = resolved[ident]["parent"] if ident in linked else None
        local = useful_port(facts["local"]) if facts else ""
        speed = facts["speed"] if facts else None
        via = facts["source"] if facts else ""
        remote = useful_port(facts["remote"]) if facts and parent is not None else ""
        loop = ident in looped
        unresolved = bool(facts and facts.get("mac") and parent is None and not loop)
        down = bool(facts and facts.get("up") is False and parent is None)
        parent_name = str(device_name(parent)) if parent is not None else ""
        note = compose_uplink_note(local, parent_name, remote, speed, via, unresolved, loop, down)
        if parent is not None and facts is not None:
            edge = {"from": device_id(parent), "to": ident}
            remote_port = useful_port(facts.get("remote") or "")
            if remote_port:
                edge["port"] = remote_port
            if facts.get("speed") is not None:
                edge["speed"] = facts["speed"]
            if facts.get("source") == "last_uplink":
                edge["via"] = "last_uplink"
            if facts.get("up") is False:
                edge["down"] = True
            edges.append(edge)
            if device_kind(parent) == "switch" and device_id(parent) not in seen_switch:
                seen_switch.add(device_id(parent))
                nodes.append(
                    {
                        "id": device_id(parent),
                        "name": str(device_name(parent)),
                        "model": str(parent.get("model") or parent.get("shortname") or "").strip(),
                        "kind": "switch",
                        "state": device_state(parent),
                        "tone": device_tone(parent),
                        "clients": None,
                        "note": "",
                    }
                )
        name = str(device_name(device))
        model = str(device.get("model") or device.get("shortname") or "").strip()
        tone = device_tone(device)
        state = device_state(device)
        channel = ap_channel_text(device)
        count = client_count(device)
        nodes.append(
            {
                "id": ident,
                "name": name,
                "model": model,
                "kind": "ap",
                "state": state,
                "tone": tone,
                "clients": count,
                "note": placement_note(parent is not None, note, channel),
            }
        )
        rows.append(
            {
                "id": ident,
                "name": name,
                "model": model,
                "state": state,
                "tone": tone,
                "channel": channel,
                "clients": "" if count is None else ("1 client" if count == 1 else f"{count} clients"),
                "uplink": note,
            }
        )
        details.append(ap_detail(device, ident, parent, note, clients))
        rx, tx = switch_bytes(device)
        if rx is not None or tx is not None:
            device_bytes = True
            counters.append({"id": ident, "name": name, "model": model, "rx": rx, "tx": tx})
    if not device_bytes:
        for mac, pair in client_byte_totals(clients, set(ap_by_mac)).items():
            device = ap_by_mac[mac]
            rx, tx = pair
            counters.append(
                {
                    "id": device_id(device),
                    "name": str(device_name(device)),
                    "model": str(device.get("model") or device.get("shortname") or "").strip(),
                    "rx": rx,
                    "tx": tx,
                }
            )

    named = [client for client in clients if client_wired(client) is False and client_display_name(client)]
    named.sort(key=lambda client: client_display_name(client).lower())
    client_rows = []
    for client in named[:CLIENT_CAP]:
        bits = [bit for bit in (station_ap_name(client, ap_by_mac, aps), client_channel_text(client)) if bit]
        client_rows.append(
            {
                "name": client_display_name(client),
                "meta": " · ".join(bits),
                "signal": client_signal_text(client),
            }
        )
    tone, status, status_unit = wireless_status(aps)
    total, unit = wireless_client_total(clients, aps)
    return {
        "tone": tone,
        "status": status,
        "status_unit": status_unit,
        "clients": total,
        "clients_unit": unit,
        "online": sum(1 for device in aps if device_tone(device) == "ok"),
        "aps": len(aps),
        "nodes": nodes,
        "edges": edges,
        "rows": rows,
        "details": details,
        "client_rows": client_rows,
        "client_total": len(named),
        "show_signal": any(client_signal_text(client) for client in named),
        "counters": counters,
        "throughput": None,
        "experience": experience_counts(clients),
    }


def client_wired(client: dict) -> bool | None:
    if "is_wired" in client:
        return bool(client.get("is_wired"))
    kind = str(client.get("type") or client.get("access") or "").lower()
    if any(word in kind for word in ("wireless", "wifi", "wlan")):
        return False
    if any(word in kind for word in ("wired", "wire", "ethernet")):
        return True
    return None


def add_fast_links(graph: dict, devices: list) -> None:
    """Hang whatever sits on a live 10 Gb/s switch port (a NAS, a server) off that switch in the topology."""
    taken = set()
    for edge in graph["edges"]:
        taken.update((edge["from"], str(p)) for p in [edge.get("port"), *edge.get("far_members", [])])
    names = {(a["sw"], a["port"]): a for a in graph["attachments"]}
    for device in devices:
        if not isinstance(device, dict) or device_kind(device) != "switch":
            continue
        key = device_id(device)
        for entry in port_entries(device):
            idx, speed = port_text(entry.get("port_idx")), link_speed(entry.get("speed"))
            if not entry.get("up") or entry.get("is_uplink") or not speed or speed < 10000 or (key, idx) in taken:
                continue
            found = names.get((key, idx))
            if not found or not found["name"]:
                continue
            ident = f"port:{key}:{idx}"
            graph["nodes"].append({"id": ident, "name": found["name"], "model": found["ip"], "kind": "device", "state": "Online", "tone": "ok",
                                   "clients": None, "ports_up": None, "ports": None, "uplink_note": "", "strip": []})
            graph["edges"].append({"from": key, "to": ident, "port": idx, "speed": speed})


def client_extras(c: dict) -> dict:
    """Optional detail for the switch-port hover card; empty values are left out."""
    uptime = as_float(c.get("uptime"))
    extra = {
        "host": str(c.get("hostname") or "") if c.get("name") and c.get("hostname") != c.get("name") else "",
        "vendor": str(c.get("oui") or "").strip(),
        "network": str(c.get("network") or "").strip(),
        "vlan": port_text(c.get("vlan")),
        "up_for": human_uptime(int(uptime)) if uptime else "",
    }
    return {k: v for k, v in extra.items() if v}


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

    # UniFi's wan subsystem is not the WAN. A false "down" was alarming the header
    # while every device was online. OPNsense owns that check.
    if any(device_tone(item) == "bad" for item in devices):
        tone, label = "warn", "Device offline"
    elif devices or clients:
        tone, label = "ok", "WAN online" if wan_status == "ok" else "Online"
    else:
        tone, label = "warn", "No data"

    graph = switching_graph([item for item in devices if isinstance(item, dict)])
    # wired clients and the switch port they sit on, so the page can place firewalls by name or address
    graph["attachments"] = [
        {
            "name": str(c.get("name") or c.get("hostname") or ""),
            "ip": str(c.get("ip") or ""),
            "mac": mac_of(c),
            "sw": norm_mac(c.get("sw_mac")),
            "port": port_text(c.get("sw_port")),
            **client_extras(c),
        }
        for c in clients
        if isinstance(c, dict) and norm_mac(c.get("sw_mac")) and port_text(c.get("sw_port"))
    ]
    # custom port names ("FW - Outside - Pri") say more than the client on the port
    for device in devices:
        if not isinstance(device, dict) or device_kind(device) != "switch":
            continue
        for entry in port_entries(device):
            name, idx = str(entry.get("name") or "").strip(), port_text(entry.get("port_idx"))
            if name and idx and not re.fullmatch(r"(?i)port\s*\d+|sfp\+?\s*\d+|disabled", name):
                key = device_id(device)
                prior = next((a for a in graph["attachments"] if a["sw"] == key and a["port"] == idx), {})
                graph["attachments"] = [a for a in graph["attachments"] if not (a["sw"] == key and a["port"] == idx)]
                kept = {k: v for k, v in prior.items() if k not in ("name", "ip", "mac", "sw", "port")}
                if prior.get("name") and prior["name"] != name:
                    kept["host"] = prior["name"]
                graph["attachments"].append({"name": name, "ip": prior.get("ip") or "", "mac": prior.get("mac") or "", "sw": key, "port": idx, **kept})
    add_fast_links(graph, devices)
    access_points = []
    for item in devices:
        if not isinstance(item, dict) or device_kind(item) != "ap":
            continue
        model = str(item.get("model") or item.get("shortname") or item.get("type") or "").strip()
        bits = [model] if model else []
        clients_here = item.get("num_sta")
        if clients_here is None:
            clients_here = item.get("clientCount")
        if isinstance(clients_here, (int, float)) and not isinstance(clients_here, bool):
            bits.append(f"{int(clients_here)} clients")
        access_points.append(
            {
                "name": str(device_name(item)),
                "meta": " · ".join(bit for bit in bits if bit),
                "state": device_state(item),
                "tone": device_tone(item),
            }
        )
    order = {"bad": 0, "warn": 1, "ok": 2, "idle": 3}
    access_points.sort(key=lambda row: (order[row["tone"]], row["name"].lower()))
    groups = []
    if graph["rows"]:
        groups.append({"title": "Switches", "rows": cap_rows(graph["rows"], 24)})
    if access_points:
        groups.append({"title": "Access points", "rows": cap_rows(access_points, 24)})
    presented = card(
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
    presented["switching"] = graph
    presented["wireless"] = wireless_view(devices, clients)
    presented["wan_status"] = wan_status
    return presented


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
            "ident": ident,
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
        slot_id = item["device"] or item["name"]
        counters.append(
            {
                "id": slot_id,
                "name": item["name"],
                "device": item["device"] or item["name"],
                "ident": item.get("ident") or "",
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


def _token(value) -> str:
    return str(value or "").strip().lower()


def gateway_wan_interface(rows) -> str:
    """Interface used by the default WAN gateway. IPv4 wins when both families are default."""
    usable = []
    for item in rows or []:
        if not isinstance(item, dict) or flag_on(item.get("disabled")):
            continue
        iface = str(item.get("interface") or "").strip()
        if iface:
            usable.append(item)
    defaults = [item for item in usable if flag_on(item.get("defaultgw"))] or usable
    inet = [item for item in defaults if _token(item.get("ipprotocol")) in {"inet", "ipv4"}]
    pool = inet or defaults
    for item in pool:
        if _token(item.get("interface")) == "wan":
            return str(item.get("interface")).strip()
    if pool:
        return str(pool[0].get("interface") or "").strip()
    return ""


def _iface_fields(iface: dict) -> set[str]:
    return {_token(iface.get(key)) for key in ("id", "name", "device", "ident")} - {""}


def catalog_ifaces(history: list[dict]) -> list[dict]:
    latest = []
    for sample in reversed(history):
        found = [item for item in sample.get("ifaces") or [] if isinstance(item, dict) and item.get("id")]
        if found:
            latest = found
            break
    catalog = []
    for iface in latest:
        if iface.get("rx") is None and iface.get("tx") is None:
            continue
        catalog.append(
            {
                "id": iface["id"],
                "name": str(iface.get("name") or iface["id"]),
                "device": str(iface.get("device") or iface["id"]),
                "ident": str(iface.get("ident") or ""),
            }
        )
    return catalog


def match_iface(catalog: list[dict], token: str) -> dict | None:
    want = _token(token)
    if not want:
        return None
    for iface in catalog:
        if want in _iface_fields(iface):
            return iface
    return None


def pick_chart_iface(catalog: list[dict], gateways) -> tuple[dict | None, str]:
    if not catalog:
        return None, ""
    found = match_iface(catalog, gateway_wan_interface(gateways))
    if found is None:
        found = match_iface(catalog, "wan")
    if found is not None:
        return found, ""
    first = catalog[0]
    return first, f"WAN was not identified. Showing {first['name']}."


def throughput_view(history: list[dict], iface: dict) -> dict:
    incoming, outgoing = throughput_series(history, iface)
    return {
        "id": iface["id"],
        "name": iface["name"],
        "device": iface["device"],
        "in": incoming,
        "out": outgoing,
        "in_text": rate_text(latest_number(incoming)),
        "out_text": rate_text(latest_number(outgoing)),
    }


def _iface_sort(item: dict, wan_id: str) -> tuple:
    name = _token(item.get("name"))
    if wan_id and item.get("id") == wan_id:
        rank = 0
    elif name == "lan":
        rank = 1
    else:
        rank = 2
    return (rank, name, str(item.get("id") or ""))


def firewall_charts(history: list[dict], gateways=None) -> dict:
    catalog = catalog_ifaces(history)
    chosen, note = pick_chart_iface(catalog, gateways)
    interfaces = [throughput_view(history, iface) for iface in catalog]
    wan_id = chosen["id"] if chosen and not note else ""
    interfaces.sort(key=lambda item: _iface_sort(item, wan_id))
    throughput = next((item for item in interfaces if chosen and item["id"] == chosen["id"]), None)
    return {
        "cpu": [chart_num(sample.get("cpu")) for sample in history],
        "memory": [chart_num(sample.get("mem")) for sample in history],
        "throughput": throughput,
        "interfaces": interfaces,
        "wan": wan_id,
        "note": note,
    }


def remember_firewall(cpu, mem, payload, gateways=None) -> dict:
    push_sample(
        HISTORY,
        {"t": time.time(), "cpu": cpu, "mem": mem, "ifaces": interface_counters(payload)},
    )
    return firewall_charts(HISTORY, gateways)


def switch_throughput(history: list[dict], bucket: str = "switches", total: bool = False) -> dict | None:
    if not history:
        return None
    latest = {
        item.get("id")
        for item in history[-1].get(bucket) or []
        if item.get("id") and (item.get("rx") is not None or item.get("tx") is not None)
    }
    if not latest:
        return None
    adapted = []
    for sample in history:
        ifaces = []
        for item in sample.get(bucket) or []:
            if item.get("id") not in latest:
                continue
            if item.get("rx") is None and item.get("tx") is None:
                continue
            ifaces.append(
                {
                    "id": item["id"],
                    "name": item.get("name") or item["id"],
                    "device": item.get("model") or item.get("name") or item["id"],
                    "physical": True,
                    "rx": item.get("rx"),
                    "tx": item.get("tx"),
                }
            )
        adapted.append({"t": sample["t"], "ifaces": ifaces})
    name, device = None, None
    # A lone AP has nothing to add up, so it keeps its own name. Switches always read as a network total.
    total = total and (len(latest) > 1 or bucket != "aps")
    if total:
        # ponytail: sums every device in the bucket; switch traffic crossing an uplink counts at both ends
        for sample in adapted:
            parts = sample["ifaces"]
            if len(parts) < len(latest) or any(i["rx"] is None or i["tx"] is None for i in parts):
                sample["ifaces"] = []
                continue
            sample["ifaces"] = [{"id": "total", "name": "Network", "device": "", "physical": True,
                                 "rx": sum(i["rx"] for i in parts), "tx": sum(i["tx"] for i in parts)}]
        noun = "APs" if bucket == "aps" else "switches"
        name, device = f"All {noun}", f"{len(latest)} {noun}"
    chosen = choose_iface(adapted)
    if not chosen:
        return None
    incoming, outgoing = throughput_series(adapted, chosen)
    if total:
        # ponytail: UniFi refreshes switch counters every few polls, so raw rates alternate 0 and spike
        def smooth(series):
            out = []
            for i in range(len(series)):
                win = [v for v in series[max(0, i - 2): i + 1] if v is not None]
                out.append(sum(win) / len(win) if win else None)
            return out
        incoming, outgoing = smooth(incoming), smooth(outgoing)
    return {
        "name": name or chosen["name"],
        "device": device or chosen["device"],
        "in": incoming,
        "out": outgoing,
        "in_text": rate_text(latest_number(incoming)),
        "out_text": rate_text(latest_number(outgoing)),
    }


def with_switch_history(presented: dict) -> dict:
    graph = presented.get("switching")
    if not isinstance(graph, dict):
        return presented
    counters = [item for item in graph.get("counters") or [] if item.get("rx") is not None or item.get("tx") is not None]
    if counters:
        push_sample(SWITCH_HISTORY, {"t": time.time(), "switches": counters})
    cleaned = dict(graph)
    cleaned.pop("counters", None)
    cleaned["throughput"] = switch_throughput(SWITCH_HISTORY, total=True) if counters else None
    presented["switching"] = cleaned
    return presented


def experience_series(history: list[dict]) -> dict:
    keys = ("excellent", "good", "fair", "poor")
    return {key: [int(sample.get(key) or 0) for sample in history] for key in keys}


def with_wireless_history(presented: dict) -> dict:
    view = presented.get("wireless")
    if not isinstance(view, dict):
        return presented
    counters = [item for item in view.get("counters") or [] if item.get("rx") is not None or item.get("tx") is not None]
    if counters:
        push_sample(WIFI_HISTORY, {"t": time.time(), "aps": counters})
    counts = view.get("experience")
    # A second pass sees the series (lists), not a fresh count. Don't record that.
    fresh = isinstance(counts, dict) and all(not isinstance(counts.get(key), list) for key in ("excellent", "good", "fair", "poor"))
    if fresh:
        push_sample(
            EXPERIENCE_HISTORY,
            {
                "t": time.time(),
                "excellent": int(counts.get("excellent") or 0),
                "good": int(counts.get("good") or 0),
                "fair": int(counts.get("fair") or 0),
                "poor": int(counts.get("poor") or 0),
            },
        )
    cleaned = dict(view)
    cleaned.pop("counters", None)
    cleaned["throughput"] = switch_throughput(WIFI_HISTORY, "aps", total=True) if counters else None
    if fresh or EXPERIENCE_HISTORY:
        cleaned["experience"] = experience_series(EXPERIENCE_HISTORY)
    presented["wireless"] = cleaned
    return presented


def with_unifi_history(presented: dict) -> dict:
    return with_wireless_history(with_switch_history(presented))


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


def disk_tone(state: str) -> str:
    word = state.strip().lower()
    if word in {"faulted", "failed", "critical", "offline"}:
        return "bad"
    if word in {"optimal", "healthy", "ok", "normal"}:
        return "ok"
    if not word or word == "empty":
        return "idle"
    return "warn"


def slot_number(value) -> int | None:
    if value is None or value is False or value == "":
        return None
    match = re.search(r"\d+", str(value))
    if not match:
        return None
    return int(match.group())


def face_slot(slot: int, slots: list[int]) -> int | None:
    """Map a reported slot onto the seven bays of the UNAS Pro face."""
    if slots and all(1 <= number <= 7 for number in slots):
        return slot if 1 <= slot <= 7 else None
    if slots and all(0 <= number <= 6 for number in slots):
        mapped = slot + 1
        return mapped if 1 <= mapped <= 7 else None
    if 1 <= slot <= 7:
        return slot
    return None


def port_face(kind: str) -> str:
    """Map the UNAS interface kind onto the two faceplate connectors.

    device-info names them: interface "ethernet" is the RJ45, "sfp+" is the SFP+.
    Anything else stays unmapped so the page can show the name instead of guessing.
    """
    token = kind.strip().lower().replace(" ", "")
    if token in {"ethernet", "rj45"}:
        return "rj45"
    if token in {"sfp+", "sfp", "sfpplus"}:
        return "sfp"
    return ""


def face_ports(info: dict | None) -> list[dict]:
    info = info or {}
    raw = info.get("networkInterfaces")
    if not isinstance(raw, list):
        return []
    ports = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("interface") or "").strip()
        name = str(item.get("interfaceName") or "").strip()
        if not kind and not name:
            continue
        ports.append(
            {
                "name": name,
                "kind": kind,
                "face": port_face(kind),
                "up": item.get("connected") is True,
            }
        )
    return ports


def face_bays(disks: list) -> list[dict]:
    prepared = []
    numbers = []
    for disk in disks:
        if not isinstance(disk, dict):
            continue
        state = str(disk.get("state") or "")
        if state.lower() == "empty":
            continue
        raw = disk.get("slotId")
        if raw in (None, ""):
            raw = disk.get("location")
        number = slot_number(raw)
        if number is None:
            continue
        numbers.append(number)
        prepared.append((number, disk, state))
    bays = []
    seen = set()
    for number, disk, state in prepared:
        slot = face_slot(number, numbers)
        if slot is None or slot in seen:
            continue
        seen.add(slot)
        temp = as_float(disk.get("temperature"))
        bays.append(
            {
                "slot": slot,
                "model": str(disk.get("model") or disk.get("type") or "Disk"),
                "temp": f"{trim_num(temp)}°" if temp is not None else "",
                "state": state.replace("_", " ").title() if state else "Unknown",
                "tone": disk_tone(state),
            }
        )
    bays.sort(key=lambda bay: bay["slot"])
    return bays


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
        slot = disk.get("slotId")
        if slot in (None, ""):
            slot = disk.get("location")
        if slot in (None, ""):
            slot = "?"
        model = disk.get("model") or disk.get("type") or "Disk"
        temp_c = as_float(disk.get("temperature"))
        meta = str(model)
        if temp_c is not None:
            meta = f"{model} · {trim_num(temp_c)}°"
        tone = disk_tone(state)
        if tone == "idle":
            tone = "warn"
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
    presented = card(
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
    presented["bays"] = face_bays(disks)
    presented["ports"] = face_ports(info)
    return presented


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
            return with_unifi_history(presented)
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
    return with_unifi_history(present_unifi([], data_list(devices_payload), data_list(clients_payload), host, as_int_total(total)))


def as_int_total(value) -> int | None:
    number = as_float(value)
    if number is None:
        return None
    return int(number)


class UnifiError(ValueError):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def unifi_refusal(code: int, payload) -> str:
    """Name a refused login or a missing device permission. Never echo a key or cookie."""
    if code == 401:
        return "The API key was refused"
    if code == 403:
        return "The key needs permission to change devices"
    if isinstance(payload, dict):
        meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
        text = payload.get("message") if isinstance(payload.get("message"), str) else ""
        if not text and isinstance(meta.get("msg"), str):
            text = meta["msg"]
        text = text.strip()
        lowered = text.lower()
        if text and not any(word in lowered for word in ("api key", "apikey", "cookie", "token", "password", "secret")):
            return text[:300]
    if code and code != 200:
        return f"HTTP {code}"
    return ""


def configured_unifi() -> tuple[str, str, Client]:
    with CONFIG_LOCK:
        stored = load_store().get("unifi")
    block = stored if isinstance(stored, dict) else None

    def pick(name: str, default: str = "") -> str:
        if block is not None and name in block:
            return str(block.get(name) or "").strip()
        return env(APPS["unifi"]["env"][name], default)

    url = base_url(pick("url"))
    site = pick("site", "default") or "default"
    key, user, password = pick("api_key"), pick("user"), pick("password")
    if not url or not (key or (user and password)):
        raise UnifiError("UniFi is not configured")
    client = Client({"X-API-KEY": key} if key else None)
    if not key:
        try:
            unifi_login(client, url, user, password)
        except RuntimeError as exc:
            message = str(exc)
            code = 401 if "refused" in message.lower() else 400
            raise UnifiError(message, code) from exc
    return url, site, client


def snapshot_ap(ap_id: str) -> dict:
    """One access point from the stored UniFi snapshot. Does not call UniFi."""
    try:
        with connect() as conn:
            row = conn.execute("SELECT body FROM snapshot WHERE source = %s", ("unifi",)).fetchone()
    except Exception as exc:
        raise UnifiError("Database unavailable") from exc
    body = row[0] if row else {}
    if isinstance(body, str):
        body = json.loads(body)
    wireless = body.get("wireless") if isinstance(body, dict) else None
    details = wireless.get("details") if isinstance(wireless, dict) else None
    for item in details or []:
        if isinstance(item, dict) and str(item.get("id") or "") == ap_id:
            return item
    raise UnifiError("Unknown access point", 404)


def integration_root(client: Client, url: str, site: str) -> str:
    code, raw = client.call("GET", url + "/proxy/network/integration/v1/sites")
    payload = json_body(raw)
    if code in (401, 403):
        raise UnifiError(unifi_refusal(code, payload), code)
    if code != 200:
        raise UnifiError(unifi_refusal(code, payload) or "UniFi did not list sites")
    chosen = None
    for item in data_list(payload):
        if not isinstance(item, dict):
            continue
        names = {str(item.get("id") or ""), str(item.get("internalReference") or ""), str(item.get("name") or "")}
        if site in names or chosen is None:
            chosen = item
            if site in names:
                break
    if not chosen or not chosen.get("id"):
        raise UnifiError("API key worked, but no site was listed")
    return f"{url}/proxy/network/integration/v1/sites/{chosen['id']}"


def restart_access_point(ap_id: str) -> dict:
    """Restart one snapshot access point. The integration API accepts only RESTART."""
    detail = snapshot_ap(ap_id)
    mac = norm_mac(detail.get("mac"))
    if not mac:
        raise UnifiError("This access point has no MAC in the snapshot")
    url, site, client = configured_unifi()
    root = integration_root(client, url, site)
    code, raw = client.call("GET", root + "/devices?limit=200&offset=0")
    payload = json_body(raw)
    if code in (401, 403):
        raise UnifiError(unifi_refusal(code, payload), code)
    if code != 200:
        raise UnifiError(unifi_refusal(code, payload) or "UniFi did not list devices")
    matches = [
        item
        for item in data_list(payload)
        if isinstance(item, dict) and norm_mac(item.get("macAddress") or item.get("mac")) == mac
    ]
    if len(matches) != 1 or not matches[0].get("id"):
        raise UnifiError("UniFi did not identify that access point")
    code, raw = client.call(
        "POST",
        root + "/devices/" + quote(str(matches[0]["id"]), safe="") + "/actions",
        {"action": "RESTART"},
    )
    payload = json_body(raw)
    status = payload.get("statusCode") if isinstance(payload, dict) else None
    if code not in (200, 202, 204) or (isinstance(status, int) and status >= 400):
        refused = status if isinstance(status, int) and status >= 400 else code
        raise UnifiError(unifi_refusal(refused, payload) or "UniFi rejected the restart", 403 if refused == 403 else 401 if refused == 401 else 400)
    wake_poller()
    return {"ok": True}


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


HOST_FIELDS = ("host", "domain", "local", "ip", "cnames", "client_id", "hwaddr", "lease_time", "ignore", "set_tag", "descr", "comments", "aliases")
RANGE_FIELDS = (
    "interface", "set_tag", "start_addr", "end_addr", "subnet_mask", "constructor", "mode", "prefix_len",
    "lease_time", "domain_type", "domain", "nosync", "ra_mode", "ra_priority", "ra_mtu", "ra_interval",
    "ra_router_lifetime", "description",
)
FORWARD_FIELDS = ("sequence", "domain", "ipset", "srcip", "port", "ip", "descr")
DNS_WRITE = {
    "record": {"node": "host", "add": "/api/dnsmasq/settings/add_host", "set": "/api/dnsmasq/settings/set_host/", "del": "/api/dnsmasq/settings/del_host/", "fields": HOST_FIELDS},
    "reservation": {"node": "host", "add": "/api/dnsmasq/settings/add_host", "set": "/api/dnsmasq/settings/set_host/", "del": "/api/dnsmasq/settings/del_host/", "fields": HOST_FIELDS},
    "range": {"node": "range", "add": "/api/dnsmasq/settings/add_range", "set": "/api/dnsmasq/settings/set_range/", "del": "/api/dnsmasq/settings/del_range/", "fields": RANGE_FIELDS},
    "forward": {"node": "domainoverride", "add": "/api/dnsmasq/settings/add_domain", "set": "/api/dnsmasq/settings/set_domain/", "del": "/api/dnsmasq/settings/del_domain/", "fields": FORWARD_FIELDS},
}
UUID_RE = re.compile(r"^[0-9a-fA-F-]{32,36}$")


def plain_text(value) -> str:
    if value is None or isinstance(value, (dict, list, bool)):
        return ""
    return str(value).strip()


def copy_fields(item: dict, keys: tuple[str, ...]) -> dict:
    row = {key: plain_text(item.get(key)) for key in keys}
    row["uuid"] = plain_text(item.get("uuid"))
    return row


def host_kind(item: dict) -> str:
    """A host override with a MAC is a reservation. One without is a DNS record."""
    return "reservation" if plain_text(item.get("hwaddr")) else "record"


def lease_reserved(value) -> bool:
    if isinstance(value, list):
        return any(plain_text(part) for part in value)
    return flag_on(value)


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
    lease_items = []
    for item in grid_rows(leases):
        reserved = lease_reserved(item.get("is_reserved"))
        address = str(item.get("address") or "")
        name = str(item.get("hostname") or address or item.get("hwaddr") or "Lease")
        where = str(item.get("if_descr") or item.get("if") or "")
        mac = str(item.get("hwaddr") or "")
        meta = " · ".join(bit for bit in (address if address != name else "", where, mac) if bit)
        lease_rows.append({"name": name, "meta": meta, "state": "Reserved" if reserved else "Dynamic", "tone": "ok"})
        lease_items.append(
            {
                "hostname": str(item.get("hostname") or ""),
                "address": address,
                "hwaddr": mac,
                "where": where,
                "reserved": reserved,
            }
        )

    host_rows = []
    record_items = []
    reservation_items = []
    for item in grid_rows(hosts):
        fqdn = ".".join(part for part in (str(item.get("host") or ""), str(item.get("domain") or "")) if part)
        fqdn = fqdn or str(item.get("descr") or "Host")
        host_rows.append({"name": fqdn, "meta": str(item.get("ip") or ""), "state": "Host", "tone": "ok"})
        copied = copy_fields(item, HOST_FIELDS)
        if host_kind(item) == "reservation":
            reservation_items.append(copied)
        else:
            record_items.append(copied)

    range_rows = []
    range_items = []
    for item in grid_rows(ranges):
        start = str(item.get("start_addr") or item.get("start") or "")
        end = str(item.get("end_addr") or item.get("end") or "")
        span = f"{start} – {end}" if start and end else start or end
        label = str(item.get("%interface") or item.get("interface") or "Pool")
        range_rows.append({"name": label, "meta": span, "state": "Range", "tone": "ok"})
        copied = copy_fields(item, RANGE_FIELDS)
        copied["label"] = label
        range_items.append(copied)

    forward_rows = []
    forward_items = []
    for item in grid_rows(domains):
        address = str(item.get("ip") or item.get("server") or "")
        forward_rows.append(
            {
                "name": str(item.get("domain") or item.get("description") or "Domain"),
                "meta": address,
                "state": "Forward",
                "tone": "ok",
            }
        )
        copied = copy_fields(item, FORWARD_FIELDS)
        if not copied["ip"]:
            copied["ip"] = address
        forward_items.append(copied)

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
    presented = dns_card(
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
    if tone != "bad":
        presented["manage"] = True
        presented["counts"] = {
            "records": len(record_items),
            "reservations": len(reservation_items),
            "ranges": len(range_items),
            "forwards": len(forward_items),
            "leases": len(lease_items),
        }
        presented["sections"] = {
            "records": record_items,
            "reservations": reservation_items,
            "ranges": range_items,
            "forwards": forward_items,
            "leases": lease_items,
        }
    return presented


def opnsense_search(client: Client, url: str, paths: list[str], row_count: int = 200):
    last_error = "No response"
    for path in paths:
        payload, error = opnsense_get(client, url, [path])
        if error:
            last_error = error
            if error not in ("This firmware has no such path", "Missing permission for this read"):
                break
            continue
        body = payload if isinstance(payload, dict) else {}
        if grid_rows(body) and int(body.get("total") or len(grid_rows(body))) <= len(grid_rows(body)):
            return body, ""
        code, raw = client.call("POST", url + path, {"current": 1, "rowCount": row_count, "sort": {}, "searchPhrase": ""})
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
    hosts, _hosts_error = opnsense_search(client, url, ["/api/dnsmasq/settings/search_host", "/api/dnsmasq/settings/searchHost"], 1000)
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


def configured_opnsense() -> tuple[str, Client]:
    """The configured firewall only. Writes never target the HA peer."""
    with CONFIG_LOCK:
        stored = load_store().get("opnsense")
    block = stored if isinstance(stored, dict) else None

    def pick(name: str, env_name: str) -> str:
        if block is not None and name in block:
            return str(block.get(name) or "").strip()
        return env(env_name)

    url = base_url(pick("url", "OPNSENSE_URL"))
    key, secret = pick("key", "OPNSENSE_KEY"), pick("secret", "OPNSENSE_SECRET")
    if not url or not key or not secret:
        raise ValueError("OPNsense is not configured")
    token = base64.b64encode(f"{key}:{secret}".encode()).decode()
    return url, Client({"Authorization": f"Basic {token}"})


def dns_rejected(code: int, body) -> str:
    if code == 403:
        return "The key needs Services: Dnsmasq DNS/DHCP."
    if isinstance(body, dict):
        validations = body.get("validations")
        if isinstance(validations, dict):
            bits = []
            for key, value in validations.items():
                text = value.strip() if isinstance(value, str) else ""
                if text:
                    bits.append(f"{key}: {text}")
            if bits:
                return "; ".join(bits)[:300]
        if str(body.get("result") or body.get("status") or "") == "failed":
            return "OPNsense rejected the change"
    if code == 401:
        return "Login was refused"
    if code != 200:
        return f"HTTP {code}"
    return ""


def apply_dns(kind: str, action: str, uuid: str, fields: dict) -> dict:
    """One dnsmasq settings write, then reconfigure. Does not poll."""
    spec = DNS_WRITE.get(kind)
    if spec is None or action not in {"add", "set", "del"}:
        raise ValueError("Unknown change")
    if action != "add" and not UUID_RE.match(uuid or ""):
        raise ValueError("Unknown row")
    fields = fields if isinstance(fields, dict) else {}
    node = {key: plain_text(fields.get(key)) for key in spec["fields"]}
    if kind == "record":
        node["hwaddr"] = ""
    if kind == "reservation" and not node["hwaddr"]:
        raise ValueError("A reservation needs a MAC address")
    if kind == "reservation" and not node["ip"]:
        raise ValueError("A reservation needs an IP address")
    if kind == "record" and not (node["host"] or node["domain"]):
        raise ValueError("A record needs a hostname")
    if kind == "range" and not (node["start_addr"] and node["end_addr"]):
        raise ValueError("A range needs a start and an end")
    if kind == "forward" and not node["domain"]:
        raise ValueError("A forward needs a domain")
    url, client = configured_opnsense()
    if action == "del":
        path, sent = spec["del"] + uuid, None
    elif action == "set":
        path, sent = spec["set"] + uuid, {spec["node"]: node}
    else:
        path, sent = spec["add"], {spec["node"]: node}
    try:
        code, raw = client.call("POST", url + path, sent)
    except Exception as exc:
        raise ValueError(tidy_error(exc)) from exc
    body = json_body(raw)
    reason = dns_rejected(code, body)
    if reason:
        raise ValueError(reason)
    try:
        rcode, rraw = client.call("POST", url + "/api/dnsmasq/service/reconfigure", {})
    except Exception as exc:
        raise ValueError(tidy_error(exc)) from exc
    reload_reason = dns_rejected(rcode, json_body(rraw))
    if reload_reason:
        raise ValueError(reload_reason)
    wake_poller()
    saved = dict(node)
    saved["uuid"] = plain_text(body.get("uuid")) if isinstance(body, dict) else ""
    if not saved["uuid"]:
        saved["uuid"] = uuid
    if kind == "range":
        saved["label"] = plain_text(fields.get("label")) or saved.get("interface") or ""
    return saved


_PIHOLE = {"url": "", "sid": "", "hold": 0.0}
_PIHOLE_LOCK = threading.Lock()
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class PiholeError(ValueError):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


def _pihole_call(method: str, url: str, body: dict | None = None, headers: dict | None = None):
    try:
        return Client(headers).call(method, url, body)
    except Exception as exc:
        raise PiholeError(tidy_error(exc)) from exc


def _v6_login(url: str, password: str) -> str:
    if time.monotonic() < _PIHOLE["hold"]:
        raise PiholeError("HTTP 429", 429)
    code, raw = _pihole_call("POST", url + "/api/auth", {"password": password})
    print(f"hearth pihole login http={code}", flush=True)
    if code == 429:
        _PIHOLE["hold"] = time.monotonic() + 120  # Pi-hole has no free seats, so stop asking for two minutes
    body = json_body(raw)
    session = body.get("session") if isinstance(body, dict) else None
    sid = str(session.get("sid") or "") if isinstance(session, dict) else ""
    if code == 404:
        raise PiholeError("Not this API", 404)
    if code == 200 and sid and (not isinstance(session, dict) or session.get("valid") is not False):
        return sid
    if code in (401, 403):
        raise PiholeError("Pi-hole refused the app password", 401)
    if code == 200:
        raise PiholeError("Not this API", 404)
    raise PiholeError(http_hint(code) if code else "No response", code or 502)


def pihole_v6(url: str, password: str, method: str, path: str, body: dict | None = None):
    """One v6 call. Re-auths when the SID expires. Does not log the password or the SID."""
    with _PIHOLE_LOCK:
        sid = _PIHOLE["sid"] if _PIHOLE["url"] == url else ""
        if not sid:
            sid = _v6_login(url, password)
            _PIHOLE["url"] = url
            _PIHOLE["sid"] = sid
        code, raw = _pihole_call(method, url + path, body, {"X-FTL-SID": sid})
        if code == 401:
            print("hearth pihole session rejected, logging in again", flush=True)
            _PIHOLE["sid"] = ""
            sid = _v6_login(url, password)
            _PIHOLE["url"] = url
            _PIHOLE["sid"] = sid
            code, raw = _pihole_call(method, url + path, body, {"X-FTL-SID": sid})
            if code == 401:
                _PIHOLE["sid"] = ""
    if code == 401:
        raise PiholeError("Pi-hole refused the app password", 401)
    if code in (200, 201, 204):
        return json_body(raw) if raw else {}
    err = json_body(raw)
    message = ""
    if isinstance(err, dict) and isinstance(err.get("error"), dict):
        message = str(err["error"].get("message") or "").strip()
    if message and "sid" not in message.lower() and "password" not in message.lower() and code not in (401, 404):
        raise PiholeError(message[:180], 400)
    raise PiholeError(http_hint(code) if code else "No response", code or 502)


def pihole_v5(url: str, key: str, query: dict) -> dict:
    params = dict(query)
    params["auth"] = key
    code, raw = _pihole_call("GET", url + "/admin/api.php?" + urlencode(params))
    if code == 404:
        raise PiholeError("Not this API", 404)
    if code == 401:
        raise PiholeError("Pi-hole refused the API key", 401)
    body = json_body(raw)
    if code != 200:
        raise PiholeError(http_hint(code) if code else "No response", code or 502)
    if body == [] or (isinstance(body, dict) and str(body.get("error") or "").lower() in {"unauthorized", "not authorized"}):
        raise PiholeError("Pi-hole refused the API key", 401)
    if isinstance(body, list):
        return {"data": body}
    if not isinstance(body, dict):
        raise PiholeError("Not this API", 404)
    if body.get("success") is False:
        raise PiholeError(str(body.get("message") or "Pi-hole rejected the change")[:180])
    return body


def _v5_summary(body: dict) -> bool:
    return any(key in body for key in ("dns_queries_today", "ads_blocked_today", "ads_percentage_today"))


def _count(value) -> int | None:
    num = as_float(value)
    if num is None:
        return None
    return int(num)


def _percent(value, queries: int | None, blocked: int | None):
    num = as_float(value)
    if num is None and isinstance(queries, int) and isinstance(blocked, int):
        num = 0.0 if queries <= 0 else blocked * 100.0 / queries
    if num is None:
        return None
    return round(float(num), 1)


def _domain_names(body) -> list[str]:
    data = body.get("data") if isinstance(body, dict) else body
    if isinstance(body, dict) and isinstance(body.get("domains"), list):
        data = body["domains"]
    if not isinstance(data, list):
        return []
    names = []
    for item in data:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, dict):
            name = str(item.get("domain") or "").strip()
            kind = str(item.get("kind") or "exact").lower()
            if name and kind in {"", "exact"}:
                names.append(name)
    return names


def _looks_ip(text: str) -> bool:
    if ":" in text:
        return True
    parts = text.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def pihole_from_v6(summary, blocking, domains, hosts, hosts_ok: bool) -> dict:
    queries = summary.get("queries") if isinstance(summary, dict) else None
    if not isinstance(queries, dict):
        queries = {}
    total = _count(queries.get("total"))
    blocked = _count(queries.get("blocked"))
    block = None
    if isinstance(blocking, dict):
        word = blocking.get("blocking")
        if isinstance(word, bool):
            block = word
        else:
            text = str(word or "").lower()
            if text in {"enabled", "on", "true"}:
                block = True
            elif text in {"disabled", "off", "false"}:
                block = False
    allow, deny = [], []
    rows = domains.get("domains") if isinstance(domains, dict) else domains
    if isinstance(rows, list):
        for item in rows:
            if not isinstance(item, dict):
                continue
            name = str(item.get("domain") or "").strip()
            if not name or str(item.get("kind") or "exact").lower() not in {"", "exact"}:
                continue
            kind = str(item.get("type") or "").lower()
            if kind == "allow":
                allow.append(name)
            elif kind == "deny":
                deny.append(name)
    records = []
    if hosts_ok:
        lines = []
        if isinstance(hosts, dict):
            config = hosts.get("config") if isinstance(hosts.get("config"), dict) else {}
            dns = config.get("dns") if isinstance(config.get("dns"), dict) else {}
            if isinstance(dns.get("hosts"), list):
                lines = dns["hosts"]
            elif isinstance(hosts.get("hosts"), list):
                lines = hosts["hosts"]
        for line in lines:
            parts = str(line or "").split()
            if len(parts) >= 2:
                records.append({"ip": parts[0], "host": parts[1]})
    return {
        "api": "v6",
        "blocking": block,
        "queries": total,
        "blocked": blocked,
        "percent": _percent(queries.get("percent_blocked"), total, blocked),
        "allow": allow,
        "deny": deny,
        "records": records,
        "local_dns": hosts_ok,
        "error": "",
    }


def pihole_from_v5(summary, allow_body, deny_body, custom, custom_ok: bool) -> dict:
    summary = summary if isinstance(summary, dict) else {}
    total = _count(summary.get("dns_queries_today"))
    blocked = _count(summary.get("ads_blocked_today"))
    status = str(summary.get("status") or "").lower()
    blocking = True if status == "enabled" else False if status == "disabled" else None
    records = []
    if custom_ok:
        data = custom.get("data") if isinstance(custom, dict) else []
        if isinstance(data, list):
            for item in data:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    left, right = str(item[0]).strip(), str(item[1]).strip()
                    if _looks_ip(left):
                        records.append({"ip": left, "host": right})
                    elif left and right:
                        records.append({"host": left, "ip": right})
                elif isinstance(item, dict):
                    host = str(item.get("domain") or item.get("host") or "").strip()
                    ip = str(item.get("ip") or "").strip()
                    if host and ip:
                        records.append({"host": host, "ip": ip})
    return {
        "api": "v5",
        "blocking": blocking,
        "queries": total,
        "blocked": blocked,
        "percent": _percent(summary.get("ads_percentage_today"), total, blocked),
        "allow": _domain_names(allow_body),
        "deny": _domain_names(deny_body),
        "records": records,
        "local_dns": custom_ok,
        "error": "",
    }


def _pihole_card(info: dict, host: str) -> dict:
    """Presenter. An empty configured snapshot stays idle so the header is not Degraded."""
    info = info if isinstance(info, dict) else {}
    error = str(info.get("error") or "").strip()
    if error:
        low = error.lower()
        if "refused" in low:
            label = "Refused"
        elif "not this api" in low:
            label = "Not this API"
        else:
            label = "Unreachable"
        presented = card(
            kicker="DNS",
            product="Pi-hole",
            unit="queries",
            configured=True,
            ok=False,
            tone="bad",
            status_label=label,
            host=host,
            hint=error,
        )
    else:
        blocking = info.get("blocking") if isinstance(info.get("blocking"), bool) else None
        queries = info.get("queries") if isinstance(info.get("queries"), int) else None
        blocked = info.get("blocked") if isinstance(info.get("blocked"), int) else None
        percent = info.get("percent") if isinstance(info.get("percent"), (int, float)) and not isinstance(info.get("percent"), bool) else None
        allow = [item for item in info.get("allow") or [] if isinstance(item, str) and item.strip()]
        deny = [item for item in info.get("deny") or [] if isinstance(item, str) and item.strip()]
        records = []
        for item in info.get("records") or []:
            if isinstance(item, dict) and str(item.get("host") or "").strip() and str(item.get("ip") or "").strip():
                records.append({"host": str(item["host"]).strip(), "ip": str(item["ip"]).strip()})
        empty = blocking is None and queries is None and blocked is None and percent is None and not allow and not deny and not records
        if empty:
            presented = card(
                kicker="DNS",
                product="Pi-hole",
                unit="queries",
                configured=True,
                ok=True,
                tone="idle",
                status_label="Idle",
                headline="—",
                host=host,
            )
        else:
            if blocking is True:
                label = "On"
            elif blocking is False:
                label = "Off"
            else:
                label = "Online"
            def shown(value):
                return "—" if value is None else str(value)

            percent_text = "—" if percent is None else (f"{int(percent)}%" if float(percent).is_integer() else f"{percent}%")
            presented = card(
                kicker="DNS",
                product="Pi-hole",
                unit="queries",
                configured=True,
                ok=True,
                tone="ok",
                status_label=label,
                headline=shown(queries),
                host=host,
                stats=[
                    {"label": "Blocking", "value": "On" if blocking else "Off" if blocking is False else "—"},
                    {"label": "Queries", "value": shown(queries)},
                    {"label": "Blocked", "value": shown(blocked)},
                    {"label": "Percent", "value": percent_text},
                ],
            )
        presented["blocking"] = blocking
        presented["queries"] = queries
        presented["blocked"] = blocked
        presented["percent"] = percent
        presented["allow"] = allow
        presented["deny"] = deny
        presented["records"] = records
        presented["local_dns"] = bool(info.get("local_dns"))
        presented["api"] = str(info.get("api") or "")
        return presented
    presented["blocking"] = None
    presented["queries"] = None
    presented["blocked"] = None
    presented["percent"] = None
    presented["allow"] = []
    presented["deny"] = []
    presented["records"] = []
    presented["local_dns"] = False
    presented["api"] = ""
    return presented


def present_pihole(info: dict, host: str) -> dict:
    return _pihole_card(info, host)


def _v6_hosts(url: str, password: str):
    try:
        return pihole_v6(url, password, "GET", "/api/config/dns/hosts"), True
    except PiholeError as exc:
        if exc.code == 404:
            return {}, False
        raise


def read_pihole(url: str, password: str, api_key: str) -> dict:
    """Talk to whichever API answers. v6 auth failure with a key set falls through to v5."""
    v6_error = None
    if password:
        try:
            summary = pihole_v6(url, password, "GET", "/api/stats/summary")
        except PiholeError as exc:
            if exc.code not in (401, 404) or not api_key:
                if exc.code == 404:
                    raise PiholeError("Not this API", 404) from exc
                raise
            v6_error = PiholeError("Pi-hole refused the app password", 401) if exc.code == 401 else PiholeError("Not this API", 404)
        else:
            blocking = pihole_v6(url, password, "GET", "/api/dns/blocking")
            domains = pihole_v6(url, password, "GET", "/api/domains")
            hosts, hosts_ok = _v6_hosts(url, password)
            return pihole_from_v6(summary, blocking, domains, hosts, hosts_ok)
    if not api_key:
        if v6_error:
            raise v6_error
        raise PiholeError("Pi-hole is not configured")
    try:
        summary = pihole_v5(url, api_key, {"summaryRaw": "1"})
    except PiholeError as exc:
        if v6_error and v6_error.code == 401 and exc.code != 401:
            raise v6_error
        if exc.code == 404:
            raise PiholeError("Not this API", 404) from exc
        raise
    if not _v5_summary(summary):
        if v6_error and v6_error.code == 401:
            raise v6_error
        raise PiholeError("Not this API", 404)
    allow = pihole_v5(url, api_key, {"list": "white"})
    deny = pihole_v5(url, api_key, {"list": "black"})
    try:
        custom = pihole_v5(url, api_key, {"customdns": "1", "action": "get"})
        custom_ok = True
    except PiholeError as exc:
        if exc.code != 404:
            raise
        custom, custom_ok = {}, False
    return pihole_from_v5(summary, allow, deny, custom, custom_ok)


def _pihole_settings() -> tuple[str, str, str]:
    with CONFIG_LOCK:
        stored = load_store().get("pihole")
    block = stored if isinstance(stored, dict) else None

    def pick(name: str, env_name: str) -> str:
        if block is not None and name in block:
            return str(block.get(name) or "").strip()
        return env(env_name)

    url = base_url(pick("url", "PIHOLE_URL"))
    password = pick("password", "PIHOLE_PASSWORD")
    api_key = pick("api_key", "PIHOLE_API_KEY")
    if not url or not (password or api_key):
        raise PiholeError("Pi-hole is not configured")
    return url, password, api_key


def _use_v6(url: str, password: str, api_key: str) -> bool:
    if not password:
        if not api_key:
            raise PiholeError("Pi-hole is not configured")
        summary = pihole_v5(url, api_key, {"summaryRaw": "1"})
        if not _v5_summary(summary):
            raise PiholeError("Not this API", 404)
        return False
    try:
        pihole_v6(url, password, "GET", "/api/dns/blocking")
        return True
    except PiholeError as exc:
        if exc.code not in (401, 404) or not api_key:
            if exc.code == 404:
                raise PiholeError("Not this API", 404) from exc
            raise
        remembered = PiholeError("Pi-hole refused the app password", 401) if exc.code == 401 else PiholeError("Not this API", 404)
    try:
        summary = pihole_v5(url, api_key, {"summaryRaw": "1"})
    except PiholeError as exc:
        if remembered.code == 401 and exc.code != 401:
            raise remembered
        if exc.code == 404:
            raise PiholeError("Not this API", 404) from exc
        raise
    if not _v5_summary(summary):
        if remembered.code == 401:
            raise remembered
        raise PiholeError("Not this API", 404)
    return False


def _clean_domain(value) -> str:
    text = str(value or "").strip()
    if not text or not _DOMAIN_RE.match(text):
        raise PiholeError("A domain is required")
    return text


def _clean_ip(value) -> str:
    text = str(value or "").strip()
    if not text or any(ch.isspace() for ch in text) or "/" in text:
        raise PiholeError("A record needs an IP address")
    return text


def _v6_no_local(exc: PiholeError) -> None:
    if exc.code == 404:
        raise PiholeError("This Pi-hole has no local DNS API", 404) from exc
    raise exc


def apply_pihole(kind: str, payload: dict, remove: bool = False) -> dict:
    """One Pi-hole write, then wake the poller. Does not wait for the next snapshot."""
    payload = payload if isinstance(payload, dict) else {}
    url, password, api_key = _pihole_settings()
    v6 = _use_v6(url, password, api_key)
    if kind == "blocking":
        on = payload.get("blocking")
        if not isinstance(on, bool):
            raise PiholeError("Blocking must be on or off")
        if v6:
            pihole_v6(url, password, "POST", "/api/dns/blocking", {"blocking": on})
        else:
            pihole_v5(url, api_key, {"enable" if on else "disable": "1"})
        wake_poller()
        return {"blocking": on}
    if kind in {"allow", "deny"}:
        domain = _clean_domain(payload.get("domain"))
        if v6:
            path = "/api/domains/" + kind + "/exact"
            if remove:
                pihole_v6(url, password, "DELETE", path + "/" + quote(domain, safe=""))
            else:
                pihole_v6(url, password, "POST", path, {"domain": domain, "enabled": True, "groups": [0]})
        else:
            query = {"list": "white" if kind == "allow" else "black"}
            query["sub" if remove else "add"] = domain
            pihole_v5(url, api_key, query)
        wake_poller()
        return {"domain": domain, "type": kind}
    if kind == "record":
        host = _clean_domain(payload.get("host"))
        ip = _clean_ip(payload.get("ip"))
        previous_host = str(payload.get("previous_host") or "").strip()
        previous_ip = str(payload.get("previous_ip") or "").strip()
        if v6:
            try:
                if remove or (previous_host and previous_ip and (previous_host != host or previous_ip != ip)):
                    old_ip = ip if remove else previous_ip
                    old_host = host if remove else previous_host
                    try:
                        pihole_v6(url, password, "DELETE", "/api/config/dns/hosts/" + quote(old_ip + " " + old_host, safe=""))
                    except PiholeError as exc:
                        if exc.code != 404:
                            raise
                if not remove:
                    pihole_v6(url, password, "PUT", "/api/config/dns/hosts/" + quote(ip + " " + host, safe=""))
            except PiholeError as exc:
                _v6_no_local(exc)
        else:
            try:
                if remove or (previous_host and previous_ip and (previous_host != host or previous_ip != ip)):
                    pihole_v5(url, api_key, {
                        "customdns": "1",
                        "action": "delete",
                        "ip": ip if remove else previous_ip,
                        "domain": host if remove else previous_host,
                    })
                if not remove:
                    pihole_v5(url, api_key, {"customdns": "1", "action": "add", "ip": ip, "domain": host})
            except PiholeError as exc:
                if exc.code == 404:
                    raise PiholeError("This Pi-hole has no local DNS API", 404) from exc
                raise
        wake_poller()
        return {"host": host, "ip": ip}
    raise PiholeError("Unknown change", 404)


def collect_pihole() -> dict:
    url = base_url(field("pihole", "url", "PIHOLE_URL"))
    password = field("pihole", "password", "PIHOLE_PASSWORD")
    api_key = field("pihole", "api_key", "PIHOLE_API_KEY")
    hint = "Set PIHOLE_URL and PIHOLE_PASSWORD or PIHOLE_API_KEY."
    if not url or not (password or api_key):
        return idle_card("DNS", "Pi-hole", "queries", hint)
    host = host_of(url)
    try:
        info = read_pihole(url, password, api_key)
    except PiholeError as exc:
        return present_pihole({"error": str(exc)}, host)
    except Exception as exc:  # noqa: BLE001
        return down_card("DNS", "Pi-hole", "queries", host, tidy_error(exc))
    return present_pihole(info, host)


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


BLANK_PEERS = {"", "0.0.0.0", "::", "255.255.255.255"}


def address_text(value) -> str:
    if isinstance(value, (dict, list, bool)) or value is None:
        return ""
    text = str(value).strip()
    if "/" in text:
        text = text.split("/", 1)[0].strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")].strip()
    if text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0].strip()
    return text


def blank_peer(address: str) -> bool:
    return address.lower() in BLANK_PEERS


def secret_key(name: str) -> bool:
    low = name.lower()
    return low.endswith("key") or any(word in low for word in ("password", "passwd", "secret", "username", "user", "token"))


def named_addresses(payload, names: set[str]) -> dict[str, str]:
    found: dict[str, str] = {}

    def walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                low = str(key).lower()
                if secret_key(low):
                    continue
                if low in names and low not in found:
                    text = address_text(value)
                    if text:
                        found[low] = text
                if isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    return found


def carp_addresses(payloads: list) -> set[str]:
    found = set()
    for payload in payloads:
        for item in vip_records(payload):
            for key in ("address", "subnet", "vip"):
                text = address_text(item.get(key))
                if text:
                    found.add(text.lower())
    return found


def same_configured_host(address: str, configured_host: str, resolved: set[str] | None = None) -> bool:
    if address.lower() == configured_host.strip().lower():
        return True
    if not resolved:
        return False
    return address.lower() in {item.strip().lower() for item in resolved}


def peer_address(hasync, vip_payloads: list, configured_host: str, resolved: set[str] | None = None) -> str:
    """The other node's address. CARP VIPs are the shared address, so they are never the peer."""
    vips = carp_addresses(vip_payloads)
    named = named_addresses(hasync, {"synchronizetoip", "pfsyncpeerip"})
    candidates = []
    if named.get("synchronizetoip"):
        candidates.append(named["synchronizetoip"])
    if named.get("pfsyncpeerip"):
        candidates.append(named["pfsyncpeerip"])
    for payload in vip_payloads:
        extra = named_addresses(payload, {"pfsyncpeerip"})
        if extra.get("pfsyncpeerip"):
            candidates.append(extra["pfsyncpeerip"])
    seen = set()
    for raw in candidates:
        address = address_text(raw)
        key = address.lower()
        if not key or key in seen:
            continue
        seen.add(key)
        if blank_peer(address) or key in vips or same_configured_host(address, configured_host, resolved):
            continue
        return address
    return ""


def discover_peer(enabled: bool, hasync, vip_payloads: list, configured_host: str, resolved: set[str] | None = None) -> str:
    if not enabled:
        return ""
    return peer_address(hasync, vip_payloads, configured_host, resolved)


def configured_ips(host: str) -> set[str]:
    host = host.strip()
    if not host:
        return set()
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return set()
    return {str(item[4][0]).lower() for item in infos if item[4]}


def names_match(left: str, right: str) -> bool:
    a = str(left or "").strip().lower().rstrip(".")
    b = str(right or "").strip().lower().rstrip(".")
    return bool(a and b and a == b)


def show_discovered(peer: dict, primary_name: str) -> bool:
    if not str(peer.get("address") or "").strip():
        return False
    if peer.get("ok") and names_match(str(peer.get("name") or ""), primary_name):
        return False
    return True


def figure_value(presented: dict, label: str) -> str:
    value, _unit = figure_parts(presented, label)
    return value


def figure_parts(presented: dict, label: str) -> tuple[str, str]:
    for item in presented.get("figures") or []:
        if isinstance(item, dict) and item.get("label") == label:
            value = str(item.get("value") or "").strip()
            unit = str(item.get("unit") or "").strip()
            if value in {"", "—", "-", "–"}:
                return "", ""
            return value, unit
    return "", ""


def gateway_items(payload) -> list:
    if isinstance(payload, dict):
        items = payload.get("items")
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
        return []
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    return []


def gateway_face(items: list) -> tuple[str, str]:
    if not items:
        return "", ""
    up = sum(1 for item in items if gateway_tone(item) == "ok")
    return f"{up}/{len(items)}", "up"


def gateway_face_rows(rows: list) -> tuple[str, str]:
    real = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("name") or "").endswith(" more"):
            continue
        if row.get("tone") not in {"ok", "warn", "bad"}:
            continue
        real.append(row)
    if not real:
        return "", ""
    up = sum(1 for row in real if row.get("tone") == "ok")
    return f"{up}/{len(real)}", "up"


def shown_address(name: str, address: str) -> str:
    address = address.strip()
    if not address or names_match(address, name):
        return ""
    return address


def configured_node(presented: dict, role: str, role_tone: str, address: str = "") -> dict:
    details = presented.get("details") or []
    name = str(presented.get("host") or "")
    _load, load_unit = figure_parts(presented, "Load")
    _states, states_unit = figure_parts(presented, "States")
    rows = []
    for group in presented.get("groups") or []:
        if isinstance(group, dict) and group.get("title") == "Gateways":
            rows = group.get("rows") or []
            break
    gateways, gateways_unit = gateway_face_rows(rows)
    return {
        "kind": "configured",
        "label": "Configured firewall",
        "name": name,
        "address": shown_address(name, address),
        "version": details[0] if details else "",
        "role": role,
        "role_tone": role_tone or "ok",
        "gateways": gateways,
        "gateways_unit": gateways_unit,
        "cpu": figure_value(presented, "CPU"),
        "memory": figure_value(presented, "Memory"),
        "disk": figure_value(presented, "Disk"),
        "uptime": figure_value(presented, "Uptime"),
        "load": figure_value(presented, "Load"),
        "load_unit": load_unit,
        "states": figure_value(presented, "States"),
        "states_unit": states_unit,
        "ok": True,
        "tone": "ok",
        "hint": "",
    }


def peer_useful(info, resources, clock) -> bool:
    if isinstance(info, dict) and (info.get("name") or info.get("versions") or info.get("product_version")):
        return True
    if isinstance(resources, dict) and (resources.get("memory") or resources.get("cpu") or resources.get("uptime")):
        return True
    if isinstance(clock, dict) and (clock.get("uptime") or clock.get("loadavg")):
        return True
    return False


def peer_hint(errors: list[str]) -> str:
    for error in errors:
        if error and error != "This firmware has no such path":
            return error
    for error in errors:
        if error:
            return error
    return "No response"


def present_peer(
    address,
    info,
    resources,
    clock,
    ha_payloads,
    denied: bool,
    errors: list[str],
    cpu_sample: float | None,
    gateways=None,
    disk=None,
    states=None,
) -> dict:
    info = info if isinstance(info, dict) else {}
    resources = resources if isinstance(resources, dict) else {}
    clock = clock if isinstance(clock, dict) else {}
    items = gateway_items(gateways)
    useful = peer_useful(info, resources, clock) or bool(items) or disk_percent(resources, disk) is not None or state_count(states) is not None
    if not useful:
        return {
            "kind": "discovered",
            "label": "Discovered peer",
            "address": address,
            "name": address,
            "version": "",
            "role": "",
            "role_tone": "idle",
            "gateways": "",
            "gateways_unit": "",
            "cpu": "",
            "memory": "",
            "disk": "",
            "uptime": "",
            "load": "",
            "load_unit": "",
            "states": "",
            "states_unit": "",
            "ok": False,
            "tone": "warn",
            "hint": peer_hint(errors),
        }
    lines = version_lines(info)
    view = present_ha(ha_payloads, denied and not ha_payloads)
    role = ""
    role_tone = "idle"
    if view.get("enabled"):
        figure = view.get("figure") or {}
        role = str(figure.get("value") or "")
        if role == "Off":
            role = ""
        role_tone = str(figure.get("tone") or "ok")
    cpu = cpu_percent(resources, cpu_sample)
    mem = memory_percent(resources)
    disk_pct = disk_percent(resources, disk)
    load_value, load_unit = load_reading(resources, clock)
    counted = state_count(states)
    gw_value, gw_unit = gateway_face(items)
    return {
        "kind": "discovered",
        "label": "Discovered peer",
        "address": address,
        "name": str(info.get("name") or "").strip() or address,
        "version": lines[0] if lines else firewall_version(info),
        "role": role,
        "role_tone": role_tone if role else "idle",
        "gateways": gw_value,
        "gateways_unit": gw_unit,
        "cpu": f"{trim_num(cpu)}%" if cpu is not None else "",
        "memory": f"{trim_num(mem)}%" if mem is not None else "",
        "disk": f"{trim_num(disk_pct)}%" if disk_pct is not None else "",
        "uptime": uptime_text(resources, clock),
        "load": load_value,
        "load_unit": load_unit,
        "states": counted[0] if counted else "",
        "states_unit": counted[1] if counted else "",
        "ok": True,
        "tone": "ok",
        "hint": "",
    }


def with_peer_nodes(presented: dict, ha_view: dict, peer: dict | None = None, address: str = "") -> dict:
    figure = ha_view.get("figure") or {}
    role = str(figure.get("value") or "") if ha_view.get("enabled") else ""
    if role == "Off":
        role = ""
    nodes = [configured_node(presented, role, str(figure.get("tone") or "ok"), address)]
    if peer:
        nodes.append(peer)
    presented["nodes"] = nodes
    return presented


def peer_url(address: str) -> str:
    if ":" in address and not address.startswith("["):
        return "https://[" + address + "]"
    return "https://" + address


def collect_firewall_peer(address: str, token: str) -> dict:
    url = peer_url(address)
    paths = {
        "resources": ["/api/diagnostics/system/system_resources", "/api/diagnostics/system/systemResources"],
        "info": ["/api/diagnostics/system/system_information", "/api/diagnostics/system/systemInformation"],
        "clock": ["/api/diagnostics/system/system_time", "/api/diagnostics/system/systemTime"],
        "ha_vip": ["/api/diagnostics/interface/get_vip_status", "/api/diagnostics/interface/getVipStatus"],
        "ha_carp": ["/api/diagnostics/interface/get_carp_status", "/api/diagnostics/interface/getCarpStatus"],
        "gateways": ["/api/routes/gateway/status"],
        "disk": ["/api/diagnostics/system/system_disk", "/api/diagnostics/system/systemDisk"],
        "states": ["/api/diagnostics/firewall/pf_states", "/api/diagnostics/firewall/pfStates"],
    }
    try:
        with ThreadPoolExecutor(max_workers=len(paths) + 1) as pool:
            jobs = {name: pool.submit(fetch_opnsense, url, token, spec) for name, spec in paths.items()}
            cpu_job = pool.submit(read_cpu_used, url, token)
            got = {name: job.result() for name, job in jobs.items()}
            cpu_sample = cpu_job.result()
    except Exception as exc:  # noqa: BLE001 - a quiet peer must not blank the primary
        return present_peer(address, {}, {}, {}, [], False, [tidy_error(exc)], None)
    info, info_err = got["info"]
    resources, res_err = got["resources"]
    clock, clock_err = got["clock"]
    vip_payload, vip_err = got["ha_vip"]
    carp_payload, carp_err = got["ha_carp"]
    gateways, _gw_err = got["gateways"]
    disk, _disk_err = got["disk"]
    states, _states_err = got["states"]
    ha_payloads = []
    denied = False
    for payload, error in ((vip_payload, vip_err), (carp_payload, carp_err)):
        if error == "Missing permission for this read":
            denied = True
        elif not error:
            ha_payloads.append(payload)
    return present_peer(
        address,
        info,
        resources,
        clock,
        ha_payloads,
        denied and not ha_payloads,
        [info_err, res_err, clock_err],
        cpu_sample,
        gateways,
        disk,
        states,
    )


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
        "gateway_cfg": ["/api/routing/settings/search_gateway"],
        "ha_vip": ["/api/diagnostics/interface/get_vip_status", "/api/diagnostics/interface/getVipStatus"],
        "ha_carp": ["/api/diagnostics/interface/get_carp_status", "/api/diagnostics/interface/getCarpStatus"],
        "fwlog": ["/api/diagnostics/firewall/log"],
        "cs_status": ["/api/crowdsec/service/status"],
        "cs_tables": ["/api/firewall/alias/get_table_size", "/api/firewall/alias/getTableSize"],
        "cs_bouncers": ["/api/crowdsec/bouncers/search"],
        "cs_decisions": ["/api/crowdsec/decisions/search"],
        "cs_alerts": ["/api/crowdsec/alerts/search"],
        "hasync": ["/api/core/hasync/get", "/api/hasync/settings/get", "/api/core/hasync/settings"],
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
        gateway_cfg, _cfg_err = got["gateway_cfg"]
        gateway_rows = gateway_cfg.get("rows") if isinstance(gateway_cfg, dict) else None
        presented["charts"] = remember_firewall(
            cpu_percent(resources, cpu_used),
            memory_percent(resources),
            interfaces if interfaces else [],
            gateway_rows if isinstance(gateway_rows, list) else [],
        )
        notes = []
        if gw_err and not items:
            notes.append("Gateways: " + gw_err)
        if res_err and not resources:
            notes.append("System: " + res_err)
        presented["warning"] = " ".join(notes)
        presented["crowdsec"] = present_firewall_crowdsec(*(got[k][0] for k in ("cs_status", "cs_tables", "cs_bouncers", "cs_decisions", "cs_alerts")), host)
        vip_payload, vip_err = got["ha_vip"]
        carp_payload, carp_err = got["ha_carp"]
        ha_payloads = []
        denied = False
        for payload, error in ((vip_payload, vip_err), (carp_payload, carp_err)):
            if error == "Missing permission for this read":
                denied = True
            elif not error:
                ha_payloads.append(payload)
        ha_view = present_ha(ha_payloads, denied and not ha_payloads)
        attach_ha(presented, ha_view)
        hasync_payload, _hasync_err = got["hasync"]
        peer = None
        if ha_view.get("enabled"):
            address = discover_peer(True, hasync_payload, ha_payloads, host, configured_ips(host))
            if address:
                try:
                    found = collect_firewall_peer(address, token)
                except Exception as exc:  # noqa: BLE001
                    found = present_peer(address, {}, {}, {}, [], False, [tidy_error(exc)], None)
                if show_discovered(found, str(presented.get("host") or "")):
                    peer = found
        with_peer_nodes(presented, ha_view, peer, host)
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
    configured = []
    side_down = False
    for key, item in sources.items():
        if not isinstance(item, dict) or not item.get("configured"):
            continue
        # A down Pi-hole or CrowdSec is not a network outage, so it only warns and never reads "Degraded".
        if key in ("pihole", "crowdsec") and (item.get("tone") == "bad" or not item.get("ok")):
            side_down = True
            continue
        configured.append(item)
    if not configured:
        return {"label": "Needs a look", "tone": "warn"} if side_down else {"label": "Waiting on credentials", "tone": "idle"}
    firewall = sources.get("opnsense") if isinstance(sources.get("opnsense"), dict) else {}
    # Degraded is a gateway down, a loss or delay alarm, or a firewall that did not answer.
    if firewall.get("configured") and (firewall.get("tone") in ("bad", "warn") or not firewall.get("ok")):
        tone = "bad" if firewall.get("tone") == "bad" or not firewall.get("ok") else "warn"
        return {"label": "Degraded", "tone": tone}
    if any(item.get("tone") == "bad" or not item.get("ok") for item in configured):
        return {"label": "Needs a look", "tone": "bad"}
    if any(item.get("tone") == "warn" for item in configured):
        return {"label": "Degraded", "tone": "warn"}
    if side_down:
        return {"label": "Needs a look", "tone": "warn"}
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
    if app == "pihole":
        password, api_key = text_field(body, "password"), text_field(body, "api_key")
        if not password and not api_key:
            raise ValueError("Add an app password or an API key")
        return {"url": url, "password": password, "api_key": api_key}
    api_key, user, password = text_field(body, "api_key"), text_field(body, "user"), text_field(body, "password")
    if not api_key and not (user and password):
        raise ValueError("Add an API key, or a username and password")
    return {"url": url, "api_key": api_key, "user": user, "password": password}


def save_connection(app: str, body: dict) -> dict:
    cleaned = clean_connection(app, body)
    with CONFIG_LOCK:
        store = load_store()
        store[app] = cleaned
        write_store(store)
    wake_poller()
    return connection_public(app)


def delete_connection(app: str) -> dict:
    if app not in APPS:
        raise ValueError("Unknown app")
    with CONFIG_LOCK:
        store = load_store()
        store.pop(app, None)
        write_store(store)
    wake_poller()
    return connection_public(app)


def admin_payload() -> dict:
    return {
        "notice": "Anyone who can open this port can change these keys.",
        "connections": [connection_public(app) for app in APPS],
    }


PAGE_SOURCES = ("unifi", "opnsense", "dns", "unas", "pihole", "crowdsec")
HISTORY_BUCKETS = {
    "firewall": HISTORY,
    "switching": SWITCH_HISTORY,
    "wireless": WIFI_HISTORY,
    "experience": EXPERIENCE_HISTORY,
}


def database_url() -> str:
    return os.environ.get("DATABASE_URL", "").strip()


def connect():
    """One short-lived connection. The HTTP handler and the poller never share one."""
    import psycopg

    url = database_url()
    if not url:
        raise RuntimeError("DATABASE_URL is not set")
    return psycopg.connect(url, connect_timeout=CONNECT_TIMEOUT, options="-c statement_timeout=3000")


def ensure_schema(conn) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS snapshot (
            source TEXT PRIMARY KEY,
            body JSONB NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS history (
            id BIGSERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            sample JSONB NOT NULL,
            recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS history_name_id ON history (name, id)")


def empty_sources() -> dict:
    return {
        "unifi": idle_card("Network", "UniFi", "clients", "Set UNIFI_URL and either UNIFI_API_KEY or UNIFI_USER and UNIFI_PASSWORD."),
        "opnsense": idle_card("Firewall", "OPNsense", "ms", "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET. The key needs Dashboard and Gateways."),
        "dns": idle_card("DNS & DHCP", "Dnsmasq", "leases", "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET."),
        "unas": idle_card("Storage", "UNAS Pro", "% used", "Set UNAS_URL and UNAS_API_KEY, or UNAS_USER and UNAS_PASSWORD."),
        "pihole": idle_card("DNS", "Pi-hole", "queries", "Set PIHOLE_URL and PIHOLE_PASSWORD or PIHOLE_API_KEY."),
        "crowdsec": idle_card("Intrusion", "CrowdSec", "local bans", CROWDSEC_HINT),
    }


def database_error() -> dict:
    hint = "Database unavailable"
    sources = {
        "unifi": down_card("Network", "UniFi", "clients", "", hint),
        "opnsense": down_card("Firewall", "OPNsense", "ms", "", hint),
        "dns": down_card("DNS & DHCP", "Dnsmasq", "leases", "", hint),
        "unas": down_card("Storage", "UNAS Pro", "% used", "", hint),
        "pihole": down_card("DNS", "Pi-hole", "queries", "", hint),
        "crowdsec": down_card("Intrusion", "CrowdSec", "local bans", "", hint),
    }
    return {"updated": None, "summary": {"label": hint, "tone": "bad"}, "sources": sources}


def iso_stamp(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = str(value).strip()
    return text or None


def assemble_status(rows: list) -> dict:
    """Build the page payload from snapshot rows. No device calls."""
    found = {}
    stamps = []
    for row in rows:
        source, body, updated = row[0], row[1], row[2] if len(row) > 2 else None
        if isinstance(body, str):
            body = json.loads(body)
        if source == "peer" or source not in PAGE_SOURCES:
            continue
        if not isinstance(body, dict):
            continue
        found[source] = body
        stamp = iso_stamp(updated)
        if stamp:
            stamps.append(stamp)
    if not found:
        return {"updated": None, "summary": {"label": "Waiting on credentials", "tone": "idle"}, "sources": empty_sources()}
    sources = empty_sources()
    sources.update(found)
    summary = summarize(sources)
    return {"updated": max(stamps) if stamps else None, "summary": summary, "sources": sources}


def read_status() -> dict:
    """SELECT the latest snapshots. Does not poll and does not take the config lock."""
    try:
        with connect() as conn:
            rows = conn.execute("SELECT source, body, updated_at FROM snapshot").fetchall()
    except Exception:
        return database_error()
    return assemble_status(rows)


def discovered_peer(firewall: dict) -> dict:
    for node in firewall.get("nodes") or []:
        if isinstance(node, dict) and node.get("kind") == "discovered":
            return node
    return {}


def load_histories(conn) -> None:
    for name, bucket in HISTORY_BUCKETS.items():
        rows = conn.execute(
            "SELECT sample FROM history WHERE name = %s ORDER BY id DESC LIMIT %s",
            (name, HISTORY_LIMIT),
        ).fetchall()
        samples = []
        for row in reversed(rows):
            sample = row[0]
            if isinstance(sample, str):
                sample = json.loads(sample)
            if isinstance(sample, dict):
                samples.append(sample)
        bucket.clear()
        bucket.extend(samples[-HISTORY_LIMIT:])


def save_histories(conn) -> None:
    from psycopg.types.json import Jsonb

    for name, bucket in HISTORY_BUCKETS.items():
        conn.execute("DELETE FROM history WHERE name = %s", (name,))
        for sample in bucket[-HISTORY_LIMIT:]:
            conn.execute("INSERT INTO history (name, sample) VALUES (%s, %s)", (name, Jsonb(sample)))


def store_round(sources: dict, updated: datetime) -> None:
    from psycopg.types.json import Jsonb

    pihole = sources.get("pihole")
    if isinstance(pihole, dict) and pihole.get("configured") and pihole.get("ok"):
        pihole["taken"] = updated.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    peer = discovered_peer(sources.get("opnsense") or {})
    rows = [(name, sources[name]) for name in PAGE_SOURCES]
    rows.append(("peer", peer))
    with connect() as conn:
        with conn.transaction():
            for source, body in rows:
                conn.execute(
                    """
                    INSERT INTO snapshot (source, body, updated_at)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (source) DO UPDATE
                    SET body = EXCLUDED.body, updated_at = EXCLUDED.updated_at
                    """,
                    (source, Jsonb(body), updated),
                )
            save_histories(conn)


class CrowdsecError(ValueError):
    pass


CROWDSEC_LOCAL = {"crowdsec", "cscli"}
CROWDSEC_HINT = "Set CROWDSEC_URL and CROWDSEC_API_KEY (a bouncer key). Add CROWDSEC_MACHINE_ID and CROWDSEC_MACHINE_PASSWORD to read alerts per server."


def crowdsec_call(method: str, url: str, body: dict | None = None, headers: dict | None = None):
    try:
        return Client(headers).call(method, url, body)
    except Exception as exc:
        raise CrowdsecError(tidy_error(exc)) from exc


def crowdsec_decisions(url: str, key: str) -> list:
    code, raw = crowdsec_call("GET", url + "/v1/decisions", headers={"X-Api-Key": key})
    if code in (401, 403):
        raise CrowdsecError("CrowdSec refused the bouncer key")
    if code != 200:
        raise CrowdsecError(http_hint(code) if code else "No response")
    body = json_body(raw)
    return [item for item in body if isinstance(item, dict)] if isinstance(body, list) else []


def crowdsec_alerts(url: str, machine: str, password: str) -> list:
    code, raw = crowdsec_call("POST", url + "/v1/watchers/login", {"machine_id": machine, "password": password})
    if code in (401, 403):
        raise CrowdsecError("CrowdSec refused the machine login")
    if code != 200:
        raise CrowdsecError(http_hint(code) if code else "No response")
    token = (json_body(raw) or {}).get("token") if isinstance(json_body(raw), dict) else ""
    if not token:
        raise CrowdsecError("No token from CrowdSec")
    code, raw = crowdsec_call(
        "GET",
        url + "/v1/alerts?" + urlencode({"since": "24h", "limit": 200}),
        headers={"Authorization": "Bearer " + str(token)},
    )
    if code != 200:
        raise CrowdsecError(http_hint(code) if code else "No response")
    body = json_body(raw)
    return [item for item in body if isinstance(item, dict)] if isinstance(body, list) else []


def crowdsec_time(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def crowdsec_top(counter: dict, limit: int) -> list[dict]:
    ranked = sorted(counter.items(), key=lambda pair: (-pair[1], pair[0]))
    return [{"name": name, "count": count} for name, count in ranked[:limit]]


def present_crowdsec(decisions, alerts, notes: list[str], host: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    origins: dict[str, int] = {}
    local_rows = []
    local = community = 0
    if decisions is not None:
        for item in sorted(decisions, key=lambda d: d.get("id") if isinstance(d.get("id"), int) else 0, reverse=True):
            if item.get("simulated"):
                continue
            origin = str(item.get("origin") or "unknown")
            family = origin.split(":")[0]
            origins[family] = origins.get(family, 0) + 1
            if origin in CROWDSEC_LOCAL:
                local += 1
                if len(local_rows) < 30:
                    local_rows.append(
                        {
                            "value": str(item.get("value") or ""),
                            "scope": str(item.get("scope") or ""),
                            "type": str(item.get("type") or "ban"),
                            "origin": origin,
                            "scenario": str(item.get("scenario") or ""),
                            "duration": str(item.get("duration") or ""),
                        }
                    )
            else:
                community += 1

    alert_rows = []
    machines: dict[str, dict] = {}
    scenarios: dict[str, int] = {}
    countries: dict[str, int] = {}
    timeline = [0] * 24
    if alerts is not None:
        stamped = []
        for item in alerts:
            # "update : +15000/-0 IPs" is a blocklist download, not an attack
            if item.get("simulated") or str(item.get("scenario") or "").startswith("update :"):
                continue
            when = crowdsec_time(item.get("created_at") or item.get("start_at"))
            stamped.append((when, item))
        stamped.sort(key=lambda pair: pair[0] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        for when, item in stamped:
            source = item.get("source") if isinstance(item.get("source"), dict) else {}
            machine = str(item.get("machine_id") or "unknown")
            scenario = str(item.get("scenario") or "")
            country = str(source.get("cn") or "")
            slot = machines.setdefault(machine, {"name": machine, "alerts": 0, "last": ""})
            slot["alerts"] += 1
            if not slot["last"] and when:
                slot["last"] = when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if scenario:
                scenarios[scenario] = scenarios.get(scenario, 0) + 1
            if country:
                countries[country] = countries.get(country, 0) + 1
            if when:
                age = int((now - when).total_seconds() // 3600)
                if 0 <= age < 24:
                    timeline[23 - age] += 1
            decision_list = item.get("decisions") if isinstance(item.get("decisions"), list) else []
            first = decision_list[0] if decision_list and isinstance(decision_list[0], dict) else {}
            if len(alert_rows) < 40:
                alert_rows.append(
                    {
                        "time": when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if when else "",
                        "machine": machine,
                        "scenario": scenario,
                        "ip": str(source.get("ip") or source.get("value") or ""),
                        "country": country,
                        "as": str(source.get("as_name") or ""),
                        "events": item.get("events_count") if isinstance(item.get("events_count"), int) else None,
                        "action": str(first.get("type") or ""),
                    }
                )

    total_alerts = sum(slot["alerts"] for slot in machines.values())
    stats = []
    if decisions is not None:
        stats.append({"label": "Local bans", "value": str(local)})
        stats.append({"label": "Community", "value": str(community)})
    if alerts is not None:
        stats.append({"label": "Alerts 24h", "value": str(total_alerts)})
        stats.append({"label": "Servers", "value": str(len(machines))})
    presented = card(
        kicker="Intrusion",
        product="CrowdSec",
        unit="local bans" if decisions is not None else "alerts · 24h",
        configured=True,
        ok=True,
        tone="ok",
        status_label="Active",
        headline=str(local) if decisions is not None else str(total_alerts),
        host=host,
        warning=" ".join(notes),
        stats=stats,
    )
    presented["decisions"] = local_rows
    presented["decisions_known"] = decisions is not None
    presented["alerts_known"] = alerts is not None
    presented["counts"] = {"local": local, "community": community, "alerts": total_alerts, "machines": len(machines)}
    presented["origins"] = crowdsec_top(origins, 6)
    presented["alerts"] = alert_rows
    presented["machines"] = sorted(machines.values(), key=lambda m: (-m["alerts"], m["name"]))
    presented["scenarios"] = crowdsec_top(scenarios, 8)
    presented["countries"] = crowdsec_top(countries, 6)
    presented["timeline"] = timeline
    return presented


def present_firewall_crowdsec(status, tables, bouncers, decisions, alerts, host: str) -> dict | None:
    """CrowdSec as the OPNsense plugin reports it: pf table counters plus the plugin's own lists."""
    details = tables.get("details") if isinstance(tables, dict) and isinstance(tables.get("details"), dict) else {}
    families = []
    for label, name in (("IPv4", "crowdsec_blocklists"), ("IPv6", "crowdsec6_blocklists")):
        row = details.get(name)
        if not isinstance(row, dict):
            continue
        number = lambda key: int(as_float(row.get(key)) or 0)  # noqa: E731
        families.append({"name": label, "entries": number("count"), "packets": number("in_block_p") + number("out_block_p"),
                         "bytes": number("in_block_b") + number("out_block_b")})
    if not families:
        return None
    for row in families:
        row["bytes_text"] = human_bytes(row["bytes"])
    total = lambda key: sum(row[key] for row in families)  # noqa: E731
    count = lambda payload: int(payload["total"]) if isinstance(payload, dict) and isinstance(payload.get("total"), int) else None  # noqa: E731
    running = str(status.get("status") or "") if isinstance(status, dict) else ""
    agents = [{"name": str(b.get("name") or "bouncer"), "last": str(b.get("last_seen") or "")[:19] + "Z" if b.get("last_seen") else "",
               "valid": b.get("valid") is True, "version": str(b.get("version") or "").split("-")[0]} for b in grid_rows(bouncers)]
    stopped = bool(running) and running != "running"
    presented = card(
        kicker="Intrusion", product="CrowdSec", unit="packets blocked", configured=True, ok=True,
        tone="bad" if stopped else "ok", status_label="Stopped" if stopped else "Active",
        headline=f"{total('packets'):,}", host=host,
        stats=[{"label": "Blocklist", "value": f"{total('entries'):,}"}, {"label": "Data blocked", "value": human_bytes(total("bytes"))}],
    )
    presented["firewall"] = {"families": families, "entries": total("entries"), "packets": total("packets"), "bytes_text": human_bytes(total("bytes")),
                             "bans": count(decisions), "alerts": count(alerts), "bouncers": agents, "service": running}
    return presented


def crowdsec_servers() -> list[dict]:
    """Several Local APIs, listed under "crowdsec_servers" in the config file: name, url, api_key, user, password."""
    listed = SNAPSHOT.get("crowdsec_servers")
    return [item for item in listed if isinstance(item, dict) and item.get("url")] if isinstance(listed, list) else []


def combine_crowdsec(servers: list[dict]) -> dict:
    total = lambda key: sum((s.get("counts") or {}).get(key, 0) for s in servers)  # noqa: E731
    down = [s["name"] for s in servers if not s.get("ok")]
    partial = any(s.get("tone") == "warn" for s in servers)
    presented = card(
        kicker="Intrusion", product="CrowdSec", unit="alerts · 24h", configured=True, ok=True,
        tone="bad" if down else "warn" if partial else "ok",
        status_label=", ".join(down) + " unreachable" if down else "Partial" if partial else "Active",
        headline=str(total("alerts")), host=" · ".join(s["name"] for s in servers),
        stats=[{"label": "Local bans", "value": str(total("local"))}, {"label": "Servers", "value": f"{len(servers) - len(down)}/{len(servers)}"}],
    )
    presented["servers"] = servers
    return presented


def collect_crowdsec() -> dict:
    listed = crowdsec_servers()
    if listed:
        def one(item):
            text = lambda key: str(item.get(key) or "").strip()  # noqa: E731
            found = read_crowdsec(base_url(text("url")), text("api_key"), text("user"), text("password"))
            return dict(found, name=text("name") or found.get("host") or "server")
        with ThreadPoolExecutor(max_workers=len(listed)) as pool:
            return combine_crowdsec(list(pool.map(one, listed)))
    url = base_url(field("crowdsec", "url", "CROWDSEC_URL"))
    key = field("crowdsec", "api_key", "CROWDSEC_API_KEY")
    machine = field("crowdsec", "user", "CROWDSEC_MACHINE_ID")
    password = field("crowdsec", "password", "CROWDSEC_MACHINE_PASSWORD")
    return read_crowdsec(url, key, machine, password)


def read_crowdsec(url: str, key: str, machine: str, password: str) -> dict:
    if not url or not (key or (machine and password)):
        return idle_card("Intrusion", "CrowdSec", "local bans", CROWDSEC_HINT)
    host = host_of(url)
    decisions = None
    alerts = None
    errors: list[str] = []
    if key:
        try:
            decisions = crowdsec_decisions(url, key)
        except CrowdsecError as exc:
            errors.append("Decisions: " + str(exc))
        except Exception as exc:  # noqa: BLE001
            errors.append("Decisions: " + tidy_error(exc))
    if machine and password:
        try:
            alerts = crowdsec_alerts(url, machine, password)
        except CrowdsecError as exc:
            errors.append("Alerts: " + str(exc))
        except Exception as exc:  # noqa: BLE001
            errors.append("Alerts: " + tidy_error(exc))
    if decisions is None and alerts is None:
        return down_card("Intrusion", "CrowdSec", "local bans", host, " · ".join(errors) or "No answer")
    presented = present_crowdsec(decisions, alerts, errors, host)
    if errors:
        presented["tone"] = "warn"
        presented["status_label"] = "Partial"
    elif decisions is not None and alerts is None:
        presented["hint"] = "Add a machine ID and password to read alerts per server."
    return presented


def poll_devices() -> dict:
    """Talk to the consoles. Only the poller calls this."""
    global SNAPSHOT
    with CONFIG_LOCK:
        SNAPSHOT = load_store()
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = {
            "unifi": pool.submit(collect_unifi),
            "opnsense": pool.submit(collect_opnsense),
            "unas": pool.submit(collect_unas),
            "pihole": pool.submit(collect_pihole),
            "crowdsec": pool.submit(collect_crowdsec),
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
    # with no CrowdSec API set, show what the firewall's own CrowdSec plugin reports
    from_firewall = sources["opnsense"].pop("crowdsec", None)
    if from_firewall and sources["crowdsec"].get("servers"):
        sources["crowdsec"]["firewall_card"] = from_firewall
    elif from_firewall and not sources["crowdsec"].get("configured"):
        sources["crowdsec"] = from_firewall
    bits = []
    for name, source in sources.items():
        if not source.get("configured"):
            bits.append(f"{name}=idle")
        elif source.get("ok"):
            bits.append(f"{name}={source.get('tone')}")
        else:
            bits.append(f"{name}=down")
    print("hearth " + " ".join(bits), flush=True)
    return sources


def poll_once() -> None:
    sources = poll_devices()
    store_round(sources, datetime.now(timezone.utc))


def poll_loop() -> None:
    while True:
        try:
            with connect() as conn:
                ensure_schema(conn)
                load_histories(conn)
            break
        except Exception as exc:
            print("hearth database unavailable", exc.__class__.__name__, flush=True)
            WAKE.wait(POLL_SECONDS)
            WAKE.clear()
    while True:
        started = time.monotonic()
        try:
            poll_once()
        except Exception as exc:
            print("hearth poll failed", exc.__class__.__name__, flush=True)
        remaining = POLL_SECONDS - (time.monotonic() - started)
        WAKE.wait(remaining if remaining > 0 else 0)
        WAKE.clear()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/status":
            self._json(200, read_status())
            return
        if path == "/api/admin":
            self._json(200, admin_payload())
            return
        if path in SHELL_PATHS:
            self._send(200, "text/html; charset=utf-8", INDEX.read_bytes())
            return
        self._send(404, "text/plain; charset=utf-8", b"Not found")

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        if path.startswith("/api/wireless/"):
            self._wireless_request()
            return
        if path.startswith("/api/dns/"):
            self._dns_request("POST")
            return
        if path.startswith("/api/pihole/"):
            self._pihole_request("POST")
            return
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
        path = urlparse(self.path).path
        if path.startswith("/api/dns/"):
            self._dns_request("DELETE")
            return
        if path.startswith("/api/pihole/"):
            self._pihole_request("DELETE")
            return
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

    def _dns_request(self, method: str) -> None:
        parts = [part for part in urlparse(self.path).path.split("/") if part]
        if len(parts) < 3 or parts[0] != "api" or parts[1] != "dns" or parts[2] not in DNS_WRITE or len(parts) > 4:
            self._json(404, {"error": "Unknown change"})
            return
        kind = parts[2]
        uuid = parts[3] if len(parts) == 4 else ""
        fields = {}
        if method != "DELETE":
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > 65536:
                self._json(400, {"error": "Expected a small JSON body"})
                return
            if length:
                try:
                    loaded = json.loads(self.rfile.read(length).decode())
                except json.JSONDecodeError:
                    self._json(400, {"error": "Expected JSON"})
                    return
                if not isinstance(loaded, dict):
                    self._json(400, {"error": "Expected JSON"})
                    return
                fields = loaded
        action = "del" if method == "DELETE" else ("set" if uuid else "add")
        try:
            row = apply_dns(kind, action, uuid, fields)
        except ValueError as exc:
            message = str(exc) or "Could not save"
            code = 403 if message.startswith("The key needs Services") else 400
            self._json(code, {"error": message})
            return
        self._json(200, {"ok": True, "row": row})

    def _pihole_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > 65536:
            raise PiholeError("Expected a small JSON body")
        if not length:
            return {}
        try:
            loaded = json.loads(self.rfile.read(length).decode())
        except json.JSONDecodeError:
            raise PiholeError("Expected JSON")
        if not isinstance(loaded, dict):
            raise PiholeError("Expected JSON")
        return loaded

    def _pihole_request(self, method: str) -> None:
        parts = [unquote(part) for part in urlparse(self.path).path.split("/") if part]
        if len(parts) < 3 or parts[0] != "api" or parts[1] != "pihole":
            self._json(404, {"error": "Unknown change"})
            return
        kind = parts[2]
        try:
            payload = self._pihole_body() if method == "POST" else {}
            if kind in {"allow", "deny"} and method == "DELETE":
                if len(parts) < 4:
                    raise PiholeError("A domain is required")
                payload = {"domain": parts[3]}
            if kind == "record" and method == "DELETE":
                if len(parts) < 5:
                    raise PiholeError("A record needs a hostname and an IP")
                payload = {"ip": parts[3], "host": parts[4]}
            row = apply_pihole(kind, payload, remove=method == "DELETE")
        except PiholeError as exc:
            code = exc.code if exc.code in (400, 401, 404) else 400
            self._json(code, {"error": str(exc) or "Could not save"})
            return
        self._json(200, {"ok": True, "row": row})

    def _wireless_request(self) -> None:
        parts = [unquote(part) for part in urlparse(self.path).path.split("/") if part]
        if len(parts) != 4 or parts[0] != "api" or parts[1] != "wireless" or parts[2] != "ap":
            self._json(404, {"error": "Unknown access point"})
            return
        ap_id = parts[3].strip()
        if not ap_id or len(ap_id) > 80:
            self._json(400, {"error": "Unknown access point"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > 65536:
            self._json(400, {"error": "Expected a small JSON body"})
            return
        try:
            loaded = json.loads(self.rfile.read(length).decode()) if length else {}
        except json.JSONDecodeError:
            self._json(400, {"error": "Expected JSON"})
            return
        if not isinstance(loaded, dict) or loaded.get("confirm") is not True:
            self._json(400, {"error": "Confirm the restart"})
            return
        try:
            saved = restart_access_point(ap_id)
        except UnifiError as exc:
            code = exc.code if exc.code in (400, 401, 403, 404) else 400
            self._json(code, {"error": str(exc) or "Could not restart"})
            return
        self._json(200, saved)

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


def prepare_database() -> None:
    try:
        with connect() as conn:
            ensure_schema(conn)
    except Exception as exc:
        print("hearth database unavailable", exc.__class__.__name__, flush=True)


def pihole_logout() -> None:
    """Free our Pi-hole seat. v6 caps concurrent sessions and answers 429 once they are used up."""
    with _PIHOLE_LOCK:
        sid, url = _PIHOLE["sid"], _PIHOLE["url"]
        _PIHOLE["sid"] = ""
    if sid and url:
        try:
            _pihole_call("DELETE", url + "/api/auth", None, {"X-FTL-SID": sid})
        except Exception:  # noqa: BLE001 - shutting down anyway
            pass


def serve() -> None:
    import signal

    def stop(_signum, _frame):
        pihole_logout()
        os._exit(0)

    signal.signal(signal.SIGTERM, stop)
    prepare_database()
    threading.Thread(target=poll_loop, name="hearth-poll", daemon=True).start()
    port = 8080
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"hearth listening on {port}", flush=True)
    server.serve_forever()


def self_test() -> None:
    cs_now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    cs = present_crowdsec(
        [
            {"id": 3, "origin": "crowdsec", "scope": "Ip", "value": "203.0.113.9", "type": "ban", "scenario": "crowdsecurity/ssh-bf", "duration": "3h"},
            {"id": 2, "origin": "CAPI", "scope": "Ip", "value": "198.51.100.1", "type": "ban"},
            {"id": 1, "origin": "lists:firehol", "scope": "Ip", "value": "198.51.100.2", "type": "ban"},
            {"id": 4, "origin": "crowdsec", "value": "x", "simulated": True},
        ],
        [
            {"machine_id": "osiris", "scenario": "crowdsecurity/ssh-bf", "created_at": "2026-12-01T11:30:00Z", "source": {"ip": "203.0.113.9", "cn": "DE"}, "events_count": 6, "decisions": [{"type": "ban"}]},
            {"machine_id": "hetzner", "scenario": "crowdsecurity/http-probing", "created_at": "2026-12-01T09:10:00Z", "source": {"ip": "203.0.113.20", "cn": "DE"}},
        ],
        [],
        "csec.lan",
        cs_now,
    )
    assert cs["counts"] == {"local": 1, "community": 2, "alerts": 2, "machines": 2}
    assert cs["decisions"][0]["value"] == "203.0.113.9" and len(cs["decisions"]) == 1
    assert [m["name"] for m in cs["machines"]] == ["hetzner", "osiris"]
    assert {o["name"]: o["count"] for o in cs["origins"]} == {"crowdsec": 1, "CAPI": 1, "lists": 1}
    assert cs["timeline"][23] == 1 and cs["timeline"][21] == 1 and sum(cs["timeline"]) == 2
    assert cs["countries"] == [{"name": "DE", "count": 2}]
    assert cs["alerts"][0]["machine"] == "osiris"
    fw_cs = present_firewall_crowdsec({"status": "running"}, {"details": {"crowdsec_blocklists": {"count": 10, "in_block_p": 5, "in_block_b": 100}, "bogons": {"count": 1}}}, {}, {"total": 0}, {}, "fw")
    assert fw_cs["firewall"]["entries"] == 10 and fw_cs["headline"] == "5" and fw_cs["firewall"]["bans"] == 0 and fw_cs["firewall"]["alerts"] is None
    both = combine_crowdsec([{"name": "a", "ok": True, "tone": "ok", "counts": {"alerts": 3, "local": 1}}, {"name": "b", "ok": False, "tone": "bad"}])
    assert both["headline"] == "3" and both["tone"] == "bad" and both["status_label"] == "b unreachable"
    assert present_firewall_crowdsec({}, {"details": {}}, {}, {}, {}, "fw") is None
    assert present_crowdsec(None, [{"scenario": "update : +15000/-0 IPs"}], [], "csec.lan", cs_now)["headline"] == "0"
    assert present_crowdsec(None, [], [], "csec.lan", cs_now)["headline"] == "0"
    assert summarize({"opnsense": {"configured": True, "ok": True, "tone": "ok"}, "crowdsec": {"configured": True, "ok": False, "tone": "bad"}}) == {"label": "Needs a look", "tone": "warn"}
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
    assert unifi["wireless"]["tone"] == "bad"
    assert unifi["wireless"]["status"] == "Offline"
    assert unifi["wireless"]["online"] == 1
    assert unifi["wireless"]["aps"] == 2
    assert unifi["wireless"]["clients"] == 1
    assert unifi["wireless"]["client_rows"] == []
    assert unifi["wireless"]["show_signal"] is False
    assert unifi["wireless"]["rows"][0]["name"] == "Hall"
    assert unifi["wireless"]["rows"][0]["channel"] == ""
    assert unifi["wireless"]["rows"][0]["uplink"] == "No uplink"
    assert unifi["wireless"]["counters"] == []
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
    assert "No uplink" in split["groups"][0]["rows"][0]["meta"]
    assert split["switching"]["tone"] == "ok"
    assert split["switching"]["rows"][0]["strip"] == [True, False]
    assert split["groups"][1]["title"] == "Access points"
    assert "Loft" not in {row["name"] for row in split["groups"][0]["rows"]}
    wan_down = present_unifi(
        [{"subsystem": "wan", "status": "down"}],
        [{"name": "Rack", "mac": "aa", "type": "usw", "state": 1, "port_table": [{"up": True}], "num_sta": 1, "rx_bytes": 10, "tx_bytes": 4}],
        [],
        "udm.lan",
    )
    assert wan_down["tone"] == "ok"
    assert wan_down["status_label"] == "Online"
    assert wan_down["wan_status"] == "down"
    assert wan_down["switching"]["tone"] == "ok"
    assert wan_down["groups"][0]["rows"][0]["tone"] == "ok"
    assert wan_down["wireless"]["tone"] == "idle"
    assert wan_down["wireless"]["aps"] == 0
    living = {
        "name": "Living", "mac": "aa", "type": "usw", "model": "US8P150", "state": 1, "num_sta": 3,
        "uplink": {"port_idx": 4, "up": True, "speed": 1000, "mac": "aa"},
        "last_uplink": {"uplink_mac": "bb", "uplink_remote_port": 1, "port_idx": 8},
        "port_table": [{"port_idx": 1, "up": True}, {"port_idx": 4, "up": False}],
        "rx_bytes": 100, "tx_bytes": 40,
    }
    garage = {
        "name": "Garage", "mac": "bb", "type": "usw", "model": "USPM16P", "state": 1, "num_sta": 11,
        "uplink": {"uplink_mac": "aa", "uplink_remote_port": 8, "port_idx": 1, "speed": 1000, "up": True, "max_speed": 10000},
        "rx_bytes": 1000, "tx_bytes": 800,
    }
    office = {
        "name": "Office", "mac": "cc", "type": "usw", "model": "US8P150", "state": 1, "num_sta": 2,
        "uplink": {"uplink_mac": "bb", "uplink_remote_port": 15, "port_idx": 7, "speed": 2000},
        "port_table": [{"port_idx": 7, "up": True, "rx_bytes": 5, "tx_bytes": 9}],
        "rx_bytes": 10, "tx_bytes": 10,
    }
    conservatory = {
        "name": "Conservatory", "mac": "dd", "type": "usw", "model": "US8P60", "state": 1, "num_sta": 1,
        "uplink": {"uplink_mac": "aa", "uplink_remote_port": 6, "port_idx": 1},
        "rx_bytes": 8, "tx_bytes": 8,
    }
    shelf = {"name": "Shelf", "mac": "ee", "type": "usw", "model": "US8", "state": 0}
    tree = switching_graph([living, garage, office, conservatory, shelf, {"name": "Hall", "type": "uap", "state": 0}])
    parents = {edge["to"]: edge["from"] for edge in tree["edges"]}
    assert parents == {"bb": "aa", "cc": "bb", "dd": "aa"}
    fast = {"edges": [], "nodes": [], "attachments": [{"name": "NAS", "ip": "", "sw": "aa", "port": "17"}]}
    add_fast_links(fast, [{"type": "usw", "mac": "aa", "port_table": [{"port_idx": 17, "up": True, "speed": 10000}, {"port_idx": 1, "up": True, "speed": 1000}]}])
    assert fast["edges"] == [{"from": "aa", "to": "port:aa:17", "port": "17", "speed": 10000}] and fast["nodes"][0]["name"] == "NAS"
    assert "speed" not in next(edge for edge in tree["edges"] if edge["to"] == "dd")
    assert next(edge for edge in tree["edges"] if edge["to"] == "cc")["speed"] == 2000
    assert next(edge for edge in tree["edges"] if edge["to"] == "cc")["port"] == "15"
    assert next(edge for edge in tree["edges"] if edge["to"] == "bb")["speed"] == 1000
    living_node = next(node for node in tree["nodes"] if node["name"] == "Living")
    assert "upstream not listed" in living_node["uplink_note"]
    assert "port 4" in living_node["uplink_note"]
    assert "Garage" not in living_node["uplink_note"]
    assert next(node for node in tree["nodes"] if node["name"] == "Shelf")["uplink_note"] == "No uplink"
    assert tree["tone"] == "bad"
    assert tree["rows"][0]["name"] == "Shelf"
    assert tree["ports_up"] == 2
    assert tree["ports"] == 3
    assert tree["clients"] == 17
    assert all(node["kind"] == "switch" for node in tree["nodes"])
    barn = switching_graph([
        {"name": "Core", "mac": "aa", "type": "usw", "state": 1},
        {"name": "Barn", "mac": "ff", "type": "usw", "state": 1, "last_uplink": {"uplink_mac": "aa", "uplink_remote_port": 3, "port_idx": 2}},
    ])
    assert barn["edges"] == [{"from": "aa", "to": "ff", "port": "3", "via": "last_uplink"}]
    assert next(node for node in barn["nodes"] if node["name"] == "Barn")["uplink_note"] == "Last uplink port 2 → Core port 3"
    looped = switching_graph([
        {"name": "A", "mac": "aa", "type": "usw", "state": 1, "uplink": {"uplink_mac": "bb", "port_idx": 1}},
        {"name": "B", "mac": "bb", "type": "usw", "state": 1, "uplink": {"uplink_mac": "aa", "port_idx": 2}},
    ])
    assert looped["edges"] == []
    assert "uplink loop, not drawn" in next(node for node in looped["nodes"] if node["name"] == "A")["uplink_note"]
    gateway = switching_graph([
        {"name": "Gateway", "mac": "gw", "type": "udm", "model": "UDM-Pro", "state": 1},
        {"name": "Core", "mac": "sw", "type": "usw", "model": "USW-24", "state": 1, "num_sta": 2, "uplink": {"uplink_mac": "gw", "uplink_remote_port": 1, "port_idx": 24, "speed": 10000}, "port_table": [{"up": True}, {"up": True}], "rx_bytes": 5, "tx_bytes": 5},
    ])
    assert {node["name"] for node in gateway["nodes"]} == {"Gateway", "Core"}
    assert gateway["edges"][0]["from"] == "gw"
    assert gateway["edges"][0]["speed"] == 10000
    assert gateway["tone"] == "ok"
    assert all(row["name"] != "Gateway" for row in gateway["rows"])
    assert next(node for node in gateway["nodes"] if node["name"] == "Gateway")["kind"] == "gateway"
    bare = switching_graph([{"name": "Shelf", "mac": "ee", "type": "usw", "state": 1, "uplink": {"max_speed": 1000}}])
    assert bare["edges"] == []
    assert bare["nodes"][0]["uplink_note"] == "No uplink"
    quiet_rates = switch_throughput([{"t": 1.0, "switches": [{"id": "bb", "name": "Garage", "model": "USPM16P", "rx": 1000.0, "tx": 100.0}]}])
    assert quiet_rates["name"] == "Garage"
    assert quiet_rates["in"] == [None]
    assert quiet_rates["out"] == [None]
    assert quiet_rates["in_text"] == ""
    busy = switch_throughput([
        {"t": 0.0, "switches": [
            {"id": "aa", "name": "Living", "model": "US8P150", "rx": 0.0, "tx": 0.0},
            {"id": "bb", "name": "Garage", "model": "USPM16P", "rx": 0.0, "tx": 0.0},
        ]},
        {"t": 10.0, "switches": [
            {"id": "aa", "name": "Living", "model": "US8P150", "rx": 100.0, "tx": 100.0},
            {"id": "bb", "name": "Garage", "model": "USPM16P", "rx": 5000.0, "tx": 1000.0},
        ]},
    ])
    assert busy["name"] == "Garage"
    assert busy["device"] == "USPM16P"
    assert busy["in"] == [None, 500]
    assert busy["out"] == [None, 100]
    assert busy["in_text"] == "500 B/s"
    rewound_sw = switch_throughput([
        {"t": 0.0, "switches": [{"id": "bb", "name": "Garage", "model": "M", "rx": 1000.0, "tx": 100.0}]},
        {"t": 10.0, "switches": [{"id": "bb", "name": "Garage", "model": "M", "rx": 2000.0, "tx": 200.0}]},
        {"t": 20.0, "switches": [{"id": "bb", "name": "Garage", "model": "M", "rx": 50.0, "tx": 400.0}]},
    ])
    assert rewound_sw["in"][2] is None
    assert rewound_sw["out"][2] == 20
    assert switch_throughput([]) is None
    assert switch_throughput([{"t": 1.0, "switches": []}]) is None
    core = {"name": "Core", "mac": "sw", "type": "usw", "model": "USW-24", "state": 1}
    loft_ap = {
        "name": "Loft", "mac": "ap1", "type": "uap", "model": "U7-Pro", "state": 1, "num_sta": 3,
        "radio_table": [{"radio": "ng", "channel": 6}, {"radio": "na", "channel": "auto"}],
        "uplink": {"uplink_mac": "sw", "uplink_remote_port": 5, "port_idx": 1, "speed": 1000, "up": True},
        "rx_bytes": 100, "tx_bytes": 40,
    }
    hall_ap = {
        "name": "Hall", "mac": "ap2", "type": "uap", "model": "U6+", "state": 1, "num_sta": 1,
        "uplink": {"uplink_mac": "ap1", "port_idx": 2, "up": True},
    }
    barn_ap = {"name": "Barn", "mac": "ap3", "type": "uap", "model": "U6-Lite", "state": 1, "num_sta": 0}
    stations = [
        {"hostname": "phone", "is_wired": False, "ap_mac": "ap1", "radio": "na", "channel": 36, "signal": -54, "rssi": 40},
        {"is_wired": False, "ap_mac": "ap2", "signal": -70},
        {"hostname": "desktop", "is_wired": True, "signal": -20},
    ]
    placed = present_unifi([{"subsystem": "wan", "status": "down"}], [core, loft_ap, hall_ap, barn_ap], stations, "udm.lan")
    assert placed["tone"] == "ok"
    assert placed["status_label"] == "Online"
    assert placed["wan_status"] == "down"
    assert placed["switching"]["tone"] == "ok"
    assert placed["wireless"]["tone"] == "ok"
    assert placed["wireless"]["status"] == "Online"
    assert placed["wireless"]["status_unit"] == "every access point"
    assert placed["wireless"]["clients"] == 2
    assert placed["wireless"]["online"] == 3
    assert placed["wireless"]["aps"] == 3
    assert summarize({"unifi": placed})["label"] == "All quiet"
    parents = {edge["to"]: edge["from"] for edge in placed["wireless"]["edges"]}
    assert parents == {"ap1": "sw", "ap2": "ap1"}
    assert next(edge for edge in placed["wireless"]["edges"] if edge["to"] == "ap1")["speed"] == 1000
    assert "speed" not in next(edge for edge in placed["wireless"]["edges"] if edge["to"] == "ap2")
    loft_row = next(row for row in placed["wireless"]["rows"] if row["name"] == "Loft")
    assert loft_row["channel"] == "2.4 GHz ch 6 · 5 GHz ch auto"
    assert loft_row["uplink"] == "Uplink port 1 · 1000 Mb/s → Core port 5"
    assert loft_row["clients"] == "3 clients"
    assert next(row for row in placed["wireless"]["rows"] if row["name"] == "Hall")["uplink"] == "Uplink port 2 → Loft"
    mesh_port = present_unifi(
        [],
        [
            {"name": "Loft", "mac": "ap1", "type": "uap", "state": 1},
            {"name": "Hall", "mac": "ap2", "type": "uap", "state": 1, "uplink": {"uplink_mac": "ap1", "port_idx": -1, "up": True}},
        ],
        [],
        "udm.lan",
    )
    assert next(row for row in mesh_port["wireless"]["rows"] if row["name"] == "Hall")["uplink"] == "Uplink → Loft"
    assert next(row for row in placed["wireless"]["rows"] if row["name"] == "Barn")["channel"] == ""
    assert next(row for row in placed["wireless"]["rows"] if row["name"] == "Barn")["uplink"] == "No uplink"
    assert next(node for node in placed["wireless"]["nodes"] if node["name"] == "Barn")["note"] == "No uplink"
    assert next(node for node in placed["wireless"]["nodes"] if node["name"] == "Loft")["note"] == loft_row["channel"]
    assert {node["name"] for node in placed["wireless"]["nodes"] if node["kind"] == "switch"} == {"Core"}
    assert placed["wireless"]["client_rows"] == [{"name": "phone", "meta": "Loft · 5 GHz ch 36", "signal": "-54 dBm"}]
    assert placed["wireless"]["experience"] == {"excellent": 1, "good": 1, "fair": 0, "poor": 0}
    assert placed["wireless"]["client_total"] == 1
    assert placed["wireless"]["show_signal"] is True
    assert placed["wireless"]["counters"] == [{"id": "ap1", "name": "Loft", "model": "U7-Pro", "rx": 100.0, "tx": 40.0}]
    loft_detail = next(item for item in placed["wireless"]["details"] if item["name"] == "Loft")
    assert loft_detail["id"] == "ap1"
    assert loft_detail["model"] == "U7-Pro"
    assert loft_detail["mac"] == "ap1"
    assert "firmware" not in loft_detail and "ip" not in loft_detail and "cpu" not in loft_detail
    assert "memory" not in loft_detail and "uptime" not in loft_detail
    assert loft_detail["radios"] == [{"band": "2.4 GHz", "channel": "6"}, {"band": "5 GHz", "channel": "auto"}]
    assert loft_detail["uplink"] == "Uplink port 1 · 1000 Mb/s → Core port 5"
    assert loft_detail["clients"] == [{"hostname": "phone", "signal": "-54 dBm"}]
    hall_detail = next(item for item in placed["wireless"]["details"] if item["name"] == "Hall")
    assert hall_detail["uplink"] == "Uplink port 2 → Loft"
    assert hall_detail["clients"] == [{"signal": "-70 dBm"}]
    assert "hostname" not in hall_detail["clients"][0]
    barn_detail = next(item for item in placed["wireless"]["details"] if item["name"] == "Barn")
    assert "uplink" not in barn_detail and "radios" not in barn_detail
    assert barn_detail["clients"] == []
    assert next(item for item in mesh_port["wireless"]["details"] if item["name"] == "Hall")["uplink"] == "Meshed to Loft"
    paula = present_unifi(
        [],
        [
            {"name": "Office", "mac": "ap1", "type": "uap", "state": 1},
            {
                "name": "Paula",
                "mac": "pa",
                "type": "uap",
                "model": "UAL6",
                "version": "6.7.57",
                "ip": "10.0.0.8",
                "state": 1,
                "uptime": 90,
                "system-stats": {"cpu": "3.9", "mem": "34.0"},
                "radio_table": [{"radio": "na", "name": "rai0", "channel": "auto", "ht": 40, "tx_power_mode": "medium"}],
                "radio_table_stats": [{"radio": "na", "name": "rai0", "channel": 44, "tx_power": 14, "cu_total": 19, "num_sta": 4}],
                "uplink": {"type": "wireless", "uplink_mac": "ap1", "port_idx": -1, "speed": 400, "uplink_device_name": "Office"},
            },
        ],
        [{"hostname": "laptop", "is_wired": False, "ap_mac": "pa", "signal": -63}, {"is_wired": True, "ap_mac": "pa", "hostname": "desk"}],
        "udm.lan",
    )
    paula_detail = next(item for item in paula["wireless"]["details"] if item["name"] == "Paula")
    assert paula_detail["firmware"] == "6.7.57"
    assert paula_detail["ip"] == "10.0.0.8"
    assert paula_detail["uptime"] == "1m"
    assert paula_detail["cpu"] == "3.9%"
    assert paula_detail["memory"] == "34%"
    assert paula_detail["radios"] == [{"band": "5 GHz", "channel": "auto", "width": "40 MHz", "tx_power": "14 dBm", "utilization": "19%", "clients": 4}]
    assert paula_detail["uplink"] == "Meshed to Office · 400 Mb/s"
    assert paula_detail["clients"] == [{"hostname": "laptop", "signal": "-63 dBm"}]
    assert "temperature" not in json.dumps(paula_detail)
    assert unifi_refusal(401, {}) == "The API key was refused"
    assert unifi_refusal(403, {"message": "api.err.NoPermission"}) == "The key needs permission to change devices"
    assert unifi_refusal(400, {"message": "Invalid channel"}) == "Invalid channel"
    assert unifi_refusal(400, {"message": "bad api key abc"}) == "HTTP 400"
    named_only = present_unifi([], [loft_ap], [{"hostname": "phone", "is_wired": False, "ap_mac": "ap1", "radio": "ng", "channel": 6}], "udm.lan")
    assert named_only["wireless"]["show_signal"] is False
    assert named_only["wireless"]["client_rows"][0]["signal"] == ""
    rssi_only = present_unifi([], [loft_ap], [{"name": "tablet", "is_wired": False, "ap_mac": "ap1", "rssi": 41}], "udm.lan")
    assert rssi_only["wireless"]["client_rows"][0]["signal"] == "41"
    assert rssi_only["wireless"]["show_signal"] is True
    assert rssi_only["wireless"]["experience"] == {"excellent": 0, "good": 0, "fair": 0, "poor": 0}
    assert experience_counts(
        [
            {"is_wired": False, "signal": -60},
            {"is_wired": False, "signal": -61},
            {"is_wired": False, "signal": -75},
            {"is_wired": False, "signal": -76},
            {"is_wired": False, "signal": -85},
            {"is_wired": False, "signal": -86},
            {"is_wired": False, "signal": None},
            {"is_wired": False},
            {"is_wired": False, "rssi": 10},
            {"is_wired": False, "signal": 20},
            {"is_wired": True, "signal": -90},
        ]
    ) == {"excellent": 1, "good": 2, "fair": 2, "poor": 1}
    many = [{"hostname": f"client-{index:02d}", "is_wired": False} for index in range(CLIENT_CAP + 1)]
    capped = present_unifi([], [loft_ap], many, "udm.lan")
    assert capped["wireless"]["client_total"] == CLIENT_CAP + 1
    assert len(capped["wireless"]["client_rows"]) == CLIENT_CAP
    assert capped["wireless"]["clients"] == CLIENT_CAP + 1
    fallback = present_unifi(
        [],
        [{"name": "Loft", "mac": "ap1", "type": "uap", "state": 1}],
        [{"hostname": "phone", "is_wired": False, "ap_mac": "ap1", "rx_bytes": 30, "tx_bytes": 10}],
        "udm.lan",
    )
    assert fallback["wireless"]["counters"] == [{"id": "ap1", "name": "Loft", "model": "", "rx": 30.0, "tx": 10.0}]
    plain = present_unifi([], [{"name": "Loft", "type": "uap", "state": 1}], [], "udm.lan")
    assert plain["wireless"]["counters"] == []
    WIFI_HISTORY.clear()
    EXPERIENCE_HISTORY.clear()
    SWITCH_HISTORY.clear()
    quiet_rates = with_wireless_history(placed)
    assert "counters" not in quiet_rates["wireless"]
    assert quiet_rates["wireless"]["throughput"]["name"] == "Loft"
    assert quiet_rates["wireless"]["throughput"]["in"] == [None]
    assert quiet_rates["wireless"]["throughput"]["out"] == [None]
    assert quiet_rates["wireless"]["experience"]["excellent"] == [1]
    assert quiet_rates["wireless"]["experience"]["good"] == [1]
    assert quiet_rates["wireless"]["experience"]["fair"] == [0]
    assert quiet_rates["wireless"]["experience"]["poor"] == [0]
    assert len(quiet_rates["wireless"]["experience"]["excellent"]) == 1
    assert SWITCH_HISTORY == []
    WIFI_HISTORY.clear()
    assert with_wireless_history(plain)["wireless"]["throughput"] is None
    assert WIFI_HISTORY == []
    busy_ap = switch_throughput([
        {"t": 0.0, "aps": [
            {"id": "ap1", "name": "Loft", "model": "U7-Pro", "rx": 0.0, "tx": 0.0},
            {"id": "ap2", "name": "Hall", "model": "U6+", "rx": 0.0, "tx": 0.0},
        ]},
        {"t": 10.0, "aps": [
            {"id": "ap1", "name": "Loft", "model": "U7-Pro", "rx": 100.0, "tx": 50.0},
            {"id": "ap2", "name": "Hall", "model": "U6+", "rx": 5000.0, "tx": 1000.0},
        ]},
    ], "aps")
    assert busy_ap["name"] == "Hall"
    assert busy_ap["in"] == [None, 500]
    assert busy_ap["out"] == [None, 100]
    assert switch_throughput([{"t": 1.0, "aps": []}], "aps") is None
    summed = switch_throughput([
        {"t": 0.0, "switches": [{"id": "a", "name": "A", "rx": 0.0, "tx": 0.0}, {"id": "b", "name": "B", "rx": 0.0, "tx": 0.0}]},
        {"t": 10.0, "switches": [{"id": "a", "name": "A", "rx": 100.0, "tx": 50.0}, {"id": "b", "name": "B", "rx": 400.0, "tx": 50.0}]},
    ], total=True)
    assert summed["name"] == "All switches"
    assert summed["in"] == [None, 50]
    assert summed["out"] == [None, 10]
    assert len(summed["in"]) == 2
    lagged = switching_graph([
        {"name": "Core", "mac": "c0", "type": "usw", "state": 1, "port_table": [{"port_idx": 15, "aggregate_members": [15, 16]}]},
        {"name": "Edge", "mac": "e0", "type": "usw", "state": 1, "uplink": {"uplink_mac": "c0", "port_idx": 7, "uplink_remote_port": 15, "speed": 2000},
         "port_table": [{"port_idx": 7, "aggregate_members": [7, 8]}]},
    ])
    assert lagged["edges"][0]["lag"] == 2 and lagged["edges"][0]["members"] == [7, 8] and lagged["edges"][0]["far_members"] == [15, 16]
    port_only = switching_graph([{"name": "Mini", "mac": "mm", "type": "usw", "state": 1, "port_table": [{"up": True, "rx_bytes": 100, "tx_bytes": 40}, {"up": False, "rx_bytes": 5, "tx_bytes": 5}]}])
    assert port_only["counters"] == [{"id": "mm", "name": "Mini", "model": "", "rx": 105.0, "tx": 45.0}]
    hooked = present_unifi([], [{"name": "Mini", "mac": "mm", "type": "usw", "state": 1, "port_table": [{"port_idx": 2, "up": True, "name": "Port 2"}]}],
                           [{"hostname": "desk", "ip": "10.0.0.9", "mac": "ab:cd", "sw_mac": "mm", "sw_port": 2, "is_wired": True}], "u")
    assert hooked["switching"]["attachments"] == [{"name": "desk", "ip": "10.0.0.9", "mac": "ab:cd", "sw": "mm", "port": "2"}]
    info = port_info({"port_table": [
        {"port_idx": 2, "up": False, "name": "Port 2"},
        {"port_idx": 1, "up": True, "speed": 1000, "full_duplex": True, "poe_power": "4.20", "rx_bytes": 2048, "tx_bytes": 0, "name": "Desk"},
    ]})
    assert info[0] == {"idx": "1", "name": "Desk", "up": True, "speed": 1000, "duplex": "full", "poe": "4.2 W", "rx": "2.0 KB", "tx": "0 B"}
    assert info[1] == {"idx": "2", "up": False}
    assert client_extras({"name": "desk", "hostname": "desk-pc", "oui": "Apple", "vlan": 20, "uptime": 7200}) == {"host": "desk-pc", "vendor": "Apple", "vlan": "20", "up_for": "2h 0m"}
    SWITCH_HISTORY.clear()
    recorded = with_switch_history(wan_down)
    assert "counters" not in recorded["switching"]
    assert recorded["switching"]["throughput"]["name"] == "All switches"
    assert recorded["switching"]["throughput"]["in"] == [None]
    SWITCH_HISTORY.clear()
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
    assert running["manage"] is True
    assert host_kind({"host": "printer", "hwaddr": ""}) == "record"
    assert host_kind({"host": "phone", "hwaddr": "00:11:22:33:44:55"}) == "reservation"
    assert running["sections"]["records"][0]["host"] == "printer"
    assert running["sections"]["records"][0]["hwaddr"] == ""
    assert running["sections"]["reservations"] == []
    assert running["counts"]["records"] == 1
    assert off.get("manage") is not True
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
    sync_payload = {"hasync": {"synchronizetoip": "192.0.2.2", "pfsyncpeerip": "192.0.2.2", "username": "root", "password": "s3cret-value"}}
    vip_rows = [{"rows": [{"vhid": "1", "subnet": "192.0.2.22", "status": "MASTER"}]}]
    assert discover_peer(True, sync_payload, vip_rows, "fw-pri.example") == "192.0.2.2"
    assert "s3cret-value" not in discover_peer(True, sync_payload, vip_rows, "fw-pri.example")
    assert discover_peer(True, {"hasync": {"synchronizetoip": "192.0.2.22", "pfsyncpeerip": "192.0.2.2"}}, vip_rows, "fw-pri.example") == "192.0.2.2"
    assert discover_peer(False, sync_payload, vip_rows, "fw-pri.example") == ""
    assert discover_peer(True, {"hasync": {"synchronizetoip": "0.0.0.0", "pfsyncpeerip": ""}}, [], "fw-pri.example") == ""
    assert discover_peer(True, {"hasync": {"synchronizetoip": "10.0.0.5"}}, [], "10.0.0.5") == ""
    assert discover_peer(True, {"hasync": {"pfsyncpeerip": "10.1.1.2"}}, [], "10.0.0.1") == "10.1.1.2"
    assert discover_peer(True, {"hasync": {}}, [{"pfsyncpeerip": "10.1.1.2"}], "10.0.0.1") == "10.1.1.2"
    assert discover_peer(True, {"hasync": {"disablepreempt": "0"}}, [], "fw-pri.example") == ""
    assert discover_peer(True, sync_payload, [], "fw.example", {"192.0.2.2"}) == ""
    peer = present_peer(
        "192.0.2.2",
        {"name": "fw-sec.example", "versions": ["OPNsense 26.7.10-amd64"]},
        {"memory": {"used": 50, "total": 100}},
        {"uptime": "4 days, 12:00:00"},
        [{"rows": [{"vhid": "1", "subnet": "10.0.0.1", "status": "BACKUP"}]}],
        False,
        [],
        7.5,
    )
    assert peer["ok"] is True and peer["tone"] == "ok" and peer["role"] == "Backup"
    assert peer["cpu"] == "7.5%" and peer["memory"] == "50%" and peer["uptime"] == "4d 12h"
    assert peer["disk"] == "" and peer["states"] == "" and peer["gateways"] == ""
    assert peer["name"] == "fw-sec.example"
    rich = present_peer(
        "192.0.2.2",
        {"name": "fw-sec.example", "versions": ["OPNsense 26.7.10-amd64"]},
        {"memory": {"used": 55, "total": 100}},
        {"uptime": "4 days, 12:00:00", "loadavg": "0.96, 0.81, 0.75"},
        [{"rows": [{"vhid": "1", "subnet": "10.0.0.1", "status": "BACKUP"}]}],
        False,
        [],
        16,
        [{"name": "WAN", "status": "none"}, {"name": "WAN2", "status": "down"}],
        {"devices": [{"mountpoint": "/", "used_pct": 8}]},
        {"current": "900", "limit": "400000"},
    )
    assert rich["cpu"] == "16%" and rich["memory"] == "55%" and rich["disk"] == "8%"
    assert rich["gateways"] == "1/2" and rich["states"] == "900" and rich["load"] == "0.96"
    assert rich["cpu"] != "11%"
    assert "s3cret-value" not in json.dumps(peer)
    quiet_page = {
        "tone": "ok",
        "ok": True,
        "host": "fw-pri.example",
        "figures": [{"label": "CPU", "value": "11%"}, {"label": "Memory", "value": "33.7%"}, {"label": "Uptime", "value": "4d 11h"}],
        "details": ["OPNsense 26.7.10-amd64"],
    }
    missed = present_peer("192.0.2.2", {}, {}, {}, [], False, ["Timed out"], None)
    with_peer_nodes(quiet_page, {"enabled": True, "figure": {"value": "Master", "tone": "ok"}}, missed)
    assert quiet_page["tone"] == "ok" and quiet_page["ok"] is True
    assert quiet_page["nodes"][0]["label"] == "Configured firewall"
    assert quiet_page["nodes"][0]["role"] == "Master"
    assert quiet_page["nodes"][1]["tone"] == "warn" and quiet_page["nodes"][1]["hint"] == "Timed out"
    assert show_discovered(peer, "fw-pri.example") is True
    assert show_discovered(peer, "fw-sec.example") is False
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
    pri = configured_node(quiet_fw, "Master", "ok", "fw.example")
    assert pri["gateways"] == "1/1" and pri["cpu"] == "10%" and pri["disk"] == "3%"
    assert pri["uptime"] == "4d 4h" and pri["load"] == "0.59" and pri["states"] == "2106"
    assert pri["states_unit"] == "of 797400"
    assert pri["address"] == "fw.example"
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
    assert storage["bays"] == [{"slot": 1, "model": "WDC", "temp": "41°", "state": "Optimal", "tone": "ok"}]
    assert storage["ports"] == []
    wan_only = present_unifi(
        [{"subsystem": "wan", "status": "down"}],
        [{"name": "Rack", "type": "usw", "state": 1}, {"name": "Loft", "type": "uap", "state": 1}],
        [],
        "unifi.example",
    )
    assert wan_only["tone"] == "ok" and wan_only["ok"] is True
    assert wan_only["status_label"] != "WAN down"
    assert wan_only["wan_status"] == "down"
    assert summarize({"unifi": wan_only, "opnsense": quiet_fw, "dns": off, "unas": storage})["label"] == "All quiet"
    for health in ([], [{"subsystem": "wan"}], [{"subsystem": "wan", "status": "error"}]):
        ignored = present_unifi(health, [{"name": "Rack", "type": "usw", "state": 1}], [], "unifi.example")
        assert ignored["tone"] == "ok" and ignored["status_label"] != "WAN down"
        assert summarize({"unifi": ignored, "opnsense": quiet_fw})["label"] == "All quiet"
    offline_unifi = present_unifi(
        [{"subsystem": "wan", "status": "down"}],
        [{"name": "Rack", "type": "usw", "state": 0}],
        [],
        "unifi.example",
    )
    assert offline_unifi["status_label"] == "Device offline"
    assert summarize({"unifi": offline_unifi, "opnsense": quiet_fw})["label"] == "Degraded"
    assert summarize({"unifi": down_card("Network", "UniFi", "clients", "unifi.example", "Timed out"), "opnsense": quiet_fw})["label"] == "Needs a look"
    empty_pi = present_pihole({}, "pi.hole")
    assert empty_pi["configured"] is True and empty_pi["ok"] is True and empty_pi["tone"] == "idle"
    assert empty_pi["allow"] == [] and empty_pi["deny"] == [] and empty_pi["records"] == []
    assert summarize({"opnsense": quiet_fw, "pihole": empty_pi})["label"] == "All quiet"
    assert summarize({"opnsense": quiet_fw, "pihole": down_card("DNS", "Pi-hole", "queries", "pi.hole", "Timed out")})["label"] == "Needs a look"
    parsed = pihole_from_v6(
        {"queries": {"total": 10, "blocked": 2, "percent_blocked": 20}},
        {"blocking": "enabled"},
        {"domains": [
            {"domain": "ok.example", "type": "allow", "kind": "exact"},
            {"domain": "ads.example", "type": "deny", "kind": "exact"},
        ]},
        {"config": {"dns": {"hosts": ["192.168.1.9 nas.lan"]}}},
        True,
    )
    shown = present_pihole(parsed, "pi.hole")
    assert shown["tone"] == "ok"
    assert shown["queries"] == 10 and shown["blocked"] == 2 and shown["percent"] == 20.0
    assert shown["allow"] == ["ok.example"] and shown["deny"] == ["ads.example"]
    assert shown["records"] == [{"ip": "192.168.1.9", "host": "nas.lan"}]
    assert shown["local_dns"] is True and shown["api"] == "v6"
    no_hosts = pihole_from_v6(
        {"queries": {"total": 0, "blocked": 0, "percent_blocked": 0}},
        {"blocking": "disabled"},
        {"domains": []},
        {},
        False,
    )
    assert no_hosts["local_dns"] is False and no_hosts["allow"] == [] and no_hosts["records"] == []
    v5 = pihole_from_v5(
        {"dns_queries_today": "4", "ads_blocked_today": "1", "ads_percentage_today": "25", "status": "enabled"},
        {"data": ["a.example"]},
        {"data": []},
        {"data": [["h.lan", "192.0.2.8"]]},
        True,
    )
    assert v5["api"] == "v5" and v5["queries"] == 4 and v5["allow"] == ["a.example"] and v5["deny"] == []
    assert v5["records"] == [{"host": "h.lan", "ip": "192.0.2.8"}]
    assert str(PiholeError("Not this API", 404)) == "Not this API"
    try:
        clean_connection("pihole", {"url": "https://pi.hole"})
        raise AssertionError("pihole secret")
    except ValueError as exc:
        assert "password" in str(exc).lower() or "key" in str(exc).lower()
    linked = present_unas(
        {"pools": [], "disks": []},
        {
            "name": "nas",
            "model": "UNAS Pro",
            "networkInterfaces": [
                {"interface": "ethernet", "interfaceName": "enp0s1", "connected": False, "mac": "aa:bb:cc:dd:ee:ff", "address": "192.0.2.10"},
                {"interface": "sfp+", "interfaceName": "enp0s2", "connected": True, "linkSpeed": "10 GbE", "mac": "11:22:33:44:55:66", "address": "192.0.2.11"},
                {"interface": "other", "interfaceName": "mystery0", "connected": True},
            ],
        },
        None,
        None,
        "unas.lan",
    )
    assert linked["ports"] == [
        {"name": "enp0s1", "kind": "ethernet", "face": "rj45", "up": False},
        {"name": "enp0s2", "kind": "sfp+", "face": "sfp", "up": True},
        {"name": "mystery0", "kind": "other", "face": "", "up": True},
    ]
    linked_blob = json.dumps(linked["ports"])
    assert "192.0.2" not in linked_blob
    assert "aa:bb" not in linked_blob
    assert "11:22" not in linked_blob
    assert [port["up"] for port in face_ports({
        "networkInterfaces": [
            {"interface": "ethernet", "interfaceName": "enp0s1", "connected": True},
            {"interface": "sfp+", "interfaceName": "enp0s2", "connected": True},
        ]
    })] == [True, True]
    assert [port["up"] for port in face_ports({
        "networkInterfaces": [
            {"interface": "ethernet", "interfaceName": "enp0s1", "connected": False},
            {"interface": "sfp+", "interfaceName": "enp0s2", "connected": False},
        ]
    })] == [False, False]
    shifted = face_bays(
        [
            {"slotId": 0, "model": "A", "state": "optimal"},
            {"slotId": 2, "model": "B", "state": "degraded", "temperature": 44},
            {"slotId": 3, "model": "C", "state": "failed"},
            {"slotId": 4, "model": "D", "state": "empty"},
        ]
    )
    assert [bay["slot"] for bay in shifted] == [1, 3, 4]
    assert [bay["tone"] for bay in shifted] == ["ok", "warn", "bad"]
    kept = face_bays(
        [
            {"slotId": "1", "model": "A", "state": "optimal"},
            {"slotId": "8", "model": "D", "state": "optimal"},
            {"slotId": "6", "model": "B", "state": "faulted"},
        ]
    )
    assert [(bay["slot"], bay["tone"]) for bay in kept] == [(1, "ok"), (6, "bad")]
    blank = assemble_status([])
    assert blank["sources"]["unas"]["configured"] is False
    assert blank["summary"]["label"] == "Waiting on credentials"
    assert blank["updated"] is None
    stored = assemble_status(
        [
            ("unifi", idle_card("Network", "UniFi", "clients", "x"), "2026-11-29T19:00:00Z"),
            ("opnsense", {"configured": True, "ok": True, "tone": "ok", "nodes": [{"kind": "discovered", "name": "fw-sec.example"}]}, "2026-11-29T19:00:01Z"),
            ("dns", idle_card("DNS & DHCP", "Dnsmasq", "leases", "x"), "2026-11-29T19:00:00Z"),
            ("unas", idle_card("Storage", "UNAS Pro", "% used", "x"), "2026-11-29T19:00:00Z"),
            ("peer", {"kind": "discovered", "name": "fw-sec.example"}, "2026-11-29T19:00:01Z"),
        ]
    )
    assert "peer" not in stored["sources"]
    assert stored["sources"]["opnsense"]["nodes"][0]["name"] == "fw-sec.example"
    assert stored["updated"] == "2026-11-29T19:00:01Z"
    assert "s3cret" not in json.dumps(stored)
    asleep = WAKE.is_set()
    wake_poller()
    assert WAKE.is_set() is True
    WAKE.clear()
    assert WAKE.is_set() is asleep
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
    assert only_virt["wan"] == ""
    assert "VLAN" in only_virt["note"]
    busy_lan = {"id": "igc0", "name": "LAN", "device": "igc0", "ident": "lan", "physical": True, "rx": 1000.0, "tx": 1000.0}
    quiet_wan = {"id": "pppoe1", "name": "WAN", "device": "pppoe1", "ident": "wan", "physical": False, "rx": 10.0, "tx": 10.0}
    later_lan = dict(busy_lan, rx=busy_lan["rx"] + 5_000_000, tx=busy_lan["tx"] + 5_000_000)
    later_wan = dict(quiet_wan, rx=quiet_wan["rx"] + 100, tx=quiet_wan["tx"] + 40)
    wan_gateways = [{"name": "WAN_PPPOE", "interface": "wan", "ipprotocol": "inet", "defaultgw": True, "disabled": False}]
    picked = firewall_charts(
        [
            {"t": 1.0, "cpu": 1, "mem": 1, "ifaces": [dict(busy_lan), dict(quiet_wan)]},
            {"t": 11.0, "cpu": 1, "mem": 1, "ifaces": [later_lan, later_wan]},
        ],
        wan_gateways,
    )
    assert picked["throughput"]["name"] == "WAN"
    assert picked["throughput"]["id"] == "pppoe1"
    assert picked["wan"] == "pppoe1"
    assert picked["note"] == ""
    assert picked["throughput"]["in"][0] is None
    assert picked["throughput"]["in"][1] == 10
    assert {item["name"] for item in picked["interfaces"]} == {"LAN", "WAN"}
    assert [item["id"] for item in picked["interfaces"]] == ["pppoe1", "igc0"]
    by_name = firewall_charts(
        [
            {"t": 1.0, "cpu": 1, "mem": 1, "ifaces": [dict(busy_lan), dict(quiet_wan)]},
            {"t": 11.0, "cpu": 1, "mem": 1, "ifaces": [later_lan, later_wan]},
        ]
    )
    assert by_name["throughput"]["name"] == "WAN"
    assert gateway_wan_interface(
        [
            {"interface": "opt1", "ipprotocol": "inet6", "defaultgw": True},
            {"interface": "wan", "ipprotocol": "inet", "defaultgw": True, "disabled": False},
        ]
    ) == "wan"
    assert gateway_wan_interface([{"interface": "wan", "defaultgw": True, "disabled": True}, {"interface": "lan", "defaultgw": True}]) == "lan"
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
        saved_pi = save_connection("pihole", {"url": "https://pi.hole", "password": "app-secret-1234"})
        assert saved_pi["configured"] is True
        assert saved_pi["secret"] == "••••1234"
        assert "app-secret-1234" not in json.dumps(admin_payload())
        assert delete_connection("pihole")["configured"] is False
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
