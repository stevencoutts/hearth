"""Hearth: unifi."""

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

from .core import (
    APPS,
    CONFIG_LOCK,
    Client,
    EXPERIENCE_HISTORY,
    SWITCH_HISTORY,
    WIFI_HISTORY,
    as_float,
    base_url,
    cap_rows,
    card,
    connect,
    data_list,
    down_card,
    env,
    field,
    host_of,
    http_hint,
    human_bytes,
    human_uptime,
    idle_card,
    json_body,
    load_store,
    missing_card,
    tidy_error,
    trim_num,
    wake_poller,
)
from .opnsense import (
    choose_iface,
    counter_rate,
    latest_number,
    push_sample,
    rate_text,
    throughput_series,
)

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
            # the controller's own smoothed rates, bytes per second
            "rx_rate": as_float(entry.get("rx_bytes-r")) if entry.get("up") else None,
            "tx_rate": as_float(entry.get("tx_bytes-r")) if entry.get("up") else None,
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
            counters.append({"id": ident, "name": name, "model": model, "rx": rx, "tx": tx, "ports": port_counters(device)})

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


def port_counters(device: dict) -> dict:
    """Byte counters of every live port, {port: [rx, tx]}, for per-port rates between polls."""
    found = {}
    for entry in port_entries(device):
        idx = port_text(entry.get("port_idx"))
        rx, tx = as_float(entry.get("rx_bytes")), as_float(entry.get("tx_bytes"))
        if idx and entry.get("up") and (rx is not None or tx is not None):
            found[idx] = [rx, tx]
    return found


def port_series(history: list[dict], switch: str, port: str) -> tuple[list, list]:
    """Smoothed per-poll rates for one port. UniFi refreshes counters every few polls, so raw rates jump."""
    incoming, outgoing, prev, prev_t = [], [], None, None
    for sample in history:
        entry = next((item for item in sample.get("switches") or [] if item.get("id") == switch), None)
        pair = ((entry or {}).get("ports") or {}).get(port)
        if pair is None or prev is None:
            incoming.append(None)
            outgoing.append(None)
        else:
            dt = sample["t"] - prev_t
            incoming.append(counter_rate(prev[0], pair[0], dt))
            outgoing.append(counter_rate(prev[1], pair[1], dt))
        prev, prev_t = (pair, sample["t"]) if pair is not None else (None, None)

    def smooth(series):
        out = []
        for i in range(len(series)):
            win = [v for v in series[max(0, i - 2): i + 1] if v is not None]
            out.append(round(sum(win) / len(win)) if win else None)
        return out

    return smooth(incoming), smooth(outgoing)


def with_port_rates(graph: dict, history: list[dict]) -> None:
    """Give each live port its current rate and a short history for the hover card."""
    for node in graph.get("nodes") or []:
        if node.get("kind") != "switch":
            continue
        for info in node.get("port_info") or []:
            if not info.get("up") or not info.get("idx"):
                continue
            incoming, outgoing = port_series(history, node["id"], info["idx"])
            if any(v is not None for v in incoming + outgoing):
                info["series"] = {"in": incoming, "out": outgoing}
            rx = info.get("rx_rate") if info.get("rx_rate") is not None else latest_number(incoming)
            tx = info.get("tx_rate") if info.get("tx_rate") is not None else latest_number(outgoing)
            if rx is not None or tx is not None:
                info["rx_rate"], info["tx_rate"] = rx, tx
                info["rate"] = "↓ " + (rate_text(rx) or "–") + "  ↑ " + (rate_text(tx) or "–")
                speed = info.get("speed")
                if speed:
                    # busiest direction against the link speed (Mb/s), as a share for the grid
                    info["load"] = round(min(1.0, max(rx or 0, tx or 0) * 8 / (speed * 1_000_000)), 3)
            else:
                info.pop("rx_rate", None)
                info.pop("tx_rate", None)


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
    with_port_rates(cleaned, SWITCH_HISTORY)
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
