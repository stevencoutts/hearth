"""Hearth: opnsense."""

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
    norm_mac,
    Client,
    HISTORY,
    HISTORY_LIMIT,
    SSL_CTX,
    as_float,
    base_url,
    cap_rows,
    card,
    down_card,
    field,
    host_of,
    human_bytes,
    human_uptime,
    idle_card,
    json_body,
    missing_card,
    opnsense_get,
    tidy_error,
    trim_num,
)
from .dns import (
    flag_on,
    read_dns,
)
from .crowdsec import (
    present_firewall_crowdsec,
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


def interface_macs(payload) -> list[dict]:
    """Hardware addresses of the firewall's own interfaces, for finding the switch ports it is plugged into.
    CARP virtual MACs (00:00:5e:00:01:xx) move with the master, so they are left out."""
    found, seen = [], set()
    for item in payload if isinstance(payload, list) else []:
        if not isinstance(item, dict):
            continue
        mac = norm_mac(item.get("macaddr_hw") or item.get("macaddr"))
        if not mac or mac in seen or mac.startswith("00:00:5e:00:01") or mac == "00:00:00:00:00:00":
            continue
        seen.add(mac)
        desc = str(item.get("description") or "").strip()
        name = desc if desc and desc.lower() != "unassigned interface" else str(item.get("identifier") or item.get("device") or "").strip()
        found.append({"mac": mac, "name": name, "device": str(item.get("device") or "")})
    return found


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


def held_rates(points: list[tuple], hold: int = 6) -> list:
    """One rate per poll from counters that only refresh every few polls (UniFi switches and APs).

    A repeated value is "no news yet", not zero traffic. When the counter next moves, its delta is spread over the
    whole span since it last moved. Until then the last rate is held, and after `hold` polls without a move the
    link reads as idle. points is (time, counter or None) per poll; a None starts the series again.
    """
    out: list = [None] * len(points)
    anchor = None  # index where the counter last moved, or where the series began
    rate = None
    for i, (t, value) in enumerate(points):
        if value is None:
            anchor, rate = None, None
        elif anchor is None:
            anchor = i
        elif value != points[anchor][1]:
            rate = counter_rate(points[anchor][1], value, t - points[anchor][0])
            for j in range(anchor + 1, i + 1):
                out[j] = rate
            anchor = i
        else:
            out[i] = 0.0 if i - anchor > hold else rate
    return out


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


def throughput_series(history: list[dict], chosen: dict, hold: bool = False) -> tuple[list, list]:
    if hold:
        # counters that refresh every few polls: see held_rates
        rows = [next((item for item in sample.get("ifaces") or [] if item.get("id") == chosen["id"]), None) for sample in history]
        stamps = [sample["t"] for sample in history]
        return tuple([chart_num(v) for v in held_rates([(t, (row or {}).get(key)) for t, row in zip(stamps, rows)])] for key in ("rx", "tx"))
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


FAMILY_WINDOW = 300  # Insight keeps source-address totals in 5 minute buckets


def family_rates(rows, window: float):
    """IPv4 and IPv6 bytes per second from Insight source totals.

    Each flow is stored twice, once in each direction. Only the inbound row is counted, so a forwarded flow is not doubled.
    """
    if not isinstance(rows, list) or window <= 0:
        return None
    ipv4 = ipv6 = 0.0
    seen = False
    for row in rows:
        if not isinstance(row, dict) or str(row.get("direction") or "") != "in":
            continue
        addr = str(row.get("src_addr") or "").strip()
        total = as_float(row.get("total"))
        if not addr or total is None:
            continue
        seen = True
        if ":" in addr:
            ipv6 += total
        else:
            ipv4 += total
    if not seen:
        return None
    return chart_num(ipv4 / window), chart_num(ipv6 / window)


def read_family_rates(url: str, token: str):
    """Recent forwarded byte rates by address family. A failed read leaves the rest of the firewall poll alone."""
    now = int(time.time())
    path = (
        "/api/diagnostics/networkinsight/top/FlowSourceAddrTotals/"
        f"{now - FAMILY_WINDOW}/{now}/src_addr,direction/octets/10000"
    )
    rows, error = fetch_opnsense(url, token, [path])
    if error:
        if error == "Missing permission for this read":
            return None, "The key needs Diagnostics: Network Insight."
        return None, error
    rates = family_rates(rows, FAMILY_WINDOW)
    if rates is None:
        return None, "No NetFlow samples yet"
    return rates, ""


def firewall_charts(history: list[dict], gateways=None) -> dict:
    catalog = catalog_ifaces(history)
    chosen, note = pick_chart_iface(catalog, gateways)
    interfaces = [throughput_view(history, iface) for iface in catalog]
    wan_id = chosen["id"] if chosen and not note else ""
    interfaces.sort(key=lambda item: _iface_sort(item, wan_id))
    throughput = next((item for item in interfaces if chosen and item["id"] == chosen["id"]), None)
    ipv4 = [chart_num(sample.get("v4")) for sample in history]
    ipv6 = [chart_num(sample.get("v6")) for sample in history]
    return {
        "cpu": [chart_num(sample.get("cpu")) for sample in history],
        "memory": [chart_num(sample.get("mem")) for sample in history],
        "throughput": throughput,
        "interfaces": interfaces,
        "wan": wan_id,
        "note": note,
        "families": {
            "ipv4": ipv4,
            "ipv6": ipv6,
            "ipv4_text": rate_text(latest_number(ipv4)),
            "ipv6_text": rate_text(latest_number(ipv6)),
        },
    }


def remember_firewall(cpu, mem, payload, gateways=None, rates=None) -> dict:
    sample = {"t": time.time(), "cpu": cpu, "mem": mem, "ifaces": interface_counters(payload)}
    if rates:
        sample["v4"], sample["v6"] = rates
    push_sample(HISTORY, sample)
    return firewall_charts(HISTORY, gateways)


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
        "interfaces": ["/api/interfaces/overview/export"],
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
    peer = present_peer(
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
    peer["macs"] = interface_macs(got["interfaces"][0])
    return peer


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
        rates, family_note = read_family_rates(url, token)
        presented["charts"] = remember_firewall(
            cpu_percent(resources, cpu_used),
            memory_percent(resources),
            interfaces if interfaces else [],
            gateway_rows if isinstance(gateway_rows, list) else [],
            rates,
        )
        presented["charts"]["family_note"] = family_note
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
        presented["nodes"][0]["macs"] = interface_macs(interfaces)
        log_payload, log_err = got["fwlog"]
        attach_firewall_log(presented, present_firewall_log(log_payload, log_err))
        presented["dns"] = dns
        return presented
    except Exception as exc:  # noqa: BLE001
        return down_card("Firewall", "OPNsense", "ms", host, tidy_error(exc))
