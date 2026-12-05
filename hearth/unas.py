"""Hearth: unas."""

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
    Client,
    as_float,
    base_url,
    cap_rows,
    card,
    down_card,
    field,
    host_of,
    http_hint,
    human_bytes,
    idle_card,
    json_body,
    missing_card,
    tidy_error,
    trim_num,
)
from .unifi import (
    unifi_login,
)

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
