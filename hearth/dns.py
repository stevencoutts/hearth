"""Hearth: dns."""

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
    CONFIG_LOCK,
    Client,
    base_url,
    cap_rows,
    card,
    env,
    json_body,
    load_store,
    opnsense_get,
    tidy_error,
    wake_poller,
)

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
