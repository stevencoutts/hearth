"""Hearth: crowdsec."""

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
    SNAPSHOT,
    as_float,
    base_url,
    card,
    down_card,
    field,
    host_of,
    http_hint,
    human_bytes,
    idle_card,
    json_body,
    tidy_error,
)
from .dns import (
    grid_rows,
)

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
