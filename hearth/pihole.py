"""Hearth: pihole."""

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
    as_float,
    base_url,
    card,
    down_card,
    env,
    field,
    host_of,
    http_hint,
    idle_card,
    json_body,
    load_store,
    tidy_error,
    wake_poller,
)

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
