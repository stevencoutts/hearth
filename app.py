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
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

from hearth.core import *  # noqa: F401,F403,E402
from hearth import alerts, auth  # noqa: E402
from hearth.dns import *  # noqa: F401,F403,E402
from hearth.crowdsec import *  # noqa: F401,F403,E402
from hearth.opnsense import *  # noqa: F401,F403,E402
from hearth.unifi import *  # noqa: F401,F403,E402
from hearth.unas import *  # noqa: F401,F403,E402
from hearth.pihole import *  # noqa: F401,F403,E402
from hearth.vpn import *  # noqa: F401,F403,E402
from hearth.pihole import _PIHOLE, _PIHOLE_LOCK, _pihole_call  # noqa: E402

INDEX = Path(__file__).with_name("index.html")
STATIC_DIR = Path(__file__).with_name("static")
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8"}


def summarize(sources: dict) -> dict:
    configured = []
    side_down = False
    for key, item in sources.items():
        if not isinstance(item, dict) or not item.get("configured"):
            continue
        # A down Pi-hole or CrowdSec is not a network outage, so it only warns and never reads "Degraded".
        if key in ("pihole", "crowdsec", "vpn") and (item.get("tone") == "bad" or not item.get("ok")):
            side_down = True
            continue
        if key == "vpn" and item.get("tone") == "warn":  # one of several VPN containers has no reading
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
        "notice": "Signed in. Changes need the admin password." if auth.required() else "No admin password set. Anyone who can open this port can change these keys.",
        "login_required": auth.required(),
        "alerts": {"targets": alerts.targets(), "level": "warn" if alerts.threshold() == 1 else "bad", "confirm": alerts.confirm_polls(), "link_percent": round(alerts.link_watch()[0] * 100), "link_minutes": alerts.link_watch()[1] * POLL_SECONDS // 60},
        "connections": [connection_public(app) for app in APPS],
    }


PAGE_SOURCES = ("unifi", "opnsense", "dns", "unas", "pihole", "crowdsec", "vpn")
HISTORY_BUCKETS = {
    "firewall": HISTORY,
    "switching": SWITCH_HISTORY,
    "wireless": WIFI_HISTORY,
    "experience": EXPERIENCE_HISTORY,
    "vpn": VPN_HISTORY,
}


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
    # t = the sample's own timestamp, tier = resolution (0 raw 15s; later steps add rolled-up tiers)
    conn.execute("ALTER TABLE history ADD COLUMN IF NOT EXISTS t DOUBLE PRECISION")
    conn.execute("ALTER TABLE history ADD COLUMN IF NOT EXISTS tier SMALLINT NOT NULL DEFAULT 0")
    conn.execute("UPDATE history SET t = (sample->>'t')::float WHERE t IS NULL AND sample ? 't'")
    conn.execute("CREATE INDEX IF NOT EXISTS history_name_tier_t ON history (name, tier, t)")


def empty_sources() -> dict:
    return {
        "unifi": idle_card("Network", "UniFi", "clients", "Set UNIFI_URL and either UNIFI_API_KEY or UNIFI_USER and UNIFI_PASSWORD."),
        "opnsense": idle_card("Firewall", "OPNsense", "ms", "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET. The key needs Dashboard and Gateways."),
        "dns": idle_card("DNS & DHCP", "Dnsmasq", "leases", "Set OPNSENSE_URL, OPNSENSE_KEY, and OPNSENSE_SECRET."),
        "unas": idle_card("Storage", "UNAS Pro", "% used", "Set UNAS_URL and UNAS_API_KEY, or UNAS_USER and UNAS_PASSWORD."),
        "pihole": idle_card("DNS", "Pi-hole", "queries", "Set PIHOLE_URL and PIHOLE_PASSWORD or PIHOLE_API_KEY."),
        "crowdsec": idle_card("Intrusion", "CrowdSec", "local bans", CROWDSEC_HINT),
        "vpn": idle_card("VPN", "VPN throughput", "B/s", VPN_HINT),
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
            "SELECT sample FROM history WHERE name = %s AND tier = 0 ORDER BY id DESC LIMIT %s",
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


RAW_KEEP_SECONDS = 3600  # ponytail: raw 15s rows kept for an hour; rollup tiers (step 2) hold the longer ranges


def save_histories(conn) -> None:
    """Append samples not yet stored (newer than the last stored t), then drop raw rows past the keep window."""
    from psycopg.types.json import Jsonb

    for name, bucket in HISTORY_BUCKETS.items():
        newest = conn.execute("SELECT max(t) FROM history WHERE name = %s AND tier = 0", (name,)).fetchone()[0]
        for sample in bucket[-HISTORY_LIMIT:]:
            t = sample.get("t")
            if isinstance(t, (int, float)) and (newest is None or t > newest):
                conn.execute("INSERT INTO history (name, sample, t) VALUES (%s, %s, %s)", (name, Jsonb(sample), t))
        conn.execute("DELETE FROM history WHERE name = %s AND tier = 0 AND t < %s", (name, time.time() - RAW_KEEP_SECONDS))


# (tier, bucket seconds, keep seconds, source tier): 1-minute rows for 48h, 15-minute rows for 30d
ROLLUPS = [(1, 60, 48 * 3600, 0), (2, 900, 30 * 86400, 1)]
# values that are levels, not running totals: averaged per bucket (peak kept as <key>_max). Everything else is a counter.
GAUGES = {"firewall": ("cpu", "mem", "v4", "v6"), "experience": ("excellent", "good", "fair", "poor")}


def roll_samples(name: str, samples: list[dict], size: int) -> list[dict]:
    """Collapse time-ordered samples into one per size-second bucket.

    Counters keep the bucket's last sample, so rates over a bucket still come out of counter_rate.
    Gauges become the bucket's average, with the peak beside it.
    """
    buckets: dict[int, list[dict]] = {}
    for sample in samples:
        buckets.setdefault(int(sample["t"] // size), []).append(sample)
    rolled = []
    for _, group in sorted(buckets.items()):
        merged = dict(group[-1])
        for key in GAUGES.get(name, ()):
            vals = [x[key] for x in group if isinstance(x.get(key), (int, float))]
            if vals:
                merged[key] = round(sum(vals) / len(vals), 2)
                merged[key + "_max"] = max(x.get(key + "_max", x[key]) for x in group if isinstance(x.get(key), (int, float)))
        rolled.append(merged)
    return rolled


def rollup(conn, now: float | None = None) -> None:
    """Turn each closed bucket of the finer tier into one row of the next, then expire old rows."""
    from psycopg.types.json import Jsonb

    now = time.time() if now is None else now
    for name in HISTORY_BUCKETS:
        for tier, size, keep, source in ROLLUPS:
            done = conn.execute("SELECT max(t) FROM history WHERE name = %s AND tier = %s", (name, tier)).fetchone()[0]
            start = (int(done // size) + 1) * size if done is not None else 0
            rows = conn.execute(
                "SELECT sample FROM history WHERE name = %s AND tier = %s AND t >= %s AND t < %s ORDER BY t",
                (name, source, start, int(now // size) * size),
            ).fetchall()
            samples = [json.loads(r[0]) if isinstance(r[0], str) else r[0] for r in rows]
            for sample in roll_samples(name, [x for x in samples if isinstance(x, dict) and "t" in x], size):
                conn.execute("INSERT INTO history (name, sample, t, tier) VALUES (%s, %s, %s, %s)", (name, Jsonb(sample), sample["t"], tier))
            conn.execute("DELETE FROM history WHERE name = %s AND tier = %s AND t < %s", (name, tier, now - keep))


# range -> (tier to read, seconds back). 1h reads the raw 15s rows, 24h the 1-minute rows, 7d the 15-minute rows.
HISTORY_RANGES = {"1h": (0, 3600), "24h": (1, 86400), "7d": (2, 7 * 86400)}


def shape_history(name: str, samples: list[dict]) -> dict:
    """Run stored samples through the same series code the live window uses."""
    out = {"t": [x["t"] for x in samples]}
    if name == "firewall":
        charts = firewall_charts(samples)
        out.update(cpu=charts["cpu"], memory=charts["memory"], interfaces=charts["interfaces"], families=charts["families"])
        out["cpu_max"] = [chart_num(x.get("cpu_max", x.get("cpu"))) for x in samples]
        out["memory_max"] = [chart_num(x.get("mem_max", x.get("mem"))) for x in samples]
    elif name == "switching":
        out["throughput"] = switch_throughput(samples, total=True)
        ports: dict = {}
        for node in (samples[-1].get("switches") or []) if samples else []:
            for port in node.get("ports") or {}:
                incoming, outgoing = port_series(samples, node["id"], port)
                if any(v is not None for v in incoming + outgoing):
                    ports.setdefault(node["id"], {})[port] = {"in": incoming, "out": outgoing}
        out["ports"] = ports
    elif name == "wireless":
        out["throughput"] = switch_throughput(samples, "aps", total=True)
    elif name == "vpn":
        out["interfaces"] = vpn_charts(samples)
    else:
        out.update(experience_series(samples))
    return out


def read_history(name: str, span: str) -> dict:
    tier, window = HISTORY_RANGES[span]
    with connect() as conn:
        rows = conn.execute(
            "SELECT sample FROM history WHERE name = %s AND tier = %s AND t >= %s ORDER BY t",
            (name, tier, time.time() - window),
        ).fetchall()
    samples = [json.loads(r[0]) if isinstance(r[0], str) else r[0] for r in rows]
    return shape_history(name, [x for x in samples if isinstance(x, dict) and "t" in x])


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
            rollup(conn)


def poll_devices() -> dict:
    """Talk to the consoles. Only the poller calls this."""
    with CONFIG_LOCK:
        fresh = load_store()
        SNAPSHOT.clear()
        SNAPSHOT.update(fresh)
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            "unifi": pool.submit(collect_unifi),
            "opnsense": pool.submit(collect_opnsense),
            "unas": pool.submit(collect_unas),
            "pihole": pool.submit(collect_pihole),
            "crowdsec": pool.submit(collect_crowdsec),
            "vpn": pool.submit(collect_vpn),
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
    alerts.after_poll(sources)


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
        if path == "/api/history":
            query = parse_qs(urlparse(self.path).query)
            name, span = (query.get(k, [""])[0] for k in ("name", "range"))
            if name not in HISTORY_BUCKETS or span not in HISTORY_RANGES:
                self._json(400, {"error": "name is one of " + ", ".join(HISTORY_BUCKETS) + "; range is one of " + ", ".join(HISTORY_RANGES)})
                return
            try:
                self._json(200, read_history(name, span))
            except Exception:
                self._json(503, {"error": "History is not available"})
            return
        if path == "/api/session":
            self._json(200, {"required": auth.required(), "signed_in": auth.required() and auth.valid(auth.cookie_token(self.headers.get("Cookie")))})
            return
        if path == "/api/admin":
            if self._needs_login():
                return
            self._json(200, admin_payload())
            return
        if path in SHELL_PATHS:
            self._send(200, "text/html; charset=utf-8", INDEX.read_bytes())
            return
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            target = STATIC_DIR / name
            kind = STATIC_TYPES.get(target.suffix)
            # flat folder only: no subpaths, no dot-files, no traversal
            if kind and "/" not in name and not name.startswith(".") and target.is_file():
                self._send(200, kind, target.read_bytes())
                return
        self._send(404, "text/plain; charset=utf-8", b"Not found")

    def do_POST(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/login":
            self._login()
            return
        if path == "/api/logout":
            self._json(200, {"ok": True}, {"Set-Cookie": auth.set_cookie("", self._secure())})
            return
        if self._needs_login():
            return
        if path == "/api/alerts/test":
            if not alerts.targets():
                self._json(400, {"error": "Set NTFY_URL or ALERT_WEBHOOK_URL first"})
                return
            failed = alerts.send_test()
            self._json(502 if failed else 200, {"error": "Could not reach " + " and ".join(failed)} if failed else {"ok": True})
            return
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
        if self._needs_login():
            return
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

    def _secure(self) -> bool:
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _needs_login(self) -> bool:
        """Answer 401 and return True when a password is set and this browser is not signed in."""
        if auth.allowed(self.headers.get("Cookie")):
            return False
        self._json(401, {"error": "Sign in to make changes", "login": True}, {"X-Hearth-Login": "required"})
        return True

    def _login(self) -> None:
        address = self.client_address[0] if self.client_address else ""
        if not auth.required():
            self._json(400, {"error": "No admin password is set"})
            return
        if auth.locked_out(address):
            self._json(429, {"error": "Too many attempts. Try again in a few minutes."})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length).decode()) if 0 < length <= 4096 else {}
        except json.JSONDecodeError:
            body = {}
        attempt = str(body.get("password") or "") if isinstance(body, dict) else ""
        if not auth.check_password(address, attempt):
            time.sleep(0.5)
            self._json(401, {"error": "Wrong password"})
            return
        self._json(200, {"ok": True}, {"Set-Cookie": auth.set_cookie(auth.issue(), self._secure())})

    def _json(self, code: int, payload: dict, headers: dict | None = None):
        self._send(code, "application/json", json.dumps(payload).encode(), headers)

    def _send(self, code: int, content_type: str, payload: bytes, headers: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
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


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        import importlib

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        for path in sorted(Path(__file__).with_name("tests").glob("test_*.py")):
            module = importlib.import_module("tests." + path.stem)
            for name in sorted(dir(module)):
                if name.startswith("test_"):
                    getattr(module, name)()
        print("ok")
    else:
        serve()
