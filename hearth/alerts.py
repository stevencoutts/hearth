"""Hearth: alerts.

After each poll Hearth turns the snapshot into checks (one per source, switch,
access point and firewall node). A check that holds a new state for
ALERT_CONFIRM polls in a row is sent to ntfy and/or a webhook; so is its
recovery. Nothing is sent until NTFY_URL or ALERT_WEBHOOK_URL is set.
"""

from __future__ import annotations

import json
import math
import os
import threading
import urllib.request
from datetime import datetime, timezone

from .core import POLL_SECONDS

LEVELS = {"ok": 0, "warn": 1, "bad": 2}
SOURCE_NAMES = {"unifi": "UniFi", "opnsense": "OPNsense", "dns": "Dnsmasq", "unas": "UNAS Pro", "pihole": "Pi-hole", "crowdsec": "CrowdSec", "vpn": "VPN throughput"}


def setting(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def targets() -> list[str]:
    found = []
    if setting("NTFY_URL"):
        found.append("ntfy")
    if setting("ALERT_WEBHOOK_URL"):
        found.append("webhook")
    return found


def threshold() -> int:
    """Lowest state that alerts. ALERT_LEVEL=warn also sends warnings; the default only sends outages."""
    return LEVELS["warn"] if setting("ALERT_LEVEL").lower() == "warn" else LEVELS["bad"]


def confirm_polls() -> int:
    try:
        return max(1, int(setting("ALERT_CONFIRM", "2")))
    except ValueError:
        return 2


def link_watch() -> tuple[float, int]:
    """(load, polls) for the saturated-link alert. ALERT_LINK_PERCENT is the share of link speed, off when unset."""
    try:
        percent = float(setting("ALERT_LINK_PERCENT", "0"))
        minutes = float(setting("ALERT_LINK_MINUTES", "5"))
    except ValueError:
        return 0.0, 1
    if not 0 < percent <= 100:
        return 0.0, 1
    return percent / 100, max(1, math.ceil(max(minutes, 0) * 60 / POLL_SECONDS))


def _state(item: dict) -> str:
    if not item.get("ok"):
        return "bad"
    tone = item.get("tone")
    return tone if tone in ("bad", "warn") else "ok"


def checks(sources: dict) -> dict[str, dict]:
    """Every thing worth watching, keyed so the same thing keeps the same key between polls."""
    found: dict[str, dict] = {}
    for key, item in sources.items():
        if not isinstance(item, dict) or not item.get("configured"):
            continue
        name = item.get("product") or SOURCE_NAMES.get(key, key)
        state = _state(item)
        found[f"source:{key}"] = {"name": name, "state": state, "detail": str(item.get("status_label") or item.get("hint") or "")}
    unifi = sources.get("unifi") if isinstance(sources.get("unifi"), dict) else {}
    if unifi.get("ok"):
        for node in (unifi.get("switching") or {}).get("nodes") or []:
            if isinstance(node, dict) and node.get("kind") == "switch":
                state = "bad" if node.get("tone") == "bad" else "ok"
                found[f"switch:{node.get('id')}"] = {"name": node.get("name") or "Switch", "state": state, "detail": str(node.get("state") or "")}
                found.update(link_checks(node))
        for row in (unifi.get("wireless") or {}).get("details") or []:
            if isinstance(row, dict) and row.get("id"):
                state = "bad" if row.get("tone") == "bad" else "ok"
                found[f"ap:{row['id']}"] = {"name": row.get("name") or "Access point", "state": state, "detail": str(row.get("state") or "")}
    firewall = sources.get("opnsense") if isinstance(sources.get("opnsense"), dict) else {}
    for node in firewall.get("nodes") or []:
        if isinstance(node, dict) and (node.get("name") or node.get("address")):
            label = node.get("name") or node.get("address")
            found[f"firewall:{label}"] = {"name": label, "state": "ok" if node.get("ok") else "bad", "detail": str(node.get("role") or "")}
    return found


def link_checks(node: dict) -> dict[str, dict]:
    """One check per live switch port: bad while its busier direction stays at or above ALERT_LINK_PERCENT of the link speed.

    The port keeps a check at every poll (ok or bad) so its recovery is sent. The bad state has to hold for
    ALERT_LINK_MINUTES of polls in a row, so a burst that dips below the line starts the count again.
    """
    limit, polls = link_watch()
    if not limit:
        return {}
    found = {}
    for port in node.get("port_info") or []:
        load = port.get("load")
        if not port.get("up") or not isinstance(load, (int, float)):
            continue
        label = f"{node.get('name') or 'Switch'} port {port.get('idx')}" + (f" ({port['name']})" if port.get("name") else "")
        found[f"link:{node.get('id')}:{port.get('idx')}"] = {
            "name": label,
            "state": "bad" if load >= limit else "ok",
            "detail": f"{round(load * 100)}% of {port.get('speed') or '?'} Mb/s · {port.get('rate') or ''}".strip(" ·"),
            "kind": "link",
            "confirm": polls,
        }
    return found


class Alerter:
    """Remembers the last state it told you about, so one outage is one message and one recovery."""

    def __init__(self):
        self.told: dict[str, str] = {}
        self.pending: dict[str, tuple[str, int]] = {}
        self.lock = threading.Lock()

    def step(self, current: dict[str, dict]) -> list[dict]:
        events = []
        need = confirm_polls()
        floor = threshold()
        with self.lock:
            for key, check in current.items():
                state = check["state"]
                level = LEVELS[state] if LEVELS[state] >= floor else 0
                shown = "ok" if level == 0 else state
                was = self.told.get(key, "ok")
                if shown == was:
                    self.pending.pop(key, None)
                    continue
                seen, count = self.pending.get(key, (shown, 0))
                count = count + 1 if seen == shown else 1
                self.pending[key] = (shown, count)
                # a check can ask for a longer hold before it goes bad; recovery always uses the normal window
                if count < (check.get("confirm", need) if shown != "ok" else need):
                    continue
                self.pending.pop(key, None)
                self.told[key] = shown
                events.append({"key": key, "name": check["name"], "state": shown, "previous": was, "detail": check.get("detail", ""), "kind": check.get("kind", "")})
            # something that vanished (unplugged from the controller, source unset) is forgotten quietly
            for key in list(self.told):
                if key not in current:
                    self.told.pop(key)
                    self.pending.pop(key, None)
        return events


def headline(event: dict) -> str:
    if event.get("title"):
        return event["title"]
    name = event["name"]
    if event["state"] == "ok":
        return f"{name} recovered"
    if event.get("kind") == "link":
        return f"{name} is saturated"
    return f"{name} {'needs a look' if event['state'] == 'warn' else 'is down'}"


def _post(url: str, data: bytes, headers: dict) -> None:
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=6) as resp:
        resp.read()


def deliver(event: dict) -> list[str]:
    """Send one event to every target. Returns the targets that failed, never raises."""
    failed = []
    title = headline(event)
    body = event.get("detail") or ("Back to normal" if event["state"] == "ok" else "")
    ntfy = setting("NTFY_URL")
    if ntfy:
        headers = {
            "Title": title,
            "Priority": "5" if event["state"] == "bad" else "4" if event["state"] == "warn" else "3",
            "Tags": "rotating_light" if event["state"] == "bad" else "warning" if event["state"] == "warn" else "white_check_mark",
        }
        token = setting("NTFY_TOKEN")
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            _post(ntfy, (body or title).encode(), headers)
        except Exception as exc:  # noqa: BLE001 - an alert must never stop the poller
            print("hearth alert ntfy failed", exc.__class__.__name__, flush=True)
            failed.append("ntfy")
    hook = setting("ALERT_WEBHOOK_URL")
    if hook:
        payload = dict(event, title=title, time=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        try:
            _post(hook, json.dumps(payload).encode(), {"Content-Type": "application/json"})
        except Exception as exc:  # noqa: BLE001
            print("hearth alert webhook failed", exc.__class__.__name__, flush=True)
            failed.append("webhook")
    return failed


ALERTER = Alerter()


def after_poll(sources: dict) -> None:
    if not targets():
        return
    events = ALERTER.step(checks(sources))
    for event in events:
        print("hearth alert", event["key"], event["previous"], "->", event["state"], flush=True)
        threading.Thread(target=deliver, args=(event,), name="hearth-alert", daemon=True).start()


def send_test() -> list[str]:
    return deliver({"key": "test", "name": "Hearth", "title": "Hearth test alert", "state": "warn", "previous": "ok", "detail": "Test alert from the Admin page. If you can read this, alerts work."})
