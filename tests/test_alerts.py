"""Alerts: which things are watched, debouncing, recovery, and delivery."""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hearth import alerts  # noqa: E402


def _sources(switch_tone="ok", fw_ok=True, unas_ok=True):
    return {
        "unifi": {"configured": True, "ok": True, "tone": "ok", "product": "UniFi", "status_label": "Online",
                  "switching": {"nodes": [{"id": "aa", "kind": "switch", "name": "Switch-Garage", "tone": switch_tone, "state": "Online" if switch_tone == "ok" else "Offline"}]},
                  "wireless": {"details": [{"id": "ap1", "name": "Hall", "tone": "ok", "state": "Online"}]}},
        "opnsense": {"configured": True, "ok": True, "tone": "ok", "product": "OPNsense", "nodes": [{"name": "fw-pri", "ok": fw_ok, "role": "master"}]},
        "unas": {"configured": True, "ok": unas_ok, "tone": "ok", "product": "UNAS Pro", "status_label": "Online" if unas_ok else "Did not answer"},
        "pihole": {"configured": False},
    }


def _env(**values):
    old = {k: os.environ.get(k) for k in values}
    for k, v in values.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    return old


def test_checks_and_debounce():
    old = _env(ALERT_CONFIRM=None, ALERT_LEVEL=None)
    try:
        found = alerts.checks(_sources())
        assert set(found) == {"source:unifi", "source:opnsense", "source:unas", "switch:aa", "ap:ap1", "firewall:fw-pri"}
        a = alerts.Alerter()
        assert a.step(alerts.checks(_sources())) == []
        assert a.step(alerts.checks(_sources(switch_tone="bad"))) == [], "one bad poll is not an outage"
        events = a.step(alerts.checks(_sources(switch_tone="bad")))
        assert [(e["key"], e["state"], e["previous"]) for e in events] == [("switch:aa", "bad", "ok")]
        assert alerts.headline(events[0]) == "Switch-Garage is down"
        assert a.step(alerts.checks(_sources(switch_tone="bad"))) == [], "still down sends nothing"
        assert a.step(alerts.checks(_sources())) == []
        events = a.step(alerts.checks(_sources()))
        assert [(e["key"], e["state"]) for e in events] == [("switch:aa", "ok")]
        assert alerts.headline(events[0]) == "Switch-Garage recovered"
        # a flap shorter than the confirm window never alerts
        assert a.step(alerts.checks(_sources(unas_ok=False))) == []
        assert a.step(alerts.checks(_sources())) == []
        assert a.step(alerts.checks(_sources())) == []
    finally:
        _env(**old)


def test_warn_level():
    warn = _sources()
    warn["opnsense"]["tone"] = "warn"
    old = _env(ALERT_CONFIRM="1", ALERT_LEVEL=None)
    try:
        assert alerts.Alerter().step(alerts.checks(warn)) == [], "warnings are quiet by default"
        os.environ["ALERT_LEVEL"] = "warn"
        events = alerts.Alerter().step(alerts.checks(warn))
        assert [(e["key"], e["state"]) for e in events] == [("source:opnsense", "warn")]
    finally:
        _env(**old)


def test_delivery():
    got = []

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            got.append((self.path, dict(self.headers), body))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    old = _env(NTFY_URL=f"http://127.0.0.1:{port}/hearth", NTFY_TOKEN="tk_abc", ALERT_WEBHOOK_URL=f"http://127.0.0.1:{port}/hook")
    try:
        assert alerts.targets() == ["ntfy", "webhook"]
        failed = alerts.deliver({"key": "switch:aa", "name": "Switch-Garage", "state": "bad", "previous": "ok", "detail": "Offline"})
        assert failed == []
        ntfy = next(g for g in got if g[0] == "/hearth")
        assert ntfy[1]["Title"] == "Switch-Garage is down" and ntfy[1]["Priority"] == "5" and ntfy[1]["Authorization"] == "Bearer tk_abc"
        assert ntfy[2] == b"Offline"
        hook = json.loads(next(g for g in got if g[0] == "/hook")[2])
        assert hook["key"] == "switch:aa" and hook["title"] == "Switch-Garage is down" and hook["time"].endswith("Z")
        os.environ["NTFY_URL"] = "http://127.0.0.1:9/unreachable"
        os.environ.pop("ALERT_WEBHOOK_URL")
        assert alerts.deliver({"key": "x", "name": "X", "state": "ok", "previous": "bad"}) == ["ntfy"]
    finally:
        server.shutdown()
        _env(**old)


def _ports(load):
    sources = _sources()
    sources["unifi"]["switching"]["nodes"][0]["port_info"] = [
        {"idx": "4", "up": True, "load": load, "speed": 1000, "name": "NAS", "rate": "↓ 118 MB/s  ↑ 2 MB/s"},
        {"idx": "5", "up": False},
    ]
    return sources


def test_saturated_link():
    old = _env(ALERT_CONFIRM="2", ALERT_LEVEL=None, ALERT_LINK_PERCENT=None, ALERT_LINK_MINUTES=None)
    try:
        assert not [k for k in alerts.checks(_ports(0.99)) if k.startswith("link:")], "off unless ALERT_LINK_PERCENT is set"
        os.environ["ALERT_LINK_PERCENT"], os.environ["ALERT_LINK_MINUTES"] = "90", "1"  # 1 minute = 4 polls
        found = alerts.checks(_ports(0.95))
        assert list(k for k in found if k.startswith("link:")) == ["link:aa:4"], "only live ports are watched"
        a = alerts.Alerter()
        for _ in range(3):
            assert a.step(alerts.checks(_ports(0.95))) == []
        assert a.step(alerts.checks(_ports(0.5))) == [], "a dip below the line restarts the count"
        for _ in range(3):
            assert a.step(alerts.checks(_ports(0.95))) == []
        events = a.step(alerts.checks(_ports(0.95)))
        assert [(e["key"], e["state"]) for e in events] == [("link:aa:4", "bad")]
        assert alerts.headline(events[0]) == "Switch-Garage port 4 (NAS) is saturated"
        assert events[0]["detail"].startswith("95% of 1000 Mb/s")
        assert a.step(alerts.checks(_ports(0.95))) == [], "still saturated sends nothing"
        assert a.step(alerts.checks(_ports(0.2))) == []
        events = a.step(alerts.checks(_ports(0.2)))
        assert [(e["key"], e["state"]) for e in events] == [("link:aa:4", "ok")], "recovery uses the normal 2-poll window"
    finally:
        _env(**old)
