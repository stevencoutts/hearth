"""Hearth: VPN throughput.

WireGuard in kine's wg-access container lives in that container's own network namespace, so neither the host nor
Hearth's container can read wg0 directly. cAdvisor already reports every container's interface byte counters, so
Hearth reads one container's interfaces from cAdvisor's /metrics and records them like the firewall counters.
Set VPN_CADVISOR_URL (http://kine-cadvisor:8080) and VPN_CONTAINER (one container, or several separated by commas,
for example kine-gluetun,kine-wg-access) to turn it on. Interface names should differ between containers.
"""

from __future__ import annotations

import re
import time
import urllib.request

from .core import TIMEOUT, VPN_HISTORY, base_url, card, down_card, field, host_of, idle_card, tidy_error
from .opnsense import latest_number, push_sample, rate_text, throughput_series

MAX_BODY_BYTES = 16 * 1024 * 1024  # a cAdvisor scrape of a busy host is a few MB
VPN_HINT = "Set VPN_CADVISOR_URL (for example http://kine-cadvisor:8080) and VPN_CONTAINER (one container or several, separated by commas, for example kine-gluetun,kine-wg-access)."
_LINE = re.compile(r"^container_network_(receive|transmit)_bytes_total\{([^}]*)\}\s+(\S+)")
_LABEL = re.compile(r'(\w+)="([^"]*)"')


def parse_counters(text: str, container: str, only: set[str] | None = None) -> dict[str, dict]:
    """{interface: {"rx": bytes, "tx": bytes}} for one container. Skips loopback and the container's own ethN
    unless `only` names the interfaces to keep."""
    found: dict[str, dict] = {}
    for line in text.splitlines():
        match = _LINE.match(line)
        if not match:
            continue
        labels = dict(_LABEL.findall(match.group(2)))
        iface = labels.get("interface", "")
        if labels.get("name") != container or not iface:
            continue
        if (iface not in only) if only else (iface == "lo" or re.fullmatch(r"eth\d+", iface)):
            continue
        try:
            value = float(match.group(3))
        except ValueError:
            continue
        found.setdefault(iface, {})["rx" if match.group(1) == "receive" else "tx"] = value
    return found


def gather(text: str, containers: list[str], only: set[str] | None = None) -> tuple[list[dict], list[str]]:
    """Counters for every wanted container, as chart-ready interface entries, plus the containers with none."""
    found, missing = [], []
    for container in containers:
        counters = parse_counters(text, container, only)
        if not counters:
            missing.append(container)
        for name, c in sorted(counters.items()):
            found.append({"id": name, "name": name, "device": container, "physical": True, "rx": c.get("rx"), "tx": c.get("tx")})
    return found, missing


def vpn_charts(samples: list[dict]) -> list[dict]:
    """One chart per interface in the newest sample, drawn by the same code as the firewall interfaces."""
    newest = (samples[-1].get("ifaces") if samples else None) or []
    charts = []
    for item in sorted(newest, key=lambda i: i["id"]):
        incoming, outgoing = throughput_series(samples, item, hold=True)
        charts.append({
            "id": item["id"],
            "name": item["name"],
            "device": item.get("device") or item["name"],
            "in": incoming,
            "out": outgoing,
            "in_text": rate_text(latest_number(incoming)),
            "out_text": rate_text(latest_number(outgoing)),
        })
    return charts


def fetch_metrics(url: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url.rstrip("/") + "/metrics", timeout=TIMEOUT) as response:
        return response.read(MAX_BODY_BYTES).decode("utf-8", "replace")


def collect_vpn() -> dict:
    url = base_url(field("vpn", "url", "VPN_CADVISOR_URL"))
    containers = [name.strip() for name in field("vpn", "container", "VPN_CONTAINER").split(",") if name.strip()]
    if not url or not containers:
        return idle_card("VPN", "VPN throughput", "B/s", VPN_HINT)
    host = host_of(url)
    only = {name.strip() for name in field("vpn", "interfaces", "VPN_INTERFACES").split(",") if name.strip()}
    try:
        ifaces, missing = gather(fetch_metrics(url), containers, only or None)
    except Exception as exc:  # noqa: BLE001 - a missing VPN reading must not stop the poll
        return down_card("VPN", "VPN throughput", "B/s", host, tidy_error(exc))
    if not ifaces:
        return down_card("VPN", "VPN throughput", "B/s", host, "cAdvisor reports no VPN interfaces for " + ", ".join(containers))
    push_sample(VPN_HISTORY, {"t": time.time(), "ifaces": ifaces})
    presented = card(kicker="VPN", product="VPN throughput", unit="B/s", configured=True, ok=True, tone="warn" if missing else "ok",
                     status_label="Partial" if missing else "Online", host=host,
                     warning=("No VPN interfaces for " + ", ".join(missing)) if missing else "")
    presented["charts"] = {"interfaces": vpn_charts(VPN_HISTORY)}
    return presented
