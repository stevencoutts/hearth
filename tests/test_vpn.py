"""VPN throughput from cAdvisor's per-container interface counters."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402
from hearth.vpn import parse_counters, vpn_charts  # noqa: E402

METRICS = """\
# HELP container_network_receive_bytes_total Cumulative count of bytes received
container_network_receive_bytes_total{image="kine/wg-access:local",interface="eth0",name="kine-wg-access"} 1.362205324e+09 1796590710092
container_network_receive_bytes_total{image="kine/wg-access:local",interface="wg0",name="kine-wg-access"} 2.965782e+07 1796590710092
container_network_receive_bytes_total{image="kine/wg-access:local",interface="wgexit",name="kine-wg-access"} 1.15387098e+09 1796590710092
container_network_transmit_bytes_total{image="kine/wg-access:local",interface="eth0",name="kine-wg-access"} 1.399625382e+09 1796590710092
container_network_transmit_bytes_total{image="kine/wg-access:local",interface="wg0",name="kine-wg-access"} 1.184173128e+09 1796590710092
container_network_transmit_bytes_total{image="kine/wg-access:local",interface="wgexit",name="kine-wg-access"} 7.3492994e+07 1796590710092
container_network_receive_bytes_total{image="x",interface="wg0",name="some-other-container"} 5 1796590710092
"""


def test_parse_counters():
    found = parse_counters(METRICS, "kine-wg-access")
    assert sorted(found) == ["wg0", "wgexit"], "the container's own eth0 and other containers are left out"
    assert found["wg0"] == {"rx": 29657820.0, "tx": 1184173128.0, "ts": 1796590710.092}
    assert sorted(parse_counters(METRICS, "kine-wg-access", {"eth0"})) == ["eth0"], "VPN_INTERFACES overrides the filter"
    assert parse_counters(METRICS, "missing") == {}


def test_charts_and_history_shape():
    def sample(i, rx, tx):
        return {"t": 15.0 * i, "ifaces": [
            {"id": "wg0", "name": "wg0", "device": "kine-wg-access", "physical": True, "rx": rx, "tx": tx},
            {"id": "wgexit", "name": "wgexit", "device": "kine-wg-access", "physical": True, "rx": 0, "tx": 0},
        ]}

    history = [sample(0, 0, 0), sample(1, 1500, 15000), sample(2, 3000, 30000)]
    charts = vpn_charts(history)
    assert [c["id"] for c in charts] == ["wg0", "wgexit"]
    assert charts[0]["in"] == [None, 100, 100] and charts[0]["out"] == [None, 1000, 1000]
    assert charts[0]["out_text"], "the legend text is filled in"
    assert app.shape_history("vpn", history)["interfaces"][0]["in"] == [None, 100, 100]
    assert vpn_charts([]) == []


def test_unset_is_idle_and_never_alarms():
    idle = app.empty_sources()["vpn"]
    assert idle["configured"] is False
    down = dict(idle, configured=True, ok=False, tone="bad")
    quiet = {"unifi": {"configured": True, "ok": True, "tone": "ok"}, "vpn": down}
    assert app.summarize(quiet)["label"] == "Needs a look" and app.summarize(quiet)["tone"] == "warn", "a dead VPN reading only warns"


def test_several_containers():
    from hearth.vpn import gather

    text = METRICS + (
        'container_network_receive_bytes_total{image="g",interface="eth0",name="kine-gluetun"} 9 1\n'
        'container_network_receive_bytes_total{image="g",interface="tun0",name="kine-gluetun"} 743 1\n'
        'container_network_transmit_bytes_total{image="g",interface="tun0",name="kine-gluetun"} 12 1\n'
    )
    found, missing, stale = gather(text, ["kine-gluetun", "kine-wg-access", "kine-nope"])
    assert stale == {}, "without a clock nothing is judged stale"
    assert [(i["device"], i["id"]) for i in found] == [("kine-gluetun", "tun0"), ("kine-wg-access", "wg0"), ("kine-wg-access", "wgexit")]
    assert missing == ["kine-nope"]
    assert found[0]["rx"] == 743.0 and found[0]["tx"] == 12.0


def test_stale_cadvisor_leaves_a_gap_not_a_spike():
    from hearth.vpn import gather, vpn_charts

    def scrape(rx, stamp_ms):
        return (f'container_network_receive_bytes_total{{image="g",interface="tun0",name="kine-gluetun"}} {rx} {stamp_ms}\n'
                f'container_network_transmit_bytes_total{{image="g",interface="tun0",name="kine-gluetun"}} {rx} {stamp_ms}\n')

    found, missing, stale = gather(scrape(1000, 1_000_000), ["kine-gluetun"], now=1000.0 + 300)
    assert stale == {"kine-gluetun": 1000.0} and missing == []
    assert found[0]["rx"] is None and found[0]["tx"] is None, "a frozen counter is not reported as traffic"
    fresh, _, stale = gather(scrape(1000, 1_000_000), ["kine-gluetun"], now=1000.0 + 30)
    assert stale == {} and fresh[0]["rx"] == 1000.0

    # 2 fresh polls, 4 stale ones, then cAdvisor catches up with a huge jump: no spike, just a gap and a fresh start
    rows = [(0, 1000, 0), (15, 2500, 15)] + [(15 * i, 2500, 15) for i in range(2, 6)] + [(90, 9e9, 90), (105, 9e9 + 1500, 105)]
    history = []
    for t, rx, stamp in rows:
        ifaces, _, _ = gather(scrape(rx, int(stamp * 1000)), ["kine-gluetun"], now=float(t), stale_after=20)
        history.append({"t": float(t), "ifaces": ifaces})
    chart = vpn_charts(history)[0]
    assert max(v for v in chart["in"] if v is not None) == 100.0, chart["in"]


def test_partial_vpn_only_warns():
    partial = {"unifi": {"configured": True, "ok": True, "tone": "ok"}, "vpn": {"configured": True, "ok": True, "tone": "warn"}}
    assert app.summarize(partial) == {"label": "Needs a look", "tone": "warn"}
