import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hearth.opnsense import family_rates, firewall_charts  # noqa: E402
import app  # noqa: E402


ROWS = [
    {"src_addr": "10.0.0.8", "direction": "in", "total": 3000},
    {"src_addr": "10.0.0.8", "direction": "out", "total": 3000},
    {"src_addr": "2001:db8::8", "direction": "in", "total": 900},
    {"src_addr": "2001:db8::8", "direction": "out", "total": 900},
    {"src_addr": "", "direction": "in", "total": 50},
    {"src_addr": "192.0.2.9", "direction": "in", "total": 600},
]


def test_family_rates_count_each_flow_once():
    # 3000 + 600 IPv4 bytes and 900 IPv6 bytes over 300 s, outbound rows left out
    assert family_rates(ROWS, 300) == (12.0, 3.0)


def test_family_rates_need_a_window_and_inbound_rows():
    assert family_rates(ROWS, 0) is None
    assert family_rates([{"src_addr": "10.0.0.8", "direction": "out", "total": 3000}], 300) is None
    assert family_rates({}, 300) is None


def test_firewall_chart_keeps_family_rates_beside_throughput():
    charts = firewall_charts([
        {"t": 100.0, "cpu": 1, "mem": 2, "ifaces": [], "v4": 14.0, "v6": 3.0},
        {"t": 115.0, "cpu": 1, "mem": 2, "ifaces": []},
    ])
    assert charts["families"]["ipv4"] == [14.0, None]
    assert charts["families"]["ipv6"] == [3.0, None]
    assert charts["families"]["ipv4_text"] == "14 B/s"
    assert charts["families"]["ipv6_text"] == "3 B/s"


def test_history_returns_the_family_series():
    shaped = app.shape_history("firewall", [
        {"t": 100.0, "cpu": 1, "mem": 2, "ifaces": [], "v4": 8, "v6": 2},
        {"t": 160.0, "cpu": 1, "mem": 2, "ifaces": [], "v4": 4, "v6": 4},
    ])
    assert shaped["families"]["ipv4"] == [8, 4]
    assert shaped["families"]["ipv6"] == [2, 4]
