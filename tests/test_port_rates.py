"""Per-port rates for the switch hover card."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hearth.unifi import port_counters, port_series, with_port_rates  # noqa: E402


def test_port_counters_and_series():
    device = {"port_table": [
        {"port_idx": 1, "up": True, "rx_bytes": 1000, "tx_bytes": 500},
        {"port_idx": 2, "up": False, "rx_bytes": 9, "tx_bytes": 9},
    ]}
    assert port_counters(device) == {"1": [1000.0, 500.0]}
    history = [
        {"t": 0, "switches": [{"id": "sw", "ports": {"1": [0, 0]}}]},
        {"t": 10, "switches": [{"id": "sw", "ports": {"1": [10_000, 1_000]}}]},
        {"t": 20, "switches": [{"id": "sw", "ports": {"1": [10_000, 1_000]}}]},
        {"t": 30, "switches": [{"id": "sw", "ports": {}}]},
        {"t": 40, "switches": [{"id": "sw", "ports": {"1": [20_000, 2_000]}}]},
    ]
    incoming, outgoing = port_series(history, "sw", "1")
    # raw 1000, 0, then two gaps; smoothed over three polls so UniFi's stale counters do not read as zero
    assert incoming == [None, 1000, 500, 500, 0]
    assert outgoing == [None, 100, 50, 50, 0]


def test_with_port_rates():
    graph = {"nodes": [{"id": "sw", "kind": "switch", "port_info": [
        {"idx": "1", "up": True, "speed": 1000, "rx_rate": 25_000_000.0, "tx_rate": 1000.0},
        {"idx": "2", "up": True, "speed": 100},
        {"idx": "3", "up": False},
    ]}]}
    history = [
        {"t": 0, "switches": [{"id": "sw", "ports": {"1": [0, 0], "2": [0, 0]}}]},
        {"t": 10, "switches": [{"id": "sw", "ports": {"1": [1, 1], "2": [125_000, 0]}}]},
    ]
    with_port_rates(graph, history)
    one, two, three = graph["nodes"][0]["port_info"]
    assert one["rate"].startswith("↓ 23.8 MB/s") and one["load"] == 0.2, "the controller's own rate wins"
    assert two["rx_rate"] == 12500 and two["load"] == 0.001 and two["series"]["in"] == [None, 12500]
    assert "rate" not in three and "series" not in three
