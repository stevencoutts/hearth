"""Per-port rates for the switch hover card."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hearth.opnsense import held_rates  # noqa: E402
from hearth.unifi import port_counters, port_series, switch_throughput, with_port_rates  # noqa: E402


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
    # the repeat at t=20 is "no news", so it holds the last rate; a gap starts the series again
    assert incoming == [None, 1000, 1000, None, None]
    assert outgoing == [None, 100, 100, None, None]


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


def test_stale_counters_are_not_zero_traffic():
    # UniFi moves a counter every 4th poll (15 s apart): 600 bytes over 60 s is 10 B/s, not 0 then 40
    stale = [(15 * i, 0 if i < 4 else 600) for i in range(7)]
    assert held_rates(stale) == [None, 10, 10, 10, 10, 10, 10]
    # a counter that never moves is idle once the hold runs out
    still = held_rates([(15 * i, 5) for i in range(9)])
    assert still[:7] == [None] * 7 and still[7:] == [0.0, 0.0]
    # a counter reset (reboot) is a gap, not a negative rate
    assert held_rates([(0, 100), (15, 5), (30, 20)]) == [None, None, 1]


def test_total_holds_each_device_before_adding():
    def sample(i, a, b):
        return {"t": 15 * i, "switches": [{"id": "a", "rx": a, "tx": 0}, {"id": "b", "rx": b, "tx": 0}]}

    # a refreshes at poll 3 (3000 B over 45 s), b at poll 2 (2000 B over 30 s): both 66.7 B/s
    history = [sample(i, 3000 if i >= 3 else 0, 2000 if i >= 2 else 0) for i in range(9)]
    total = switch_throughput(history, total=True)
    assert total["in"][0] is None
    assert all(abs(v - 133.3) < 0.1 for v in total["in"][1:]), total["in"]
    # tx never moves: unknown at first, idle (0) once the hold has run out
    assert total["out"][1:7] == [None] * 6 and total["out"][7:] == [0, 0]
