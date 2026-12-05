"""Firewall interface MACs, used to find the switch ports the firewalls use."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hearth.opnsense import interface_macs  # noqa: E402


def test_interface_macs():
    payload = [
        {"device": "igc0", "identifier": "wan", "description": "WAN", "macaddr": "00:0D:B9:AA:00:01"},
        {"device": "igc1", "identifier": "lan", "description": "LAN", "macaddr": "00:0d:b9:aa:00:02", "macaddr_hw": "00:0d:b9:aa:00:02"},
        {"device": "igc1_vlan30", "identifier": "opt2", "description": "IoT", "macaddr": "00:0d:b9:aa:00:02"},
        {"device": "vip1", "identifier": "lan", "description": "LAN CARP", "macaddr": "00:00:5e:00:01:01"},
        {"device": "lo0", "identifier": "lo0", "description": "Unassigned interface", "macaddr": "00:00:00:00:00:00"},
        "junk",
    ]
    assert interface_macs(payload) == [
        {"mac": "00:0d:b9:aa:00:01", "name": "WAN", "device": "igc0"},
        {"mac": "00:0d:b9:aa:00:02", "name": "LAN", "device": "igc1"},
    ]
    assert interface_macs({"statistics": {}}) == []
