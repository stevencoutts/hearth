"""Hearth checks. Run with `python app.py --self-test` or `python -m pytest tests`."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402
import hearth.core  # noqa: E402
from app import *  # noqa: E402,F401,F403


def test_self() -> None:
    cs_now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    cs = present_crowdsec(
        [
            {"id": 3, "origin": "crowdsec", "scope": "Ip", "value": "203.0.113.9", "type": "ban", "scenario": "crowdsecurity/ssh-bf", "duration": "3h"},
            {"id": 2, "origin": "CAPI", "scope": "Ip", "value": "198.51.100.1", "type": "ban"},
            {"id": 1, "origin": "lists:firehol", "scope": "Ip", "value": "198.51.100.2", "type": "ban"},
            {"id": 4, "origin": "crowdsec", "value": "x", "simulated": True},
        ],
        [
            {"machine_id": "osiris", "scenario": "crowdsecurity/ssh-bf", "created_at": "2026-12-01T11:30:00Z", "source": {"ip": "203.0.113.9", "cn": "DE"}, "events_count": 6, "decisions": [{"type": "ban"}]},
            {"machine_id": "hetzner", "scenario": "crowdsecurity/http-probing", "created_at": "2026-12-01T09:10:00Z", "source": {"ip": "203.0.113.20", "cn": "DE"}},
        ],
        [],
        "csec.lan",
        cs_now,
    )
    assert cs["counts"] == {"local": 1, "community": 2, "alerts": 2, "machines": 2}
    assert cs["decisions"][0]["value"] == "203.0.113.9" and len(cs["decisions"]) == 1
    assert [m["name"] for m in cs["machines"]] == ["hetzner", "osiris"]
    assert {o["name"]: o["count"] for o in cs["origins"]} == {"crowdsec": 1, "CAPI": 1, "lists": 1}
    assert cs["timeline"][23] == 1 and cs["timeline"][21] == 1 and sum(cs["timeline"]) == 2
    assert cs["countries"] == [{"name": "DE", "count": 2}]
    assert cs["alerts"][0]["machine"] == "osiris"
    fw_cs = present_firewall_crowdsec({"status": "running"}, {"details": {"crowdsec_blocklists": {"count": 10, "in_block_p": 5, "in_block_b": 100}, "bogons": {"count": 1}}}, {}, {"total": 0}, {}, "fw")
    assert fw_cs["firewall"]["entries"] == 10 and fw_cs["headline"] == "5" and fw_cs["firewall"]["bans"] == 0 and fw_cs["firewall"]["alerts"] is None
    both = combine_crowdsec([{"name": "a", "ok": True, "tone": "ok", "counts": {"alerts": 3, "local": 1}}, {"name": "b", "ok": False, "tone": "bad"}])
    assert both["headline"] == "3" and both["tone"] == "bad" and both["status_label"] == "b unreachable"
    assert present_firewall_crowdsec({}, {"details": {}}, {}, {}, {}, "fw") is None
    assert present_crowdsec(None, [{"scenario": "update : +15000/-0 IPs"}], [], "csec.lan", cs_now)["headline"] == "0"
    assert present_crowdsec(None, [], [], "csec.lan", cs_now)["headline"] == "0"
    assert summarize({"opnsense": {"configured": True, "ok": True, "tone": "ok"}, "crowdsec": {"configured": True, "ok": False, "tone": "bad"}}) == {"label": "Needs a look", "tone": "warn"}
    assert human_bytes(23991544709120).endswith("TB")
    assert human_uptime(90061) == "1d 1h"
    assert human_uptime("4 days, 04:00:45") == "4d 4h"
    assert trim_num(8.0) == "8"
    assert trim_num(8.44) == "8.4"

    unifi = present_unifi(
        [{"subsystem": "wan", "status": "ok", "wan_ip": "203.0.113.4"}],
        [{"name": "Loft", "model": "U7-Pro", "state": 1, "num_sta": 3}, {"name": "Hall", "model": "U6+", "state": 0, "num_sta": 0}],
        [{"is_wired": False}, {"is_wired": True, "is_guest": True}],
        "udm.lan",
    )
    assert unifi["headline"] == "2"
    assert unifi["tone"] == "warn"
    assert unifi["groups"][0]["title"] == "Access points"
    assert unifi["groups"][0]["rows"][0]["name"] == "Hall"
    assert unifi["wireless"]["tone"] == "bad"
    assert unifi["wireless"]["status"] == "Offline"
    assert unifi["wireless"]["online"] == 1
    assert unifi["wireless"]["aps"] == 2
    assert unifi["wireless"]["clients"] == 1
    assert unifi["wireless"]["client_rows"] == []
    assert unifi["wireless"]["show_signal"] is False
    assert unifi["wireless"]["rows"][0]["name"] == "Hall"
    assert unifi["wireless"]["rows"][0]["channel"] == ""
    assert unifi["wireless"]["rows"][0]["uplink"] == "No uplink"
    assert unifi["wireless"]["counters"] == []
    split = present_unifi(
        [],
        [
            {"name": "Rack", "type": "usw", "model": "USW-24", "state": 1, "port_table": [{"up": True}, {"up": False}], "num_sta": 4},
            {"name": "Loft", "type": "uap", "model": "U7-Pro", "state": 1, "num_sta": 3},
        ],
        [],
        "udm.lan",
    )
    assert split["groups"][0]["title"] == "Switches"
    assert "1/2 ports up" in split["groups"][0]["rows"][0]["meta"]
    assert "No uplink" in split["groups"][0]["rows"][0]["meta"]
    assert split["switching"]["tone"] == "ok"
    assert split["switching"]["rows"][0]["strip"] == [True, False]
    assert split["groups"][1]["title"] == "Access points"
    assert "Loft" not in {row["name"] for row in split["groups"][0]["rows"]}
    wan_down = present_unifi(
        [{"subsystem": "wan", "status": "down"}],
        [{"name": "Rack", "mac": "aa", "type": "usw", "state": 1, "port_table": [{"up": True}], "num_sta": 1, "rx_bytes": 10, "tx_bytes": 4}],
        [],
        "udm.lan",
    )
    assert wan_down["tone"] == "ok"
    assert wan_down["status_label"] == "Online"
    assert wan_down["wan_status"] == "down"
    assert wan_down["switching"]["tone"] == "ok"
    assert wan_down["groups"][0]["rows"][0]["tone"] == "ok"
    assert wan_down["wireless"]["tone"] == "idle"
    assert wan_down["wireless"]["aps"] == 0
    living = {
        "name": "Living", "mac": "aa", "type": "usw", "model": "US8P150", "state": 1, "num_sta": 3,
        "uplink": {"port_idx": 4, "up": True, "speed": 1000, "mac": "aa"},
        "last_uplink": {"uplink_mac": "bb", "uplink_remote_port": 1, "port_idx": 8},
        "port_table": [{"port_idx": 1, "up": True}, {"port_idx": 4, "up": False}],
        "rx_bytes": 100, "tx_bytes": 40,
    }
    garage = {
        "name": "Garage", "mac": "bb", "type": "usw", "model": "USPM16P", "state": 1, "num_sta": 11,
        "uplink": {"uplink_mac": "aa", "uplink_remote_port": 8, "port_idx": 1, "speed": 1000, "up": True, "max_speed": 10000},
        "rx_bytes": 1000, "tx_bytes": 800,
    }
    office = {
        "name": "Office", "mac": "cc", "type": "usw", "model": "US8P150", "state": 1, "num_sta": 2,
        "uplink": {"uplink_mac": "bb", "uplink_remote_port": 15, "port_idx": 7, "speed": 2000},
        "port_table": [{"port_idx": 7, "up": True, "rx_bytes": 5, "tx_bytes": 9}],
        "rx_bytes": 10, "tx_bytes": 10,
    }
    conservatory = {
        "name": "Conservatory", "mac": "dd", "type": "usw", "model": "US8P60", "state": 1, "num_sta": 1,
        "uplink": {"uplink_mac": "aa", "uplink_remote_port": 6, "port_idx": 1},
        "rx_bytes": 8, "tx_bytes": 8,
    }
    shelf = {"name": "Shelf", "mac": "ee", "type": "usw", "model": "US8", "state": 0}
    tree = switching_graph([living, garage, office, conservatory, shelf, {"name": "Hall", "type": "uap", "state": 0}])
    parents = {edge["to"]: edge["from"] for edge in tree["edges"]}
    assert parents == {"bb": "aa", "cc": "bb", "dd": "aa"}
    fast = {"edges": [], "nodes": [], "attachments": [{"name": "NAS", "ip": "", "sw": "aa", "port": "17"}]}
    add_fast_links(fast, [{"type": "usw", "mac": "aa", "port_table": [{"port_idx": 17, "up": True, "speed": 10000}, {"port_idx": 1, "up": True, "speed": 1000}]}])
    assert fast["edges"] == [{"from": "aa", "to": "port:aa:17", "port": "17", "speed": 10000}] and fast["nodes"][0]["name"] == "NAS"
    assert "speed" not in next(edge for edge in tree["edges"] if edge["to"] == "dd")
    assert next(edge for edge in tree["edges"] if edge["to"] == "cc")["speed"] == 2000
    assert next(edge for edge in tree["edges"] if edge["to"] == "cc")["port"] == "15"
    assert next(edge for edge in tree["edges"] if edge["to"] == "bb")["speed"] == 1000
    living_node = next(node for node in tree["nodes"] if node["name"] == "Living")
    assert "upstream not listed" in living_node["uplink_note"]
    assert "port 4" in living_node["uplink_note"]
    assert "Garage" not in living_node["uplink_note"]
    assert next(node for node in tree["nodes"] if node["name"] == "Shelf")["uplink_note"] == "No uplink"
    assert tree["tone"] == "bad"
    assert tree["rows"][0]["name"] == "Shelf"
    assert tree["ports_up"] == 2
    assert tree["ports"] == 3
    assert tree["clients"] == 17
    assert all(node["kind"] == "switch" for node in tree["nodes"])
    barn = switching_graph([
        {"name": "Core", "mac": "aa", "type": "usw", "state": 1},
        {"name": "Barn", "mac": "ff", "type": "usw", "state": 1, "last_uplink": {"uplink_mac": "aa", "uplink_remote_port": 3, "port_idx": 2}},
    ])
    assert barn["edges"] == [{"from": "aa", "to": "ff", "port": "3", "via": "last_uplink"}]
    assert next(node for node in barn["nodes"] if node["name"] == "Barn")["uplink_note"] == "Last uplink port 2 → Core port 3"
    looped = switching_graph([
        {"name": "A", "mac": "aa", "type": "usw", "state": 1, "uplink": {"uplink_mac": "bb", "port_idx": 1}},
        {"name": "B", "mac": "bb", "type": "usw", "state": 1, "uplink": {"uplink_mac": "aa", "port_idx": 2}},
    ])
    assert looped["edges"] == []
    assert "uplink loop, not drawn" in next(node for node in looped["nodes"] if node["name"] == "A")["uplink_note"]
    gateway = switching_graph([
        {"name": "Gateway", "mac": "gw", "type": "udm", "model": "UDM-Pro", "state": 1},
        {"name": "Core", "mac": "sw", "type": "usw", "model": "USW-24", "state": 1, "num_sta": 2, "uplink": {"uplink_mac": "gw", "uplink_remote_port": 1, "port_idx": 24, "speed": 10000}, "port_table": [{"up": True}, {"up": True}], "rx_bytes": 5, "tx_bytes": 5},
    ])
    assert {node["name"] for node in gateway["nodes"]} == {"Gateway", "Core"}
    assert gateway["edges"][0]["from"] == "gw"
    assert gateway["edges"][0]["speed"] == 10000
    assert gateway["tone"] == "ok"
    assert all(row["name"] != "Gateway" for row in gateway["rows"])
    assert next(node for node in gateway["nodes"] if node["name"] == "Gateway")["kind"] == "gateway"
    bare = switching_graph([{"name": "Shelf", "mac": "ee", "type": "usw", "state": 1, "uplink": {"max_speed": 1000}}])
    assert bare["edges"] == []
    assert bare["nodes"][0]["uplink_note"] == "No uplink"
    quiet_rates = switch_throughput([{"t": 1.0, "switches": [{"id": "bb", "name": "Garage", "model": "USPM16P", "rx": 1000.0, "tx": 100.0}]}])
    assert quiet_rates["name"] == "Garage"
    assert quiet_rates["in"] == [None]
    assert quiet_rates["out"] == [None]
    assert quiet_rates["in_text"] == ""
    busy = switch_throughput([
        {"t": 0.0, "switches": [
            {"id": "aa", "name": "Living", "model": "US8P150", "rx": 0.0, "tx": 0.0},
            {"id": "bb", "name": "Garage", "model": "USPM16P", "rx": 0.0, "tx": 0.0},
        ]},
        {"t": 10.0, "switches": [
            {"id": "aa", "name": "Living", "model": "US8P150", "rx": 100.0, "tx": 100.0},
            {"id": "bb", "name": "Garage", "model": "USPM16P", "rx": 5000.0, "tx": 1000.0},
        ]},
    ])
    assert busy["name"] == "Garage"
    assert busy["device"] == "USPM16P"
    assert busy["in"] == [None, 500]
    assert busy["out"] == [None, 100]
    assert busy["in_text"] == "500 B/s"
    rewound_sw = switch_throughput([
        {"t": 0.0, "switches": [{"id": "bb", "name": "Garage", "model": "M", "rx": 1000.0, "tx": 100.0}]},
        {"t": 10.0, "switches": [{"id": "bb", "name": "Garage", "model": "M", "rx": 2000.0, "tx": 200.0}]},
        {"t": 20.0, "switches": [{"id": "bb", "name": "Garage", "model": "M", "rx": 50.0, "tx": 400.0}]},
    ])
    assert rewound_sw["in"][2] is None
    assert rewound_sw["out"][2] == 20
    assert switch_throughput([]) is None
    assert switch_throughput([{"t": 1.0, "switches": []}]) is None
    core = {"name": "Core", "mac": "sw", "type": "usw", "model": "USW-24", "state": 1}
    loft_ap = {
        "name": "Loft", "mac": "ap1", "type": "uap", "model": "U7-Pro", "state": 1, "num_sta": 3,
        "radio_table": [{"radio": "ng", "channel": 6}, {"radio": "na", "channel": "auto"}],
        "uplink": {"uplink_mac": "sw", "uplink_remote_port": 5, "port_idx": 1, "speed": 1000, "up": True},
        "rx_bytes": 100, "tx_bytes": 40,
    }
    hall_ap = {
        "name": "Hall", "mac": "ap2", "type": "uap", "model": "U6+", "state": 1, "num_sta": 1,
        "uplink": {"uplink_mac": "ap1", "port_idx": 2, "up": True},
    }
    barn_ap = {"name": "Barn", "mac": "ap3", "type": "uap", "model": "U6-Lite", "state": 1, "num_sta": 0}
    stations = [
        {"hostname": "phone", "is_wired": False, "ap_mac": "ap1", "radio": "na", "channel": 36, "signal": -54, "rssi": 40},
        {"is_wired": False, "ap_mac": "ap2", "signal": -70},
        {"hostname": "desktop", "is_wired": True, "signal": -20},
    ]
    placed = present_unifi([{"subsystem": "wan", "status": "down"}], [core, loft_ap, hall_ap, barn_ap], stations, "udm.lan")
    assert placed["tone"] == "ok"
    assert placed["status_label"] == "Online"
    assert placed["wan_status"] == "down"
    assert placed["switching"]["tone"] == "ok"
    assert placed["wireless"]["tone"] == "ok"
    assert placed["wireless"]["status"] == "Online"
    assert placed["wireless"]["status_unit"] == "every access point"
    assert placed["wireless"]["clients"] == 2
    assert placed["wireless"]["online"] == 3
    assert placed["wireless"]["aps"] == 3
    assert summarize({"unifi": placed})["label"] == "All quiet"
    parents = {edge["to"]: edge["from"] for edge in placed["wireless"]["edges"]}
    assert parents == {"ap1": "sw", "ap2": "ap1"}
    assert next(edge for edge in placed["wireless"]["edges"] if edge["to"] == "ap1")["speed"] == 1000
    assert "speed" not in next(edge for edge in placed["wireless"]["edges"] if edge["to"] == "ap2")
    loft_row = next(row for row in placed["wireless"]["rows"] if row["name"] == "Loft")
    assert loft_row["channel"] == "2.4 GHz ch 6 · 5 GHz ch auto"
    assert loft_row["uplink"] == "Uplink port 1 · 1000 Mb/s → Core port 5"
    assert loft_row["clients"] == "3 clients"
    assert next(row for row in placed["wireless"]["rows"] if row["name"] == "Hall")["uplink"] == "Uplink port 2 → Loft"
    mesh_port = present_unifi(
        [],
        [
            {"name": "Loft", "mac": "ap1", "type": "uap", "state": 1},
            {"name": "Hall", "mac": "ap2", "type": "uap", "state": 1, "uplink": {"uplink_mac": "ap1", "port_idx": -1, "up": True}},
        ],
        [],
        "udm.lan",
    )
    assert next(row for row in mesh_port["wireless"]["rows"] if row["name"] == "Hall")["uplink"] == "Uplink → Loft"
    assert next(row for row in placed["wireless"]["rows"] if row["name"] == "Barn")["channel"] == ""
    assert next(row for row in placed["wireless"]["rows"] if row["name"] == "Barn")["uplink"] == "No uplink"
    assert next(node for node in placed["wireless"]["nodes"] if node["name"] == "Barn")["note"] == "No uplink"
    assert next(node for node in placed["wireless"]["nodes"] if node["name"] == "Loft")["note"] == loft_row["channel"]
    assert {node["name"] for node in placed["wireless"]["nodes"] if node["kind"] == "switch"} == {"Core"}
    assert placed["wireless"]["client_rows"] == [{"name": "phone", "meta": "Loft · 5 GHz ch 36", "signal": "-54 dBm"}]
    assert placed["wireless"]["experience"] == {"excellent": 1, "good": 1, "fair": 0, "poor": 0}
    assert placed["wireless"]["client_total"] == 1
    assert placed["wireless"]["show_signal"] is True
    assert placed["wireless"]["counters"] == [{"id": "ap1", "name": "Loft", "model": "U7-Pro", "rx": 100.0, "tx": 40.0}]
    loft_detail = next(item for item in placed["wireless"]["details"] if item["name"] == "Loft")
    assert loft_detail["id"] == "ap1"
    assert loft_detail["model"] == "U7-Pro"
    assert loft_detail["mac"] == "ap1"
    assert "firmware" not in loft_detail and "ip" not in loft_detail and "cpu" not in loft_detail
    assert "memory" not in loft_detail and "uptime" not in loft_detail
    assert loft_detail["radios"] == [{"band": "2.4 GHz", "channel": "6"}, {"band": "5 GHz", "channel": "auto"}]
    assert loft_detail["uplink"] == "Uplink port 1 · 1000 Mb/s → Core port 5"
    assert loft_detail["clients"] == [{"hostname": "phone", "signal": "-54 dBm"}]
    hall_detail = next(item for item in placed["wireless"]["details"] if item["name"] == "Hall")
    assert hall_detail["uplink"] == "Uplink port 2 → Loft"
    assert hall_detail["clients"] == [{"signal": "-70 dBm"}]
    assert "hostname" not in hall_detail["clients"][0]
    barn_detail = next(item for item in placed["wireless"]["details"] if item["name"] == "Barn")
    assert "uplink" not in barn_detail and "radios" not in barn_detail
    assert barn_detail["clients"] == []
    assert next(item for item in mesh_port["wireless"]["details"] if item["name"] == "Hall")["uplink"] == "Meshed to Loft"
    paula = present_unifi(
        [],
        [
            {"name": "Office", "mac": "ap1", "type": "uap", "state": 1},
            {
                "name": "Paula",
                "mac": "pa",
                "type": "uap",
                "model": "UAL6",
                "version": "6.7.57",
                "ip": "10.0.0.8",
                "state": 1,
                "uptime": 90,
                "system-stats": {"cpu": "3.9", "mem": "34.0"},
                "radio_table": [{"radio": "na", "name": "rai0", "channel": "auto", "ht": 40, "tx_power_mode": "medium"}],
                "radio_table_stats": [{"radio": "na", "name": "rai0", "channel": 44, "tx_power": 14, "cu_total": 19, "num_sta": 4}],
                "uplink": {"type": "wireless", "uplink_mac": "ap1", "port_idx": -1, "speed": 400, "uplink_device_name": "Office"},
            },
        ],
        [{"hostname": "laptop", "is_wired": False, "ap_mac": "pa", "signal": -63}, {"is_wired": True, "ap_mac": "pa", "hostname": "desk"}],
        "udm.lan",
    )
    paula_detail = next(item for item in paula["wireless"]["details"] if item["name"] == "Paula")
    assert paula_detail["firmware"] == "6.7.57"
    assert paula_detail["ip"] == "10.0.0.8"
    assert paula_detail["uptime"] == "1m"
    assert paula_detail["cpu"] == "3.9%"
    assert paula_detail["memory"] == "34%"
    assert paula_detail["radios"] == [{"band": "5 GHz", "channel": "auto", "width": "40 MHz", "tx_power": "14 dBm", "utilization": "19%", "clients": 4}]
    assert paula_detail["uplink"] == "Meshed to Office · 400 Mb/s"
    assert paula_detail["clients"] == [{"hostname": "laptop", "signal": "-63 dBm"}]
    assert "temperature" not in json.dumps(paula_detail)
    assert unifi_refusal(401, {}) == "The API key was refused"
    assert unifi_refusal(403, {"message": "api.err.NoPermission"}) == "The key needs permission to change devices"
    assert unifi_refusal(400, {"message": "Invalid channel"}) == "Invalid channel"
    assert unifi_refusal(400, {"message": "bad api key abc"}) == "HTTP 400"
    named_only = present_unifi([], [loft_ap], [{"hostname": "phone", "is_wired": False, "ap_mac": "ap1", "radio": "ng", "channel": 6}], "udm.lan")
    assert named_only["wireless"]["show_signal"] is False
    assert named_only["wireless"]["client_rows"][0]["signal"] == ""
    rssi_only = present_unifi([], [loft_ap], [{"name": "tablet", "is_wired": False, "ap_mac": "ap1", "rssi": 41}], "udm.lan")
    assert rssi_only["wireless"]["client_rows"][0]["signal"] == "41"
    assert rssi_only["wireless"]["show_signal"] is True
    assert rssi_only["wireless"]["experience"] == {"excellent": 0, "good": 0, "fair": 0, "poor": 0}
    assert experience_counts(
        [
            {"is_wired": False, "signal": -60},
            {"is_wired": False, "signal": -61},
            {"is_wired": False, "signal": -75},
            {"is_wired": False, "signal": -76},
            {"is_wired": False, "signal": -85},
            {"is_wired": False, "signal": -86},
            {"is_wired": False, "signal": None},
            {"is_wired": False},
            {"is_wired": False, "rssi": 10},
            {"is_wired": False, "signal": 20},
            {"is_wired": True, "signal": -90},
        ]
    ) == {"excellent": 1, "good": 2, "fair": 2, "poor": 1}
    many = [{"hostname": f"client-{index:02d}", "is_wired": False} for index in range(CLIENT_CAP + 1)]
    capped = present_unifi([], [loft_ap], many, "udm.lan")
    assert capped["wireless"]["client_total"] == CLIENT_CAP + 1
    assert len(capped["wireless"]["client_rows"]) == CLIENT_CAP
    assert capped["wireless"]["clients"] == CLIENT_CAP + 1
    fallback = present_unifi(
        [],
        [{"name": "Loft", "mac": "ap1", "type": "uap", "state": 1}],
        [{"hostname": "phone", "is_wired": False, "ap_mac": "ap1", "rx_bytes": 30, "tx_bytes": 10}],
        "udm.lan",
    )
    assert fallback["wireless"]["counters"] == [{"id": "ap1", "name": "Loft", "model": "", "rx": 30.0, "tx": 10.0}]
    plain = present_unifi([], [{"name": "Loft", "type": "uap", "state": 1}], [], "udm.lan")
    assert plain["wireless"]["counters"] == []
    WIFI_HISTORY.clear()
    EXPERIENCE_HISTORY.clear()
    SWITCH_HISTORY.clear()
    quiet_rates = with_wireless_history(placed)
    assert "counters" not in quiet_rates["wireless"]
    assert quiet_rates["wireless"]["throughput"]["name"] == "Loft"
    assert quiet_rates["wireless"]["throughput"]["in"] == [None]
    assert quiet_rates["wireless"]["throughput"]["out"] == [None]
    assert quiet_rates["wireless"]["experience"]["excellent"] == [1]
    assert quiet_rates["wireless"]["experience"]["good"] == [1]
    assert quiet_rates["wireless"]["experience"]["fair"] == [0]
    assert quiet_rates["wireless"]["experience"]["poor"] == [0]
    assert len(quiet_rates["wireless"]["experience"]["excellent"]) == 1
    assert SWITCH_HISTORY == []
    WIFI_HISTORY.clear()
    assert with_wireless_history(plain)["wireless"]["throughput"] is None
    assert WIFI_HISTORY == []
    busy_ap = switch_throughput([
        {"t": 0.0, "aps": [
            {"id": "ap1", "name": "Loft", "model": "U7-Pro", "rx": 0.0, "tx": 0.0},
            {"id": "ap2", "name": "Hall", "model": "U6+", "rx": 0.0, "tx": 0.0},
        ]},
        {"t": 10.0, "aps": [
            {"id": "ap1", "name": "Loft", "model": "U7-Pro", "rx": 100.0, "tx": 50.0},
            {"id": "ap2", "name": "Hall", "model": "U6+", "rx": 5000.0, "tx": 1000.0},
        ]},
    ], "aps")
    assert busy_ap["name"] == "Hall"
    assert busy_ap["in"] == [None, 500]
    assert busy_ap["out"] == [None, 100]
    assert switch_throughput([{"t": 1.0, "aps": []}], "aps") is None
    summed = switch_throughput([
        {"t": 0.0, "switches": [{"id": "a", "name": "A", "rx": 0.0, "tx": 0.0}, {"id": "b", "name": "B", "rx": 0.0, "tx": 0.0}]},
        {"t": 10.0, "switches": [{"id": "a", "name": "A", "rx": 100.0, "tx": 50.0}, {"id": "b", "name": "B", "rx": 400.0, "tx": 50.0}]},
    ], total=True)
    assert summed["name"] == "All switches"
    assert summed["in"] == [None, 50]
    assert summed["out"] == [None, 10]
    assert len(summed["in"]) == 2
    lagged = switching_graph([
        {"name": "Core", "mac": "c0", "type": "usw", "state": 1, "port_table": [{"port_idx": 15, "aggregate_members": [15, 16]}]},
        {"name": "Edge", "mac": "e0", "type": "usw", "state": 1, "uplink": {"uplink_mac": "c0", "port_idx": 7, "uplink_remote_port": 15, "speed": 2000},
         "port_table": [{"port_idx": 7, "aggregate_members": [7, 8]}]},
    ])
    assert lagged["edges"][0]["lag"] == 2 and lagged["edges"][0]["members"] == [7, 8] and lagged["edges"][0]["far_members"] == [15, 16]
    port_only = switching_graph([{"name": "Mini", "mac": "mm", "type": "usw", "state": 1, "port_table": [{"up": True, "rx_bytes": 100, "tx_bytes": 40}, {"up": False, "rx_bytes": 5, "tx_bytes": 5}]}])
    assert port_only["counters"] == [{"id": "mm", "name": "Mini", "model": "", "rx": 105.0, "tx": 45.0, "ports": {}}]
    hooked = present_unifi([], [{"name": "Mini", "mac": "mm", "type": "usw", "state": 1, "port_table": [{"port_idx": 2, "up": True, "name": "Port 2"}]}],
                           [{"hostname": "desk", "ip": "10.0.0.9", "mac": "ab:cd", "sw_mac": "mm", "sw_port": 2, "is_wired": True}], "u")
    assert hooked["switching"]["attachments"] == [{"name": "desk", "ip": "10.0.0.9", "mac": "ab:cd", "sw": "mm", "port": "2"}]
    info = port_info({"port_table": [
        {"port_idx": 2, "up": False, "name": "Port 2"},
        {"port_idx": 1, "up": True, "speed": 1000, "full_duplex": True, "poe_power": "4.20", "rx_bytes": 2048, "tx_bytes": 0, "name": "Desk"},
    ]})
    assert info[0] == {"idx": "1", "name": "Desk", "up": True, "speed": 1000, "duplex": "full", "poe": "4.2 W", "rx": "2.0 KB", "tx": "0 B"}
    assert info[1] == {"idx": "2", "up": False}
    assert client_extras({"name": "desk", "hostname": "desk-pc", "oui": "Apple", "vlan": 20, "uptime": 7200}) == {"host": "desk-pc", "vendor": "Apple", "vlan": "20", "up_for": "2h 0m"}
    SWITCH_HISTORY.clear()
    recorded = with_switch_history(wan_down)
    assert "counters" not in recorded["switching"]
    assert recorded["switching"]["throughput"]["name"] == "All switches"
    assert recorded["switching"]["throughput"]["in"] == [None]
    SWITCH_HISTORY.clear()
    off = present_dns({}, {"dnsmasq": {"enabled": "0"}}, {}, {}, {}, {}, {}, "fw.lan")
    assert off["tone"] == "idle"
    assert off["status_label"] == "Not enabled"
    assert off["headline"] == "Off"
    missing = present_dns({}, {}, {}, {}, {}, {}, {"status": "This firmware has no such path"}, "fw.lan")
    assert missing["status_label"] == "Not installed"
    denied = present_dns({}, {}, {}, {}, {}, {}, {"status": "Missing permission for this read"}, "fw.lan")
    assert denied["status_label"] == "No permission"
    running = present_dns(
        {"status": "running"},
        {"dnsmasq": {"enabled": "1", "port": "53"}},
        {"rows": [{"hostname": "desktop", "address": "192.168.1.10", "hwaddr": "00:11:22:33:44:55", "if_descr": "LAN", "is_reserved": "1"}]},
        {"rows": [{"host": "printer", "domain": "lan", "ip": "192.168.1.20"}]},
        {"rows": [{"%interface": "LAN", "start_addr": "192.168.1.100", "end_addr": "192.168.1.200"}]},
        {"rows": [{"domain": "example.com", "server": "192.0.2.1"}]},
        {},
        "fw.lan",
    )
    assert running["headline"] == "1"
    assert running["tone"] == "ok"
    assert running["product"] == "Dnsmasq"
    assert running["groups"][0]["rows"][0]["state"] == "Reserved"
    assert running["groups"][2]["rows"][0]["name"] == "printer.lan"
    assert running["groups"][3]["rows"][0]["meta"] == "192.0.2.1"
    assert running["manage"] is True
    assert host_kind({"host": "printer", "hwaddr": ""}) == "record"
    assert host_kind({"host": "phone", "hwaddr": "00:11:22:33:44:55"}) == "reservation"
    assert running["sections"]["records"][0]["host"] == "printer"
    assert running["sections"]["records"][0]["hwaddr"] == ""
    assert running["sections"]["reservations"] == []
    assert running["counts"]["records"] == 1
    assert off.get("manage") is not True
    stopped = present_dns({"status": "stopped"}, {"dnsmasq": {"enabled": "1"}}, {}, {}, {}, {}, {}, "fw.lan")
    assert stopped["tone"] == "bad"
    ha_on = present_ha(
        [{"rows": [
            {"vhid": "1", "interface": "lan", "address": "192.168.1.1/24", "status": "MASTER"},
            {"vhid": "2", "interface": "opt1", "address": "10.0.0.1/24", "status": "BACKUP"},
        ]}],
        False,
    )
    assert ha_on["enabled"] is True
    assert ha_on["figure"]["value"] == "Master"
    assert ha_on["rows"][0]["tone"] == "ok"
    assert ha_on["rows"][1]["state"] == "Backup"
    ha_split = present_ha(
        [{"rows": [
            {"vhid": "1", "interface": "lan", "address": "192.168.1.1/24", "status": "MASTER"},
            {"vhid": "1", "interface": "lan", "address": "192.168.1.1/24", "status": "INIT"},
        ]}],
        False,
    )
    assert ha_split["disagree"] is True
    assert ha_split["figure"]["tone"] == "warn"
    ha_off = present_ha([{"status": "disabled", "rows": []}], False)
    assert ha_off["enabled"] is False
    assert ha_off["figure"]["value"] == "Off"
    assert ha_off["note"] == "HA not enabled"
    ha_denied = present_ha([], True)
    assert "Status: Interfaces" in ha_denied["note"]
    sync_payload = {"hasync": {"synchronizetoip": "192.0.2.2", "pfsyncpeerip": "192.0.2.2", "username": "root", "password": "s3cret-value"}}
    vip_rows = [{"rows": [{"vhid": "1", "subnet": "192.0.2.22", "status": "MASTER"}]}]
    assert discover_peer(True, sync_payload, vip_rows, "fw-pri.example") == "192.0.2.2"
    assert "s3cret-value" not in discover_peer(True, sync_payload, vip_rows, "fw-pri.example")
    assert discover_peer(True, {"hasync": {"synchronizetoip": "192.0.2.22", "pfsyncpeerip": "192.0.2.2"}}, vip_rows, "fw-pri.example") == "192.0.2.2"
    assert discover_peer(False, sync_payload, vip_rows, "fw-pri.example") == ""
    assert discover_peer(True, {"hasync": {"synchronizetoip": "0.0.0.0", "pfsyncpeerip": ""}}, [], "fw-pri.example") == ""
    assert discover_peer(True, {"hasync": {"synchronizetoip": "10.0.0.5"}}, [], "10.0.0.5") == ""
    assert discover_peer(True, {"hasync": {"pfsyncpeerip": "10.1.1.2"}}, [], "10.0.0.1") == "10.1.1.2"
    assert discover_peer(True, {"hasync": {}}, [{"pfsyncpeerip": "10.1.1.2"}], "10.0.0.1") == "10.1.1.2"
    assert discover_peer(True, {"hasync": {"disablepreempt": "0"}}, [], "fw-pri.example") == ""
    assert discover_peer(True, sync_payload, [], "fw.example", {"192.0.2.2"}) == ""
    peer = present_peer(
        "192.0.2.2",
        {"name": "fw-sec.example", "versions": ["OPNsense 26.7.10-amd64"]},
        {"memory": {"used": 50, "total": 100}},
        {"uptime": "4 days, 12:00:00"},
        [{"rows": [{"vhid": "1", "subnet": "10.0.0.1", "status": "BACKUP"}]}],
        False,
        [],
        7.5,
    )
    assert peer["ok"] is True and peer["tone"] == "ok" and peer["role"] == "Backup"
    assert peer["cpu"] == "7.5%" and peer["memory"] == "50%" and peer["uptime"] == "4d 12h"
    assert peer["disk"] == "" and peer["states"] == "" and peer["gateways"] == ""
    assert peer["name"] == "fw-sec.example"
    rich = present_peer(
        "192.0.2.2",
        {"name": "fw-sec.example", "versions": ["OPNsense 26.7.10-amd64"]},
        {"memory": {"used": 55, "total": 100}},
        {"uptime": "4 days, 12:00:00", "loadavg": "0.96, 0.81, 0.75"},
        [{"rows": [{"vhid": "1", "subnet": "10.0.0.1", "status": "BACKUP"}]}],
        False,
        [],
        16,
        [{"name": "WAN", "status": "none"}, {"name": "WAN2", "status": "down"}],
        {"devices": [{"mountpoint": "/", "used_pct": 8}]},
        {"current": "900", "limit": "400000"},
    )
    assert rich["cpu"] == "16%" and rich["memory"] == "55%" and rich["disk"] == "8%"
    assert rich["gateways"] == "1/2" and rich["states"] == "900" and rich["load"] == "0.96"
    assert rich["cpu"] != "11%"
    assert "s3cret-value" not in json.dumps(peer)
    quiet_page = {
        "tone": "ok",
        "ok": True,
        "host": "fw-pri.example",
        "figures": [{"label": "CPU", "value": "11%"}, {"label": "Memory", "value": "33.7%"}, {"label": "Uptime", "value": "4d 11h"}],
        "details": ["OPNsense 26.7.10-amd64"],
    }
    missed = present_peer("192.0.2.2", {}, {}, {}, [], False, ["Timed out"], None)
    with_peer_nodes(quiet_page, {"enabled": True, "figure": {"value": "Master", "tone": "ok"}}, missed)
    assert quiet_page["tone"] == "ok" and quiet_page["ok"] is True
    assert quiet_page["nodes"][0]["label"] == "Configured firewall"
    assert quiet_page["nodes"][0]["role"] == "Master"
    assert quiet_page["nodes"][1]["tone"] == "warn" and quiet_page["nodes"][1]["hint"] == "Timed out"
    assert show_discovered(peer, "fw-pri.example") is True
    assert show_discovered(peer, "fw-sec.example") is False
    logged = present_firewall_log(
        [{"action": "block", "interface": "wan", "src": "203.0.113.8", "srcport": "51514", "dst": "198.51.100.10", "dstport": "443", "protoname": "tcp", "timestamp": "2026-11-29T12:00:02"},
         {"act": "pass", "interface": "lan", "src": "192.168.1.20", "dst": "1.1.1.1", "protoname": "udp", "timestamp": "2026-11-29T12:00:09"}],
        "",
    )
    assert logged["rows"][0]["state"] == "pass"
    assert logged["rows"][0]["tone"] == "ok"
    assert "198.51.100.10:443" in logged["rows"][1]["name"]
    assert present_firewall_log({}, "Missing permission for this read")["note"].startswith("The key needs Diagnostics")

    firewall = present_opnsense(
        [{"name": "WAN", "status": "none", "status_translated": "Online", "delay": "8.4 ms", "loss": "0.0 %"}],
        {"cpu": {"used": "12"}, "memory": {"used": 4, "total": 10}, "uptime": "3600"},
        {"product_version": "25.7"},
        "fw.lan",
    )
    assert firewall["headline"] == "8.4"
    assert firewall["tone"] == "ok"
    assert firewall["stats"][0]["value"] == "12%"

    down = present_opnsense(
        [{"name": "WAN", "status": "down", "status_translated": "Offline", "delay": "~", "loss": "~"}],
        {},
        {},
        "fw.lan",
    )
    assert down["tone"] == "bad"
    assert summarize({"opnsense": down})["label"] == "Degraded"
    assert summarize({"opnsense": down_card("Firewall", "OPNsense", "ms", "fw.lan", "Timed out")})["label"] == "Degraded"

    quiet_fw = present_opnsense(
        [{"name": "WAN_PPPOE", "status": "none", "delay": "~", "loss": "~"}],
        {"memory": {"used": 28, "total": 100}},
        {"name": "fw-pri.example", "versions": ["OPNsense 26.7.10-amd64", "FreeBSD 15.1"]},
        "fw.example",
        clock={"uptime": "4 days, 04:00:45", "loadavg": "0.59, 0.52, 0.46"},
        disk={"devices": [{"mountpoint": "/", "used_pct": 3, "device": "zroot"}]},
        states={"current": "2106", "limit": "797400"},
        interfaces=[
            {"identifier": "lan", "description": "LAN", "device": "igc0", "enabled": True, "status": "up", "is_physical": True, "statistics": {"bytes received": "1024", "bytes transmitted": "2048"}},
            {"identifier": "lo0", "description": "Loopback", "device": "lo0", "enabled": True, "status": "up", "statistics": {"bytes received": "1", "bytes transmitted": "1"}},
            {"identifier": "", "description": "Unassigned Interface", "device": "igc2", "enabled": None, "status": "no carrier", "is_physical": True, "statistics": {"bytes received": "0", "bytes transmitted": "0"}},
        ],
        cpu_used=10,
    )
    assert quiet_fw["tone"] == "ok"
    assert quiet_fw["groups"][0]["rows"][0]["meta"] == "not monitored"
    assert quiet_fw["groups"][0]["rows"][0]["state"] == "Online"
    assert quiet_fw["groups"][0]["rows"][0]["tone"] == "ok"
    assert quiet_fw["host"] == "fw-pri.example"
    pri = configured_node(quiet_fw, "Master", "ok", "fw.example")
    assert pri["gateways"] == "1/1" and pri["cpu"] == "10%" and pri["disk"] == "3%"
    assert pri["uptime"] == "4d 4h" and pri["load"] == "0.59" and pri["states"] == "2106"
    assert pri["states_unit"] == "of 797400"
    assert pri["address"] == "fw.example"
    assert "26.7.10-amd64" in quiet_fw["details"][0]
    assert any(item["label"] == "States" and item["value"] == "2106" for item in quiet_fw["figures"])
    assert any(item["label"] == "Load" and item["value"] == "0.59" for item in quiet_fw["figures"])
    assert any(item["label"] == "Uptime" and item["value"] == "4d 4h" for item in quiet_fw["figures"])
    assert any(item["label"] == "Latency" for item in quiet_fw["figures"]) is False
    assert quiet_fw["meters"][2]["text"] == "3%"
    assert quiet_fw["meters"][0]["text"] == "10%"
    iface_names = [row["name"] for row in quiet_fw["groups"][1]["rows"]]
    assert iface_names[0] == "LAN"
    assert "Loopback" not in iface_names
    assert "igc2" in iface_names
    assert quiet_fw["groups"][1]["rows"][0]["meta"] == "igc0 · 1.0 KB in · 2.0 KB out"
    assert next(row for row in quiet_fw["groups"][1]["rows"] if row["name"] == "igc2")["tone"] == "idle"
    assert summarize({"opnsense": quiet_fw, "dns": off})["label"] == "All quiet"

    storage = present_unas(
        {"pools": [{"number": 1, "preferLevel": "raid1", "status": "fullyOperational", "capacity": 1000, "usage": 250}], "disks": [{"slotId": "1", "model": "WDC", "state": "optimal", "temperature": 41}]},
        {"name": "nas", "model": "UNAS Pro", "cpu": {"currentLoad": 7, "temperature": 48}, "memory": {"total": 100, "available": 40}},
        [{"name": "media", "status": "ok", "usage": 100, "quota": 400}],
        {"receiveKBPS": 1024},
        "unas.lan",
    )
    assert storage["headline"] == "25"
    assert storage["host"] == "nas · UNAS Pro"
    assert storage["groups"][0]["rows"][0]["name"] == "Bay 1"
    assert storage["groups"][1]["rows"][0]["name"] == "media"
    assert storage["bays"] == [{"slot": 1, "model": "WDC", "temp": "41°", "state": "Optimal", "tone": "ok"}]
    assert storage["ports"] == []
    wan_only = present_unifi(
        [{"subsystem": "wan", "status": "down"}],
        [{"name": "Rack", "type": "usw", "state": 1}, {"name": "Loft", "type": "uap", "state": 1}],
        [],
        "unifi.example",
    )
    assert wan_only["tone"] == "ok" and wan_only["ok"] is True
    assert wan_only["status_label"] != "WAN down"
    assert wan_only["wan_status"] == "down"
    assert summarize({"unifi": wan_only, "opnsense": quiet_fw, "dns": off, "unas": storage})["label"] == "All quiet"
    for health in ([], [{"subsystem": "wan"}], [{"subsystem": "wan", "status": "error"}]):
        ignored = present_unifi(health, [{"name": "Rack", "type": "usw", "state": 1}], [], "unifi.example")
        assert ignored["tone"] == "ok" and ignored["status_label"] != "WAN down"
        assert summarize({"unifi": ignored, "opnsense": quiet_fw})["label"] == "All quiet"
    offline_unifi = present_unifi(
        [{"subsystem": "wan", "status": "down"}],
        [{"name": "Rack", "type": "usw", "state": 0}],
        [],
        "unifi.example",
    )
    assert offline_unifi["status_label"] == "Device offline"
    assert summarize({"unifi": offline_unifi, "opnsense": quiet_fw})["label"] == "Degraded"
    assert summarize({"unifi": down_card("Network", "UniFi", "clients", "unifi.example", "Timed out"), "opnsense": quiet_fw})["label"] == "Needs a look"
    empty_pi = present_pihole({}, "pi.hole")
    assert empty_pi["configured"] is True and empty_pi["ok"] is True and empty_pi["tone"] == "idle"
    assert empty_pi["allow"] == [] and empty_pi["deny"] == [] and empty_pi["records"] == []
    assert summarize({"opnsense": quiet_fw, "pihole": empty_pi})["label"] == "All quiet"
    assert summarize({"opnsense": quiet_fw, "pihole": down_card("DNS", "Pi-hole", "queries", "pi.hole", "Timed out")})["label"] == "Needs a look"
    parsed = pihole_from_v6(
        {"queries": {"total": 10, "blocked": 2, "percent_blocked": 20}},
        {"blocking": "enabled"},
        {"domains": [
            {"domain": "ok.example", "type": "allow", "kind": "exact"},
            {"domain": "ads.example", "type": "deny", "kind": "exact"},
        ]},
        {"config": {"dns": {"hosts": ["192.168.1.9 nas.lan"]}}},
        True,
    )
    shown = present_pihole(parsed, "pi.hole")
    assert shown["tone"] == "ok"
    assert shown["queries"] == 10 and shown["blocked"] == 2 and shown["percent"] == 20.0
    assert shown["allow"] == ["ok.example"] and shown["deny"] == ["ads.example"]
    assert shown["records"] == [{"ip": "192.168.1.9", "host": "nas.lan"}]
    assert shown["local_dns"] is True and shown["api"] == "v6"
    no_hosts = pihole_from_v6(
        {"queries": {"total": 0, "blocked": 0, "percent_blocked": 0}},
        {"blocking": "disabled"},
        {"domains": []},
        {},
        False,
    )
    assert no_hosts["local_dns"] is False and no_hosts["allow"] == [] and no_hosts["records"] == []
    v5 = pihole_from_v5(
        {"dns_queries_today": "4", "ads_blocked_today": "1", "ads_percentage_today": "25", "status": "enabled"},
        {"data": ["a.example"]},
        {"data": []},
        {"data": [["h.lan", "192.0.2.8"]]},
        True,
    )
    assert v5["api"] == "v5" and v5["queries"] == 4 and v5["allow"] == ["a.example"] and v5["deny"] == []
    assert v5["records"] == [{"host": "h.lan", "ip": "192.0.2.8"}]
    assert str(PiholeError("Not this API", 404)) == "Not this API"
    try:
        clean_connection("pihole", {"url": "https://pi.hole"})
        raise AssertionError("pihole secret")
    except ValueError as exc:
        assert "password" in str(exc).lower() or "key" in str(exc).lower()
    linked = present_unas(
        {"pools": [], "disks": []},
        {
            "name": "nas",
            "model": "UNAS Pro",
            "networkInterfaces": [
                {"interface": "ethernet", "interfaceName": "enp0s1", "connected": False, "mac": "aa:bb:cc:dd:ee:ff", "address": "192.0.2.10"},
                {"interface": "sfp+", "interfaceName": "enp0s2", "connected": True, "linkSpeed": "10 GbE", "mac": "11:22:33:44:55:66", "address": "192.0.2.11"},
                {"interface": "other", "interfaceName": "mystery0", "connected": True},
            ],
        },
        None,
        None,
        "unas.lan",
    )
    assert linked["ports"] == [
        {"name": "enp0s1", "kind": "ethernet", "face": "rj45", "up": False},
        {"name": "enp0s2", "kind": "sfp+", "face": "sfp", "up": True},
        {"name": "mystery0", "kind": "other", "face": "", "up": True},
    ]
    linked_blob = json.dumps(linked["ports"])
    assert "192.0.2" not in linked_blob
    assert "aa:bb" not in linked_blob
    assert "11:22" not in linked_blob
    assert [port["up"] for port in face_ports({
        "networkInterfaces": [
            {"interface": "ethernet", "interfaceName": "enp0s1", "connected": True},
            {"interface": "sfp+", "interfaceName": "enp0s2", "connected": True},
        ]
    })] == [True, True]
    assert [port["up"] for port in face_ports({
        "networkInterfaces": [
            {"interface": "ethernet", "interfaceName": "enp0s1", "connected": False},
            {"interface": "sfp+", "interfaceName": "enp0s2", "connected": False},
        ]
    })] == [False, False]
    shifted = face_bays(
        [
            {"slotId": 0, "model": "A", "state": "optimal"},
            {"slotId": 2, "model": "B", "state": "degraded", "temperature": 44},
            {"slotId": 3, "model": "C", "state": "failed"},
            {"slotId": 4, "model": "D", "state": "empty"},
        ]
    )
    assert [bay["slot"] for bay in shifted] == [1, 3, 4]
    assert [bay["tone"] for bay in shifted] == ["ok", "warn", "bad"]
    kept = face_bays(
        [
            {"slotId": "1", "model": "A", "state": "optimal"},
            {"slotId": "8", "model": "D", "state": "optimal"},
            {"slotId": "6", "model": "B", "state": "faulted"},
        ]
    )
    assert [(bay["slot"], bay["tone"]) for bay in kept] == [(1, "ok"), (6, "bad")]
    blank = assemble_status([])
    assert blank["sources"]["unas"]["configured"] is False
    assert blank["summary"]["label"] == "Waiting on credentials"
    assert blank["updated"] is None
    stored = assemble_status(
        [
            ("unifi", idle_card("Network", "UniFi", "clients", "x"), "2026-11-29T19:00:00Z"),
            ("opnsense", {"configured": True, "ok": True, "tone": "ok", "nodes": [{"kind": "discovered", "name": "fw-sec.example"}]}, "2026-11-29T19:00:01Z"),
            ("dns", idle_card("DNS & DHCP", "Dnsmasq", "leases", "x"), "2026-11-29T19:00:00Z"),
            ("unas", idle_card("Storage", "UNAS Pro", "% used", "x"), "2026-11-29T19:00:00Z"),
            ("peer", {"kind": "discovered", "name": "fw-sec.example"}, "2026-11-29T19:00:01Z"),
        ]
    )
    assert "peer" not in stored["sources"]
    assert stored["sources"]["opnsense"]["nodes"][0]["name"] == "fw-sec.example"
    assert stored["updated"] == "2026-11-29T19:00:01Z"
    assert "s3cret" not in json.dumps(stored)
    asleep = WAKE.is_set()
    wake_poller()
    assert WAKE.is_set() is True
    WAKE.clear()
    assert WAKE.is_set() is asleep
    assert summarize({"unifi": unifi, "opnsense": firewall, "unas": storage})["label"] == "Degraded"
    quiet = dict(unifi)
    quiet["tone"] = "ok"
    assert summarize({"unifi": quiet, "opnsense": firewall, "unas": storage})["label"] == "All quiet"
    assert mask_secret("") == "not set"
    assert mask_secret("abcd1234wxyz") == "••••wxyz"
    assert "abcd1234" not in mask_secret("abcd1234wxyz")
    assert logged["pass"] == 1
    assert logged["block"] == 1
    assert present_firewall_log({}, "Missing permission for this read")["pass"] == 0

    wan = {"id": "igc0", "name": "WAN", "device": "igc0", "physical": True, "rx": 1000.0, "tx": 400.0}
    lan = {"id": "igc1", "name": "LAN", "device": "igc1", "physical": True, "rx": 5000.0, "tx": 5000.0}
    virt = {"id": "vlan09", "name": "VLAN", "device": "vlan09", "physical": False, "rx": 9e12, "tx": 9e12}
    one = firewall_charts([{"t": 100.0, "cpu": 10, "mem": 30.7, "ifaces": [wan, virt]}])
    assert one["cpu"] == [10]
    assert one["memory"] == [30.7]
    assert one["throughput"]["name"] == "WAN"
    assert one["throughput"]["in"] == [None]
    assert one["throughput"]["out"] == [None]
    assert one["throughput"]["in_text"] == ""
    wan_later = dict(wan, rx=3500.0, tx=900.0)
    two = firewall_charts([
        {"t": 100.0, "cpu": 10, "mem": 30, "ifaces": [dict(wan), dict(lan), dict(virt)]},
        {"t": 110.0, "cpu": 12.2, "mem": 31, "ifaces": [wan_later, dict(lan, rx=5100.0, tx=5200.0), dict(virt, rx=virt["rx"] + 1e9)]},
    ])
    assert two["throughput"]["name"] == "WAN"
    assert two["throughput"]["in"] == [None, 250]
    assert two["throughput"]["out"] == [None, 50]
    assert two["throughput"]["in_text"] == "250 B/s"
    rewound = dict(wan_later, rx=10.0, tx=wan_later["tx"] + 1000)
    three = firewall_charts([
        {"t": 100.0, "cpu": 1, "mem": 1, "ifaces": [dict(wan)]},
        {"t": 110.0, "cpu": 1, "mem": 1, "ifaces": [wan_later]},
        {"t": 120.0, "cpu": 1, "mem": 1, "ifaces": [rewound]},
    ])
    assert three["throughput"]["in"][2] is None
    assert three["throughput"]["out"][2] == 100
    only_virt = firewall_charts([
        {"t": 1.0, "cpu": None, "mem": 4, "ifaces": [dict(virt)]},
        {"t": 11.0, "cpu": None, "mem": 4, "ifaces": [dict(virt, rx=virt["rx"] + 1024 * 1024)]},
    ])
    assert only_virt["cpu"] == [None, None]
    assert only_virt["throughput"]["name"] == "VLAN"
    assert only_virt["throughput"]["in"][1] == round(1024 * 1024 / 10, 2)
    assert only_virt["wan"] == ""
    assert "VLAN" in only_virt["note"]
    busy_lan = {"id": "igc0", "name": "LAN", "device": "igc0", "ident": "lan", "physical": True, "rx": 1000.0, "tx": 1000.0}
    quiet_wan = {"id": "pppoe1", "name": "WAN", "device": "pppoe1", "ident": "wan", "physical": False, "rx": 10.0, "tx": 10.0}
    later_lan = dict(busy_lan, rx=busy_lan["rx"] + 5_000_000, tx=busy_lan["tx"] + 5_000_000)
    later_wan = dict(quiet_wan, rx=quiet_wan["rx"] + 100, tx=quiet_wan["tx"] + 40)
    wan_gateways = [{"name": "WAN_PPPOE", "interface": "wan", "ipprotocol": "inet", "defaultgw": True, "disabled": False}]
    picked = firewall_charts(
        [
            {"t": 1.0, "cpu": 1, "mem": 1, "ifaces": [dict(busy_lan), dict(quiet_wan)]},
            {"t": 11.0, "cpu": 1, "mem": 1, "ifaces": [later_lan, later_wan]},
        ],
        wan_gateways,
    )
    assert picked["throughput"]["name"] == "WAN"
    assert picked["throughput"]["id"] == "pppoe1"
    assert picked["wan"] == "pppoe1"
    assert picked["note"] == ""
    assert picked["throughput"]["in"][0] is None
    assert picked["throughput"]["in"][1] == 10
    assert {item["name"] for item in picked["interfaces"]} == {"LAN", "WAN"}
    assert [item["id"] for item in picked["interfaces"]] == ["pppoe1", "igc0"]
    by_name = firewall_charts(
        [
            {"t": 1.0, "cpu": 1, "mem": 1, "ifaces": [dict(busy_lan), dict(quiet_wan)]},
            {"t": 11.0, "cpu": 1, "mem": 1, "ifaces": [later_lan, later_wan]},
        ]
    )
    assert by_name["throughput"]["name"] == "WAN"
    assert gateway_wan_interface(
        [
            {"interface": "opt1", "ipprotocol": "inet6", "defaultgw": True},
            {"interface": "wan", "ipprotocol": "inet", "defaultgw": True, "disabled": False},
        ]
    ) == "wan"
    assert gateway_wan_interface([{"interface": "wan", "defaultgw": True, "disabled": True}, {"interface": "lan", "defaultgw": True}]) == "lan"
    kept = []
    for i in range(34):
        push_sample(kept, {"t": i, "cpu": i, "mem": i, "ifaces": []})
    assert len(kept) == 30
    assert kept[0]["t"] == 4
    assert firewall_charts(kept)["throughput"] is None
    counters = interface_counters([
        {"identifier": "lan", "description": "LAN", "device": "igc0", "enabled": True, "status": "up", "is_physical": True, "statistics": {"bytes received": "1024", "bytes transmitted": "2048"}},
        {"identifier": "lo0", "description": "Loopback", "device": "lo0", "enabled": True, "status": "up", "statistics": {"bytes received": "1", "bytes transmitted": "1"}},
    ])
    assert counters[0]["id"] == "igc0" and counters[0]["physical"] is True and counters[0]["name"] == "LAN"
    assert all(item["id"] != "lo0" for item in counters)
    import tempfile
    previous = hearth.core.CONFIG_PATH
    hearth.core.CONFIG_PATH = Path(tempfile.mkdtemp()) / "hearth.json"
    try:
        saved = save_connection("unifi", {"url": "https://127.0.0.1:9", "api_key": "abcd1234wxyz", "site": "default"})
        assert saved["host"] == "127.0.0.1"
        assert saved["secret"] == "••••wxyz"
        assert "abcd1234wxyz" not in json.dumps(admin_payload())
        assert hearth.core.CONFIG_PATH.stat().st_mode & 0o777 == 0o600
        saved_pi = save_connection("pihole", {"url": "https://pi.hole", "password": "app-secret-1234"})
        assert saved_pi["configured"] is True
        assert saved_pi["secret"] == "••••1234"
        assert "app-secret-1234" not in json.dumps(admin_payload())
        assert delete_connection("pihole")["configured"] is False
        cleared = delete_connection("unifi")
        assert cleared["configured"] is False
        assert "unifi" not in load_store()
    finally:
        hearth.core.CONFIG_PATH = previous
