import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import types

try:
    import psycopg.types.json  # noqa: F401
except ImportError:  # psycopg only lives in the container; Jsonb just has to pass the sample through
    for name in ("psycopg", "psycopg.types", "psycopg.types.json"):
        sys.modules[name] = types.ModuleType(name)
    sys.modules["psycopg.types.json"].Jsonb = lambda value: value

import app  # noqa: E402


class Conn:
    """Stands in for a Postgres connection: remembers inserts, answers max(t) from them."""

    def __init__(self, stored):
        self.stored = list(stored)
        self.inserted = []
        self.deleted = 0

    def execute(self, sql, params=()):
        self.last = sql
        if sql.startswith("SELECT max(t)"):
            self.result = [max(self.stored) if self.stored else None]
        elif sql.startswith("INSERT"):
            self.inserted.append(params[2])
        elif sql.startswith("DELETE"):
            self.deleted += 1
        return self

    def fetchone(self):
        return self.result


def run(samples, stored):
    keep, app.HISTORY_BUCKETS = app.HISTORY_BUCKETS, {"firewall": samples}
    try:
        conn = Conn(stored)
        app.save_histories(conn)
        return conn
    finally:
        app.HISTORY_BUCKETS = keep


def test_only_new_samples_are_appended():
    conn = run([{"t": 1.0}, {"t": 2.0}, {"t": 3.0}], [1.0, 2.0])
    assert conn.inserted == [3.0]
    assert conn.deleted == 1


def test_empty_table_stores_everything():
    assert run([{"t": 1.0}, {"t": 2.0}, {"nope": 1}], []).inserted == [1.0, 2.0]


def test_roll_keeps_last_counter_and_averages_gauges():
    samples = [
        {"t": 0.0, "cpu": 10, "mem": 50, "ifaces": [{"rx": 100}]},
        {"t": 30.0, "cpu": 30, "mem": 50, "ifaces": [{"rx": 400}]},
        {"t": 60.0, "cpu": 5, "mem": 40, "ifaces": [{"rx": 500}]},
    ]
    rolled = app.roll_samples("firewall", samples, 60)
    assert [r["t"] for r in rolled] == [30.0, 60.0]
    assert rolled[0]["ifaces"] == [{"rx": 400}]
    assert (rolled[0]["cpu"], rolled[0]["cpu_max"]) == (20, 30)
    # a second tier averages the averages but keeps the true peak
    again = app.roll_samples("firewall", rolled + [{"t": 120.0, "cpu": 0, "mem": 0}], 900)
    assert again[0]["cpu_max"] == 30


def test_roll_leaves_counters_only_sources_alone():
    rolled = app.roll_samples("switching", [{"t": 1.0, "switches": ["a"]}, {"t": 2.0, "switches": ["b"]}], 60)
    assert rolled == [{"t": 2.0, "switches": ["b"]}]


def test_shape_history_reuses_the_live_series_code():
    samples = [
        {"t": 0.0, "cpu": 10, "mem": 50, "ifaces": [{"id": "wan", "name": "WAN", "device": "igb0", "physical": True, "rx": 0, "tx": 0}]},
        {"t": 60.0, "cpu": 20, "cpu_max": 40, "mem": 50, "ifaces": [{"id": "wan", "name": "WAN", "device": "igb0", "physical": True, "rx": 6000, "tx": 0}]},
    ]
    shaped = app.shape_history("firewall", samples)
    assert shaped["t"] == [0.0, 60.0]
    assert shaped["cpu_max"] == [10, 40]
    assert shaped["interfaces"][0]["in"][-1] == 100  # 6000 bytes over 60s
    ports = app.shape_history("switching", [
        {"t": 0.0, "switches": [{"id": "s", "rx": 0, "tx": 0, "ports": {"1": [0, 0]}}]},
        {"t": 10.0, "switches": [{"id": "s", "rx": 0, "tx": 0, "ports": {"1": [1000, 0]}}]},
    ])["ports"]
    assert ports["s"]["1"]["in"][-1] == 100
    assert app.shape_history("experience", [{"t": 1.0, "good": 3}])["good"] == [3]
