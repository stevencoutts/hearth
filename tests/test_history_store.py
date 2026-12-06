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
