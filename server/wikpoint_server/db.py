"""SQLite storage. One connection per request; schema created on startup.

SQLite keeps Phase 1 dependency-free. The queries are plain SQL so moving to
Postgres later means swapping the connection, not rewriting the logic.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Iterator

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    code_hash   TEXT PRIMARY KEY,
    label       TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    used_at     REAL,
    device_id   TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    id            TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    label         TEXT NOT NULL,
    hostname      TEXT NOT NULL,
    platform      TEXT NOT NULL,
    os_version    TEXT NOT NULL,
    agent_version TEXT NOT NULL,
    enrolled_at   REAL NOT NULL,
    last_seen     REAL,
    risk_score    INTEGER NOT NULL DEFAULT 0,
    compliance    INTEGER NOT NULL DEFAULT 0,
    retired       INTEGER NOT NULL DEFAULT 0,
    offline_alerted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS posture (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    received_at REAL NOT NULL,
    data        TEXT NOT NULL,
    risk_score  INTEGER NOT NULL DEFAULT 0,
    compliance  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_posture_device ON posture(device_id, received_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,          -- finding | offline | returned
    severity    TEXT NOT NULL,          -- CRITICAL | HIGH | MEDIUM | LOW | INFO
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL,
    created_at  REAL NOT NULL,
    acked_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_alerts_open ON alerts(acked_at, created_at DESC);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    rule_id     TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    resolved_at REAL,
    UNIQUE(device_id, rule_id)
);

CREATE TABLE IF NOT EXISTS commands (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    status      TEXT NOT NULL,          -- pending | sent | done | failed
    created_at  REAL NOT NULL,
    created_by  TEXT NOT NULL,
    sent_at     REAL,
    done_at     REAL,
    result      TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_device ON commands(device_id, status);

CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      REAL NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL,
    detail  TEXT NOT NULL
);
"""


def db_path() -> str:
    return os.environ.get("WIKPOINT_DB", os.path.join(os.getcwd(), "wikpoint.db"))


def connect(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or db_path(), timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Columns added after the first release. Each is applied to an existing database
# only if it is missing, so upgrading never loses data.
_MIGRATIONS = {
    "devices": [
        ("compliance", "INTEGER NOT NULL DEFAULT 0"),
        ("offline_alerted", "INTEGER NOT NULL DEFAULT 0"),
    ],
    "posture": [
        ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
        ("compliance", "INTEGER NOT NULL DEFAULT 0"),
    ],
}


def init_db(path: str | None = None) -> None:
    conn = connect(path)
    try:
        conn.executescript(SCHEMA)
        for table, columns in _MIGRATIONS.items():
            have = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            for name, decl in columns:
                if name not in have:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def audit(conn: sqlite3.Connection, actor: str, action: str, target: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit_log(at, actor, action, target, detail) VALUES (?,?,?,?,?)",
        (time.time(), actor, action, target, detail),
    )
