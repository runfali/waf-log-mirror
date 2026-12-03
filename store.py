# -*- coding: utf-8 -*-
import os
import sqlite3
import time
from config import DATA_DIR, DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    source_id INTEGER,
    created_at INTEGER NOT NULL,
    host TEXT, src_ip TEXT, country TEXT, province TEXT, city TEXT, asn_org TEXT,
    attack_type INTEGER, risk_level INTEGER, action INTEGER, rule_id TEXT,
    policy_name TEXT, url_path TEXT, ja4_fingerprint TEXT, method TEXT,
    status_code INTEGER, query_string TEXT, payload TEXT, req_body TEXT,
    req_header TEXT, rsp_header TEXT, rsp_body TEXT, location TEXT, decode_path TEXT,
    basic_json TEXT, detail_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(attack_type);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
CREATE INDEX IF NOT EXISTS idx_events_risk ON events(risk_level);
CREATE INDEX IF NOT EXISTS idx_events_rule ON events(rule_id);
CREATE TABLE IF NOT EXISTS sync_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sync_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    status TEXT NOT NULL,
    rows INTEGER NOT NULL DEFAULT 0,
    max_ts INTEGER,
    max_source_id INTEGER,
    source_fp TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    range_key TEXT NOT NULL,
    range_label TEXT NOT NULL,
    model TEXT NOT NULL,
    report_json TEXT NOT NULL,
    meta_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_ai_reports_created ON ai_reports(created_at DESC);
"""

def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn

def _ensure_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(%s)" % table)}
    if column not in columns:
        conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, decl))

def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    # 旧版镜像升级：补齐响应字段与数据源指纹，不重建已有数据。
    _ensure_column(conn, "events", "rsp_header", "TEXT")
    _ensure_column(conn, "events", "rsp_body", "TEXT")
    _ensure_column(conn, "events", "source_id", "INTEGER")
    _ensure_column(conn, "events", "basic_json", "TEXT")
    _ensure_column(conn, "events", "detail_json", "TEXT")
    _ensure_column(conn, "sync_runs", "source_fp", "TEXT")
    _ensure_column(conn, "sync_runs", "max_source_id", "INTEGER")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_source_id ON events(source_id)")
    conn.commit()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    for suffix in ("-wal", "-shm"):
        try:
            os.chmod(str(DB_PATH) + suffix, 0o600)
        except OSError:
            pass

def get_state(conn, key: str, default: str = "0") -> str:
    row = conn.execute("SELECT value FROM sync_state WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default

def set_state(conn, key: str, value: str) -> None:
    conn.execute("INSERT INTO sync_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

def get_setting(conn, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default

def set_setting(conn, key: str, value) -> None:
    conn.execute(
        "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (key, str(value), int(time.time())),
    )
    conn.commit()

def ensure_settings(conn, defaults: dict) -> None:
    now = int(time.time())
    conn.executemany(
        "INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES(?,?,?)",
        [(key, str(value), now) for key, value in defaults.items()],
    )
    conn.commit()

def all_settings(conn) -> dict:
    return {row["key"]: row["value"] for row in conn.execute("SELECT key,value FROM settings")}

def reset_mirror(conn: sqlite3.Connection) -> None:
    """Clear the local mirror only; never touches the remote WAF.

    AI reports are derived from the old mirror and must not survive a source
    switch.  secure_delete + VACUUM overwrite freed pages so payloads and
    request/response bodies are not recoverable from the SQLite file.
    """
    try:
        conn.execute("PRAGMA secure_delete=ON")
    except sqlite3.Error:
        pass
    # Explicit transaction: a failure must leave the old mirror intact rather
    # than half-cleared.  BEGIN IMMEDIATE also stops a concurrent writer from
    # interleaving rows while the mirror is being swapped.
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM sync_state")
        conn.execute("DELETE FROM sync_runs")
        conn.execute("DELETE FROM ai_reports")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
    except sqlite3.Error:
        # secure_delete already zeroed deleted cells; a later checkpoint will
        # finish the job if a reader briefly holds the database.
        pass

def prune_events(conn, days: int = 90) -> int:
    """Drop local events older than the retention window. Remote data is untouched."""
    days = max(0, int(days or 0))
    if days <= 0:
        return 0
    cutoff = int(time.time()) - days * 86400
    cur = conn.execute("DELETE FROM events WHERE created_at < ?", (cutoff,))
    conn.commit()
    return cur.rowcount or 0

def prune_ai_reports(conn, keep: int = 40) -> None:
    conn.execute(
        "DELETE FROM ai_reports WHERE id NOT IN "
        "(SELECT id FROM ai_reports ORDER BY id DESC LIMIT ?)",
        (max(1, int(keep)),),
    )
    conn.commit()
