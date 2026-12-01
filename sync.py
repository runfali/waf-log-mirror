#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Incrementally pull SafeLine detect logs into local SQLite. Read-only toward WAF.

The remote source is configured in the console settings page (or seeded from
SSH_HOST on first install).  This process never opens the WAF database for
writing: every psql session starts with default_transaction_read_only=on and
only sends catalog reads plus one COPY (SELECT ...) stream.
"""
import csv
import json
import subprocess
import sys
import threading
import time

try:
    import fcntl
except ImportError:  # development on Windows; production runs on Linux
    fcntl = None

import config
import source
from config import DATA_DIR
from store import (all_settings, connect, get_setting, get_state, init_db, prune_events,
                   set_setting, set_state)

EXPECTED_COLUMNS = len(source.OUTPUT_COLUMNS)
OVERLAP_SECONDS = 3600
BATCH_SIZE = 500
SYNC_STALE_SECONDS = 1800

# COPY can legitimately carry a large payload or request body.  Python's csv
# module defaults to 131072 bytes per field, which used to fail mid-stream.
try:
    csv.field_size_limit(4 * 1024 * 1024)
except OverflowError:
    csv.field_size_limit(1024 * 1024)

UPSERT = """INSERT INTO events (
event_id,created_at,host,src_ip,country,province,city,asn_org,attack_type,risk_level,action,
rule_id,policy_name,url_path,ja4_fingerprint,method,status_code,query_string,payload,req_body,
req_header,location,decode_path,rsp_header,rsp_body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(event_id) DO UPDATE SET created_at=excluded.created_at,host=excluded.host,
src_ip=excluded.src_ip,country=excluded.country,province=excluded.province,city=excluded.city,
asn_org=excluded.asn_org,attack_type=excluded.attack_type,risk_level=excluded.risk_level,
action=excluded.action,rule_id=excluded.rule_id,policy_name=excluded.policy_name,
url_path=excluded.url_path,ja4_fingerprint=excluded.ja4_fingerprint,method=excluded.method,
status_code=excluded.status_code,query_string=excluded.query_string,payload=excluded.payload,
req_body=excluded.req_body,req_header=excluded.req_header,location=excluded.location,
decode_path=excluded.decode_path,rsp_header=excluded.rsp_header,rsp_body=excluded.rsp_body"""


def _int(value, default=0):
    try:
        return int(str(value).strip())
    except Exception:
        try:
            return int(float(str(value).strip()))
        except Exception:
            return default


def _row(values):
    if len(values) != EXPECTED_COLUMNS:
        raise source.SourceError("CSV 列数异常：期望 %s，实际 %s" % (EXPECTED_COLUMNS, len(values)))
    created = _int(values[1])
    return (
        values[0], created, values[2], values[3], values[4], values[5], values[6], values[7],
        _int(values[8]), _int(values[9]), _int(values[10]), values[11], values[12], values[13],
        values[14], values[15], _int(values[16]), values[17], values[18], values[19],
        values[20], values[21], values[22], values[23], values[24],
    )


def pull(conn, cfg, schema, start_ts):
    proc, wait = source.stream(cfg, schema, start_ts)
    killer = threading.Timer(wait, proc.kill)
    killer.daemon = True
    killer.start()
    rows = 0
    max_ts = 0
    batch = []
    try:
        reader = csv.reader(proc.stdout)
        try:
            header = next(reader)
        except StopIteration:
            err = proc.stderr.read() if proc.stderr else ""
            proc.wait(timeout=5)
            raise source.SourceError("没有返回 CSV 表头：%s" % source._scrub(err, cfg))
        if len(header) != EXPECTED_COLUMNS:
            err = proc.stderr.read() if proc.stderr else ""
            proc.kill()
            raise source.SourceError("CSV 列数异常：表头 %s 列，期望 %s 列：%s" % (
                len(header), EXPECTED_COLUMNS, source._scrub(err, cfg)))
        for raw in reader:
            if not raw or not raw[0]:
                continue
            record = _row(raw)
            max_ts = max(max_ts, record[1])
            batch.append(record)
            rows += 1
            if len(batch) >= BATCH_SIZE:
                conn.executemany(UPSERT, batch)
                conn.commit()
                batch.clear()
        if batch:
            conn.executemany(UPSERT, batch)
            conn.commit()
            batch.clear()
        err = proc.stderr.read() if proc.stderr else ""
        code = proc.wait(timeout=10)
        if code != 0:
            raise source.SourceError("同步进程失败（exit %s）：%s" % (code, source._scrub(err, cfg)))
        return rows, max_ts
    except csv.Error as exc:
        raise source.SourceError("CSV 解析失败（字段过大或格式异常）：%s" % str(exc)[:300])
    finally:
        killer.cancel()
        if proc.poll() is None:
            proc.kill()
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:
                pass


def _schema_from_settings(values):
    raw = values.get("source_schema_json", "")
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except Exception:
        return None
    if not isinstance(data, dict) or not data.get("columns"):
        return None
    return data


def _save_schema(conn, schema, version):
    set_setting(conn, "source_schema_json", json.dumps(schema, ensure_ascii=False, sort_keys=True))
    set_setting(conn, "source_version", version or "")
    set_setting(conn, "source_tested_at", str(int(time.time())))


def _load(conn):
    values = all_settings(conn)
    if not (values.get("source_mode") or "").strip():
        source.seed_settings(conn)
        values = all_settings(conn)
    cfg = source.from_settings(values)
    if not source.configured(cfg):
        raise source.SourceError("数据源未配置，请先在设置页填写连接信息")
    errors = source.validate(cfg)
    if errors:
        raise source.SourceError("；".join(errors))
    return cfg, values


def _start_ts(conn, cfg):
    last = _int(get_state(conn, "last_ts", "0"))
    if last:
        return max(0, last - OVERLAP_SECONDS)
    days = _int(cfg.get("initial_days", 30), 30)
    return max(0, int(time.time()) - days * 86400) if days else 0


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock = open(DATA_DIR / "sync.lock", "w")
    if fcntl is not None:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("sync already running", flush=True)
            return 0
    conn = connect()
    init_db(conn)
    # A process killed with SIGKILL never updates its run row.  Mark abandoned
    # runs as errors so the UI does not report "running" forever.
    conn.execute(
        "UPDATE sync_runs SET finished_at=?, status='error', error=? "
        "WHERE status='running' AND started_at < ?",
        (int(time.time()), "同步进程在完成前退出（超时或被杀）", int(time.time()) - SYNC_STALE_SECONDS),
    )
    conn.commit()
    run_id = None
    rows = 0
    max_ts = 0
    try:
        try:
            cfg, values = _load(conn)
        except source.SourceError as exc:
            if "未配置" in str(exc):
                print("source not configured; skip", flush=True)
                return 0
            raise
        current_fp = source.fingerprint(cfg)
        saved_fp = values.get("source_fingerprint", "")
        if saved_fp and saved_fp != current_fp:
            raise source.SourceError("数据源配置已变化，请在设置页重建本地镜像后再同步")
        state_fp = get_state(conn, "source_fp", "")
        if state_fp and state_fp != current_fp:
            raise source.SourceError("本地镜像属于另一个数据源，请在设置页重建后再同步")
        run_id = conn.execute(
            "INSERT INTO sync_runs(started_at,status,source_fp) VALUES(?,'running',?)",
            (int(time.time()), current_fp),
        ).lastrowid
        conn.commit()
        schema = _schema_from_settings(values)
        if not schema:
            probed = source.inspect(cfg)
            schema = probed["schema"]
            _save_schema(conn, schema, probed.get("server_version", ""))
        start_ts = _start_ts(conn, cfg)
        try:
            rows, max_ts = pull(conn, cfg, schema, start_ts)
        except source.SourceError:
            # A SafeLine upgrade may add or remove optional columns.  Re-probe
            # once and retry; the retry is idempotent because event_id upserts.
            probed = source.inspect(cfg)
            schema = probed["schema"]
            _save_schema(conn, schema, probed.get("server_version", ""))
            rows, max_ts = pull(conn, cfg, schema, start_ts)
        if max_ts:
            set_state(conn, "last_ts", str(max_ts))
        set_state(conn, "source_fp", current_fp)
        set_setting(conn, "source_fingerprint", current_fp)
        conn.execute(
            "UPDATE sync_runs SET finished_at=?,status='success',rows=?,max_ts=? WHERE id=?",
            (int(time.time()), rows, max_ts or None, run_id),
        )
        conn.commit()
        try:
            removed = prune_events(conn, config.EVENT_RETENTION_DAYS)
            if removed:
                print("pruned old events=%s" % removed, flush=True)
        except Exception as exc:
            print("event retention skipped: %s" % str(exc)[:200], file=sys.stderr, flush=True)
        print("sync ok rows=%s max_ts=%s source=%s" % (rows, max_ts, current_fp), flush=True)
        return 0
    except Exception as exc:
        conn.rollback()
        msg = str(exc)[:1800]
        if run_id is not None:
            conn.execute(
                "UPDATE sync_runs SET finished_at=?,status='error',rows=?,max_ts=?,error=? WHERE id=?",
                (int(time.time()), rows, max_ts or None, msg, run_id),
            )
            conn.commit()
        print("sync failed: " + msg, file=sys.stderr, flush=True)
        return 1
    finally:
        conn.close()
        lock.close()


if __name__ == "__main__":
    sys.exit(main())
