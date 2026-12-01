# -*- coding: utf-8 -*-
"""WAF Log Mirror: SafeLine read-only console.

A zero-dependency HTTP server: it serves a small SPA and queries a local
SQLite mirror. The mirror is populated by sync.py over SSH; this process never
connects to the production database directly.
"""
import base64
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import math
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import fcntl
except ImportError:  # local Windows preview; the server target is Linux
    fcntl = None

import config
import crypto
import source
from config import ACTION_NAMES, ATTACK_TYPES, RISK_NAMES, rule_label, type_name
from store import (all_settings, connect, ensure_settings, get_setting, init_db,
                   prune_ai_reports, reset_mirror, set_setting)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("safeline-console")

COOKIE = "sl_console"
TZ = timezone(timedelta(hours=8))
LOGIN_WINDOW = 300
LOGIN_MAX = 8
ATTEMPTS = defaultdict(list)
LAST_SYNC_TRIGGER = 0.0
AI_LOCK = threading.Lock()
AI_LAST = 0.0
AI_LAST_USER = ""
SOURCE_LOCK = threading.Lock()
THEMES = ("light", "dark", "system")
SETTINGS_DEFAULTS = {
    "theme": "light",
    "auth_version": "1",
    "ai_enabled": "0",
    "ai_base_url": "",
    "ai_api_key": "",
    "ai_model": "",
    "ai_temperature": "0.2",
    "ai_max_tokens": "1600",
}

STATIC_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'"
    ),
}

def _json_bytes(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def _hash_password(password: str, iterations: int = 260000) -> str:
    salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations).hex()
    return "pbkdf2_sha256$%d$%s$%s" % (iterations, salt, digest)

def _verify_password(stored: str, password: str) -> bool:
    try:
        algo, iterations, salt, digest = (stored or "").split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(calc.hex(), digest)
    except Exception:
        return False

def _password_ok(conn, password: str) -> bool:
    stored = get_setting(conn, "password_hash", "") or config.PASSWORD_HASH
    return _verify_password(stored, password)

def _auth_version(conn) -> int:
    return max(1, _int(get_setting(conn, "auth_version", "1"), 1))

def _sign_session(user: str, version: int) -> str:
    payload = _b64e(json.dumps({"u": user, "v": int(version), "exp": int(time.time()) + config.SESSION_HOURS * 3600},
                               separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(config.SECRET_KEY.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return payload + "." + sig

def _session_cookie(user: str, version: int) -> str:
    return COOKIE + "=" + _sign_session(user, version) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + str(config.SESSION_HOURS * 3600)

def _session_claims(value: str):
    if not value or "." not in value:
        return None
    payload, sig = value.rsplit(".", 1)
    expect = hmac.new(config.SECRET_KEY.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expect):
        return None
    try:
        data = json.loads(_b64d(payload).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        user = str(data.get("u") or "")
        version = int(data.get("v", 0))
        if not user or version <= 0:
            return None
        return {"u": user, "v": version}
    except Exception:
        return None

def _ip_allowed(ip: str) -> bool:
    if not config.ALLOW_CIDRS:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return False
    for cidr in config.ALLOW_CIDRS:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except Exception:
            continue
    return False

def _qs(qs, key, default=""):
    values = qs.get(key)
    return values[0] if values else default

def _int(value, default=0):
    try:
        return int(value)
    except Exception:
        return default

def _float(value, default=0.0):
    try:
        return float(value)
    except Exception:
        return default

def _date_start(text: str):
    try:
        return int(datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=TZ).timestamp())
    except Exception:
        return None

def _date_end(text: str):
    start = _date_start(text)
    return start + 86400 if start is not None else None

def _range_bounds(qs):
    key = _qs(qs, "range", "all").strip() or "all"
    now = int(time.time())
    if key == "24h":
        return now - 86400, None, key
    if key == "7d":
        return now - 7 * 86400, None, key
    if key == "30d":
        return now - 30 * 86400, None, key
    if key == "custom":
        start = _date_start(_qs(qs, "start", "").strip())
        end = _date_end(_qs(qs, "end", "").strip())
        return start, end, key
    return None, None, "all"

def _filters(qs):
    lo, hi, range_key = _range_bounds(qs)
    where, args = [], []
    if lo is not None:
        where.append("created_at >= ?")
        args.append(int(lo))
    if hi is not None:
        where.append("created_at < ?")
        args.append(int(hi))
    host = _qs(qs, "host", "").strip()[:255]
    if host:
        where.append("host = ?")
        args.append(host)
    attack_type = _qs(qs, "attack_type", "").strip()
    if attack_type:
        where.append("attack_type = ?")
        args.append(_int(attack_type, -1))
    risk = _qs(qs, "risk", "").strip()
    if risk:
        where.append("risk_level = ?")
        args.append(_int(risk, -1))
    action = _qs(qs, "action", "").strip()
    if action:
        where.append("action = ?")
        args.append(_int(action, -1))
    src = _qs(qs, "src", "").strip()[:64]
    if src:
        where.append("src_ip = ?")
        args.append(src)
    q = _qs(qs, "q", "").strip()[:120]
    if q:
        like = "%" + q + "%"
        where.append("(url_path LIKE ? OR query_string LIKE ? OR payload LIKE ? OR req_body LIKE ? OR rule_id LIKE ? OR policy_name LIKE ? OR host LIKE ? OR src_ip LIKE ?)")
        args.extend([like] * 8)
    return (" AND ".join(where) if where else "1=1"), args, range_key, lo, hi

def _sort_sql(value: str) -> str:
    return {
        "time_asc": "created_at ASC, event_id ASC",
        "risk_desc": "risk_level DESC, created_at DESC, event_id DESC",
    }.get(value, "created_at DESC, event_id DESC")

def _event_row(row):
    data = dict(row)
    data["attack_type_name"] = type_name(data.get("attack_type"))
    data["risk_name"] = RISK_NAMES.get(_int(data.get("risk_level")), "未知")
    data["action_name"] = ACTION_NAMES.get(_int(data.get("action")), "未知")
    return data

def _sync_info(conn):
    row = conn.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 1").fetchone()
    count = conn.execute("SELECT COUNT(*) AS n, MAX(created_at) AS max_ts FROM events").fetchone()
    latest = dict(row) if row else None
    max_ts = count["max_ts"] if count else None
    return {
        "last": latest,
        "db_count": count["n"] if count else 0,
        "max_ts": max_ts,
        "lag_seconds": max(0, int(time.time()) - max_ts) if max_ts else None,
        "running": bool(latest and latest.get("status") == "running"),
    }

def _source_schema(raw: dict) -> dict:
    try:
        data = json.loads(raw.get("source_schema_json", "") or "{}")
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _source_summary(conn) -> dict:
    raw = all_settings(conn)
    cfg = source.from_settings(raw)
    data = source.public(cfg, raw)
    schema = _source_schema(raw)
    data["fingerprint"] = raw.get("source_fingerprint", "") or source.fingerprint(cfg)
    data["schema_fingerprint"] = schema.get("fingerprint", "")
    data["schema_warnings"] = schema.get("warnings", [])
    data["schema_tables"] = schema.get("tables", {})
    return data


def _source_merge(conn, body: dict):
    """Merge a UI source payload with saved values, without ever logging secrets."""
    raw = all_settings(conn)
    saved = source.from_settings(raw)
    payload = body.get("source") if isinstance(body.get("source"), dict) else body
    cfg = dict(saved)
    text_fields = ("mode", "label", "ssh_host", "ssh_user", "auth", "ssh_key", "container",
                   "db_user", "db_name", "psql_path", "db_host")
    int_fields = ("ssh_port", "db_port", "initial_days", "timeout")
    for key in text_fields:
        if key in payload:
            cfg[key] = str(payload.get(key) or "").strip()
    for key in int_fields:
        if key in payload:
            cfg[key] = _int(payload.get(key), cfg.get(key, 0))
    new_password = False
    password = payload.get("ssh_password")
    if password is not None and str(password) != "":
        cfg["ssh_password"] = str(password)[:500]
        new_password = True
    key_action = ""
    key_text = payload.get("ssh_key_text")
    if key_text is not None:
        text = str(key_text or "").strip()
        if text:
            cfg["ssh_key_text"] = text[:65536]
            key_action = "new"
        elif payload.get("ssh_key_clear"):
            cfg["ssh_key_text"] = ""
            key_action = "clear"
        else:
            cfg["ssh_key_text"] = saved.get("ssh_key_text", "")
    elif payload.get("ssh_key_clear"):
        cfg["ssh_key_text"] = ""
        key_action = "clear"
    if cfg.get("auth") != "key":
        cfg["ssh_key_text"] = ""
    identity_changed = source.fingerprint(cfg) != source.fingerprint(saved)
    if cfg.get("auth") == "password":
        if identity_changed and not new_password:
            cfg["ssh_password"] = ""
        elif not new_password:
            cfg["ssh_password"] = saved.get("ssh_password", "")
    else:
        cfg["ssh_password"] = ""
    return cfg, raw, new_password, identity_changed, key_action


def _settings_write(conn, pairs: dict) -> None:
    now = int(time.time())
    conn.executemany(
        "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        [(key, str(value), now) for key, value in pairs.items()],
    )
    conn.commit()


def _save_source_settings(conn, cfg: dict, probe: dict, new_password: bool, key_action: str = "") -> None:
    pairs = source.to_settings(cfg)
    pairs["source_fingerprint"] = source.fingerprint(cfg)
    pairs["source_schema_json"] = json.dumps(probe["schema"], ensure_ascii=False, sort_keys=True)
    pairs["source_version"] = str(probe.get("server_version", ""))
    pairs["source_tested_at"] = str(int(time.time()))
    if cfg.get("auth") == "password" and new_password:
        pairs["source_ssh_password_enc"] = crypto.encrypt(cfg.get("ssh_password", ""))
    elif cfg.get("auth") != "password":
        pairs["source_ssh_password_enc"] = ""
    if cfg.get("auth") != "key":
        pairs["source_ssh_key_enc"] = ""
    elif key_action == "new":
        pairs["source_ssh_key_enc"] = crypto.encrypt(cfg.get("ssh_key_text", ""))
    elif key_action == "clear":
        pairs["source_ssh_key_enc"] = ""
    _settings_write(conn, pairs)


@contextmanager
def _sync_guard():
    """Hold the same lock sync.py uses while we clear or swap the local mirror."""
    if fcntl is None:
        yield True
        return
    handle = open(config.DATA_DIR / "sync.lock", "a+")
    acquired = False
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except BlockingIOError:
            acquired = False
        yield acquired
    finally:
        if acquired:
            try:
                fcntl.flock(handle, fcntl.LOCK_UN)
            except Exception:
                pass
        handle.close()


def _diagnostics(conn) -> dict:
    raw = all_settings(conn)
    cfg = source.from_settings(raw)
    schema = _source_schema(raw)
    stats = conn.execute(
        "SELECT COUNT(*) n, MIN(created_at) min_ts, MAX(created_at) max_ts, "
        "COALESCE(SUM(CASE WHEN rsp_header IS NOT NULL AND rsp_header != '' THEN 1 ELSE 0 END),0) rsp_header_n, "
        "COALESCE(SUM(CASE WHEN rsp_body IS NOT NULL AND rsp_body != '' THEN 1 ELSE 0 END),0) rsp_body_n "
        "FROM events"
    ).fetchone()
    n = stats["n"] or 0
    types = [dict(r) for r in conn.execute(
        "SELECT attack_type, COUNT(*) n FROM events GROUP BY attack_type ORDER BY n DESC LIMIT 20"
    )]
    for item in types:
        item["name"] = type_name(item.get("attack_type"))
    actions = [dict(r) for r in conn.execute(
        "SELECT action, COUNT(*) n FROM events GROUP BY action"
    )]
    for item in actions:
        item["name"] = ACTION_NAMES.get(_int(item.get("action")), "未知")
    runs = [dict(r) for r in conn.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 12")]
    last_success = conn.execute(
        "SELECT * FROM sync_runs WHERE status='success' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    last_state = conn.execute("SELECT value FROM sync_state WHERE key='last_ts'").fetchone()
    fp_state = conn.execute("SELECT value FROM sync_state WHERE key='source_fp'").fetchone()
    state = {
        "last_ts": _int(last_state["value"], 0) if last_state else 0,
        "source_fp": fp_state["value"] if fp_state else "",
    }
    current_fp = source.fingerprint(cfg)
    warnings = []
    if not source.configured(cfg):
        warnings.append("数据源尚未配置。请在设置页填写连接方式与凭据。")
    if not schema:
        warnings.append("尚未探测远端表结构。保存数据源或点击“重新探测”会生成 schema 指纹。")
    else:
        warnings.extend(schema.get("warnings", []))
    if runs and runs[0].get("status") == "error":
        warnings.append("最近一次同步失败：" + str(runs[0].get("error") or "")[:300])
    if raw.get("source_fingerprint") and raw.get("source_fingerprint") != current_fp:
        warnings.append("当前保存的数据源指纹与配置不一致，请重新保存。")
    if state["source_fp"] and state["source_fp"] != current_fp:
        warnings.append("本地镜像来自另一个数据源，请在设置页重建后再同步。")
    if n == 0:
        warnings.append("本地镜像为空。")
    else:
        max_ts = stats["max_ts"]
        lag = int(time.time()) - max_ts if max_ts else None
        if lag is not None and lag > 900:
            warnings.append("本地镜像最新事件落后约 %s 分钟。" % max(1, lag // 60))
    try:
        db_bytes = os.path.getsize(config.DB_PATH)
    except Exception:
        db_bytes = 0
    return {
        "ok": True,
        "readonly": True,
        "app_version": config.APP_VERSION,
        "source": _source_summary(conn),
        "schema": schema,
        "local": {
            "events": n,
            "min_ts": stats["min_ts"],
            "max_ts": stats["max_ts"],
            "lag_seconds": (int(time.time()) - stats["max_ts"]) if stats["max_ts"] else None,
            "rsp_header_rows": stats["rsp_header_n"] or 0,
            "rsp_body_rows": stats["rsp_body_n"] or 0,
            "rsp_header_pct": round((stats["rsp_header_n"] or 0) * 100.0 / n, 2) if n else 0,
            "rsp_body_pct": round((stats["rsp_body_n"] or 0) * 100.0 / n, 2) if n else 0,
            "db_bytes": db_bytes,
            "types": types,
            "actions": actions,
        },
        "sync": {
            "state": state,
            "runs": runs,
            "last_success": dict(last_success) if last_success else None,
        },
        "warnings": warnings,
    }


def _mask_key(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) <= 4:
        return "••••"
    return "••••••••" + value[-4:]

def _valid_base_url(value: str) -> bool:
    if not value:
        return True
    try:
        parsed = urllib.parse.urlparse(value)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False

def _ai_config(conn) -> dict:
    raw = all_settings(conn)
    ai = {
        "enabled": raw.get("ai_enabled", "0") == "1",
        "base_url": (raw.get("ai_base_url") or "").strip(),
        "api_key": (raw.get("ai_api_key") or "").strip(),
        "model": (raw.get("ai_model") or "").strip(),
        "temperature": max(0.0, min(2.0, _float(raw.get("ai_temperature", "0.2"), 0.2))),
        "max_tokens": max(64, min(8192, _int(raw.get("ai_max_tokens", "1600"), 1600))),
    }
    ai["configured"] = bool(ai["base_url"] and ai["model"] and ai["api_key"])
    return ai

def _public_settings(conn) -> dict:
    raw = all_settings(conn)
    ai = _ai_config(conn)
    theme = raw.get("theme", "light")
    if theme not in THEMES:
        theme = "light"
    return {
        "theme": theme,
        "account": {"username": config.CONSOLE_USER},
        "ai": {
            "enabled": ai["enabled"],
            "configured": ai["configured"],
            "base_url": ai["base_url"],
            "model": ai["model"],
            "temperature": ai["temperature"],
            "max_tokens": ai["max_tokens"],
            "api_key_set": bool(ai["api_key"]),
            "api_key_masked": _mask_key(ai["api_key"]),
        },
        "source": _source_summary(conn),
        "system": {
            "app_version": config.APP_VERSION,
            "readonly": True,
        },
    }

def _range_label(key: str, lo, hi) -> str:
    if key == "24h":
        return "最近 24 小时"
    if key == "7d":
        return "最近 7 天"
    if key == "30d":
        return "最近 30 天"
    if key == "custom":
        def fmt(ts):
            return datetime.fromtimestamp(ts, TZ).strftime("%Y-%m-%d") if ts else "—"
        return fmt(lo) + " 至 " + fmt(hi - 86400 if hi else None)
    return "全部数据"

def _ai_context(conn, qs) -> dict:
    where, args, range_key, lo, hi = _filters(qs)
    row = conn.execute(
        "SELECT COUNT(*) events, COUNT(DISTINCT src_ip) ips, COUNT(DISTINCT host) sites, "
        "COALESCE(SUM(CASE WHEN risk_level=3 THEN 1 ELSE 0 END),0) high, "
        "COALESCE(SUM(CASE WHEN action=1 THEN 1 ELSE 0 END),0) denied, "
        "COUNT(DISTINCT attack_type) types FROM events WHERE " + where, args
    ).fetchone()
    events = row["events"] or 0
    denied = row["denied"] or 0
    kpi = {
        "events": events, "ips": row["ips"] or 0, "sites": row["sites"] or 0,
        "types": row["types"] or 0, "high": row["high"] or 0,
        "denied": denied, "allowed": max(0, events - denied),
        "high_pct": round((row["high"] or 0) * 100.0 / events, 2) if events else 0,
        "denied_pct": round(denied * 100.0 / events, 2) if events else 0,
    }
    types = []
    for item in conn.execute("SELECT attack_type, COUNT(*) n FROM events WHERE " + where + " GROUP BY attack_type ORDER BY n DESC LIMIT 12", args):
        types.append({"name": type_name(item["attack_type"]), "attack_type": item["attack_type"], "n": item["n"]})
    sites = [dict(x) for x in conn.execute("SELECT host, COUNT(*) n FROM events WHERE " + where + " GROUP BY host ORDER BY n DESC LIMIT 12", args)]
    sources = [dict(x) for x in conn.execute(
        "SELECT src_ip, COUNT(*) n, MAX(country) country, MAX(province) province FROM events WHERE " + where + " GROUP BY src_ip ORDER BY n DESC LIMIT 10", args)]
    risk = [dict(x) for x in conn.execute("SELECT risk_level, COUNT(*) n FROM events WHERE " + where + " GROUP BY risk_level ORDER BY risk_level DESC", args)]
    for item in risk:
        item["name"] = RISK_NAMES.get(_int(item["risk_level"]), "未知")
    actions = [dict(x) for x in conn.execute("SELECT action, COUNT(*) n FROM events WHERE " + where + " GROUP BY action", args)]
    for item in actions:
        item["name"] = ACTION_NAMES.get(_int(item["action"]), "未知")
    urls = [dict(x) for x in conn.execute(
        "SELECT host, url_path, COUNT(*) n FROM events WHERE " + where + " GROUP BY host, url_path ORDER BY n DESC LIMIT 12", args)]
    rules = [dict(x) for x in conn.execute(
        "SELECT rule_id, MAX(policy_name) policy_name, MAX(attack_type) attack_type, COUNT(*) n FROM events WHERE " + where + " GROUP BY rule_id ORDER BY n DESC LIMIT 10", args)]
    for item in rules:
        item["name"] = rule_label(item.get("rule_id"), item.get("attack_type"))
    bounds = conn.execute("SELECT MIN(created_at) min_ts, MAX(created_at) max_ts FROM events WHERE " + where, args).fetchone()
    span = (bounds["max_ts"] - bounds["min_ts"]) if bounds and bounds["max_ts"] and bounds["min_ts"] else 0
    bucket = 3600 if span <= 3 * 86400 else 86400
    trend = [dict(x) for x in conn.execute(
        "SELECT ((created_at + 28800) / ?) * ? - 28800 AS t, COUNT(*) n FROM events WHERE " + where + " GROUP BY t ORDER BY t", [bucket, bucket] + args)]
    trend = trend[-90:]
    for item in trend:
        item["label"] = datetime.fromtimestamp(item["t"], TZ).strftime("%m-%d %H:%M" if bucket == 3600 else "%m-%d")
    return {
        "generated_at": int(time.time()),
        "range": {
            "key": range_key, "label": _range_label(range_key, lo, hi),
            "start": lo, "end": hi,
            "data_start": bounds["min_ts"] if bounds else None,
            "data_end": bounds["max_ts"] if bounds else None,
        },
        "kpi": kpi, "types": types, "sites": sites, "sources": sources,
        "risk": risk, "actions": actions, "urls": urls, "rules": rules, "trend": trend,
    }

def _ai_messages(context: dict, focus: str):
    schema = (
        '{"summary":"","findings":[{"title":"","detail":"","evidence":""}],'
        '"recommendations":[{"priority":"P0|P1|P2","action":"","reason":""}],"caveats":[""]}'
    )
    system = (
        "你是 Web 应用安全分析师。只依据用户提供的只读聚合统计做研判，不得编造统计中没有的 IP、站点、数字或攻击事实。"
        "必须区分事实与推断，证据只引用给定数据。建议要具体、可执行，并与数据规模相匹配。"
        "只输出一个 JSON 对象，不要 Markdown 代码块，不要额外解释。JSON 结构：" + schema
    )
    user = "关注点：" + (focus or "整体攻击态势、风险优先级与下一步处置建议") + "\n只读聚合数据：\n" + json.dumps(context, ensure_ascii=False)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]

def _extract_json_object(text: str):
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        return json.loads(text[start:end + 1])
    except Exception:
        return None

def _ai_text(value, limit=1200) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    return str(value).strip()[:limit]

def _normalize_report(content: str) -> dict:
    raw = (content or "").strip()
    obj = _extract_json_object(raw)
    if not isinstance(obj, dict):
        return {
            "summary": raw[:1200] or "模型返回为空",
            "findings": [], "recommendations": [],
            "caveats": ["模型返回内容不是有效 JSON，已按原文展示。"],
            "raw_text": raw[:4000],
        }
    findings = []
    for item in (obj.get("findings") or [])[:8]:
        if not isinstance(item, dict):
            continue
        title = _ai_text(item.get("title"), 160)
        detail = _ai_text(item.get("detail"), 1600)
        evidence = _ai_text(item.get("evidence"), 800)
        if title or detail:
            findings.append({"title": title or "发现", "detail": detail, "evidence": evidence})
    recommendations = []
    for item in (obj.get("recommendations") or [])[:8]:
        if not isinstance(item, dict):
            continue
        priority = _ai_text(item.get("priority"), 8).upper()
        if priority not in ("P0", "P1", "P2"):
            priority = "P2"
        action = _ai_text(item.get("action"), 400)
        reason = _ai_text(item.get("reason"), 800)
        if action:
            recommendations.append({"priority": priority, "action": action, "reason": reason})
    caveats = [_ai_text(x, 500) for x in (obj.get("caveats") or [])[:6] if _ai_text(x, 500)]
    return {
        "summary": _ai_text(obj.get("summary"), 2000) or "模型未给出摘要。",
        "findings": findings, "recommendations": recommendations, "caveats": caveats,
    }

def _public_report(row) -> dict:
    if not row:
        return {}
    try:
        report = json.loads(row["report_json"])
    except Exception:
        report = {"summary": "报告解析失败", "findings": [], "recommendations": [], "caveats": []}
    try:
        meta = json.loads(row["meta_json"] or "{}")
    except Exception:
        meta = {}
    return {
        "id": row["id"], "created_at": row["created_at"],
        "range_key": row["range_key"], "range_label": row["range_label"],
        "model": row["model"], "report": report, "meta": meta,
    }

def _openai_chat(cfg: dict, messages: list, max_tokens=None, temperature=None):
    base = (cfg.get("base_url") or "").rstrip("/")
    if base.endswith("/chat/completions"):
        url = base
    else:
        url = base + "/chat/completions"
    payload = {
        "model": cfg.get("model"),
        "messages": messages,
        "temperature": cfg.get("temperature", 0.2) if temperature is None else temperature,
        "max_tokens": int(max_tokens or cfg.get("max_tokens", 1600)),
    }
    request = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"), method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": "Bearer " + str(cfg.get("api_key") or ""),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=config.AI_TIMEOUT_SECONDS) as response:
            raw = response.read(4 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(4096).decode("utf-8", "replace")
        except Exception:
            pass
        detail = re.sub(r"\s+", " ", detail).strip()[:300]
        raise RuntimeError("模型接口返回 HTTP %s%s" % (exc.code, ("：" + detail) if detail else ""))
    except urllib.error.URLError as exc:
        raise RuntimeError("连接模型接口失败：%s" % (str(exc.reason)[:200],))
    except Exception as exc:
        raise RuntimeError("调用模型接口失败：%s" % (str(exc)[:200],))
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise RuntimeError("模型接口返回的不是 JSON")
    content = ""
    try:
        content = data["choices"][0]["message"]["content"]
    except Exception:
        content = ""
    if isinstance(content, list):
        content = "".join(str(part.get("text", "")) if isinstance(part, dict) else str(part) for part in content)
    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("模型返回了空内容")
    return content, data

class Handler(BaseHTTPRequestHandler):
    server_version = "WAFLogMirror/1.3.2"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        LOG.info("%s - %s", self.address_string(), fmt % args)

    def _send(self, status, body: bytes, content_type: str, headers=None, cache="no-store"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj, headers=None, cache="no-store"):
        self._send(status, _json_bytes(obj), "application/json; charset=utf-8", headers, cache)

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()

    def _cookie_user(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get(COOKIE)
        claims = _session_claims(morsel.value) if morsel else None
        if not claims:
            return None
        try:
            conn = connect()
            try:
                if str(claims["v"]) != str(_auth_version(conn)):
                    return None
            finally:
                conn.close()
        except Exception:
            return None
        return claims["u"]

    def _require_api(self):
        if not _ip_allowed(self.client_address[0]):
            self._json(403, {"error": "forbidden", "message": "来源地址不在允许范围"})
            return None
        user = self._cookie_user()
        if not user:
            self._json(401, {"error": "unauthorized", "message": "请先登录"})
            return None
        return user

    def _serve_static(self, path):
        rel = path[len("/static/"):]
        if not rel or ".." in Path(rel).parts or rel.startswith("/"):
            return self._json(404, {"error": "not_found"})
        file = (config.STATIC_DIR / rel).resolve()
        if config.STATIC_DIR.resolve() not in file.parents or not file.is_file():
            return self._json(404, {"error": "not_found"})
        ctype = STATIC_TYPES.get(file.suffix.lower(), "application/octet-stream")
        self._send(200, file.read_bytes(), ctype, cache="public, max-age=3600")

    def _serve_page(self, name, cache="no-store"):
        file = config.STATIC_DIR / name
        if not file.is_file():
            return self._json(404, {"error": "not_found"})
        self._send(200, file.read_bytes(), "text/html; charset=utf-8", cache=cache)

    def do_GET(self):
        if not _ip_allowed(self.client_address[0]):
            return self._json(403, {"error": "forbidden"})
        parsed = urllib.parse.urlparse(self.path)
        path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if path == "/healthz":
            return self._json(200, {"ok": True, "service": "safeline-console"})
        if path == "/login":
            if self._cookie_user():
                return self._redirect("/")
            return self._serve_page("login.html")
        if path == "/logout":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.send_header("Set-Cookie", COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path.startswith("/static/"):
            return self._serve_static(path)
        if path in ("/", "/logs", "/rules", "/ai", "/settings", "/diagnostics"):
            if not self._cookie_user():
                return self._redirect("/login")
            return self._serve_page("index.html")
        if not path.startswith("/api/"):
            return self._json(404, {"error": "not_found"})

        user = self._require_api()
        if not user:
            return
        try:
            conn = connect()
            try:
                if path == "/api/overview":
                    return self._overview(conn, qs)
                if path == "/api/meta":
                    return self._meta(conn)
                if path == "/api/logs":
                    return self._logs(conn, qs)
                if path == "/api/rules":
                    return self._rules(conn)
                if path == "/api/settings":
                    return self._json(200, {"settings": _public_settings(conn)})
                if path == "/api/diagnostics":
                    return self._json(200, _diagnostics(conn))
                if path == "/api/ai/latest":
                    return self._ai_latest(conn)
                if path == "/api/sync/status":
                    return self._json(200, _sync_info(conn))
                if path == "/api/export":
                    return self._export(conn, qs)
                if path.startswith("/api/log/"):
                    return self._detail(conn, path[len("/api/log/"):])
            finally:
                conn.close()
            return self._json(404, {"error": "not_found"})
        except BrokenPipeError:
            return
        except Exception as exc:
            LOG.exception("api error %s", path)
            return self._json(500, {"error": "internal", "message": str(exc)[:300]})

    def do_POST(self):
        if not _ip_allowed(self.client_address[0]):
            return self._json(403, {"error": "forbidden"})
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/login":
            return self._login()
        user = self._require_api()
        if not user:
            return
        if path == "/api/logout":
            self.send_response(204)
            self.send_header("Set-Cookie", COOKIE + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/api/sync":
            return self._trigger_sync()
        if path == "/api/settings":
            return self._settings_save(user)
        if path == "/api/source/test":
            return self._source_test()
        if path == "/api/source":
            return self._source_save()
        if path == "/api/source/rebuild":
            return self._source_rebuild()
        if path == "/api/diagnostics/probe":
            return self._diagnostics_probe()
        if path == "/api/settings/password":
            return self._password_change(user)
        if path == "/api/ai/test":
            return self._ai_test()
        if path == "/api/ai/analyze":
            return self._ai_analyze(user)
        return self._json(404, {"error": "not_found"})

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except Exception:
            length = 0
        if length <= 0 or length > 65536:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def _login(self):
        ip = self.client_address[0]
        now = time.time()
        ATTEMPTS[ip] = [t for t in ATTEMPTS[ip] if now - t < LOGIN_WINDOW]
        if len(ATTEMPTS[ip]) >= LOGIN_MAX:
            return self._json(429, {"error": "too_many", "message": "尝试次数过多，请稍后再试"})
        body = self._read_body() or {}
        username = str(body.get("username") or "")
        password = str(body.get("password") or "")
        conn = connect()
        try:
            valid = username == config.CONSOLE_USER and _password_ok(conn, password)
            version = _auth_version(conn)
        finally:
            conn.close()
        if not valid:
            ATTEMPTS[ip].append(now)
            return self._json(401, {"error": "invalid_credentials", "message": "账号或密码不正确"})
        ATTEMPTS.pop(ip, None)
        return self._json(200, {"ok": True}, {"Set-Cookie": _session_cookie(username, version)})

    def _spawn_sync(self):
        env = os.environ.copy()
        env["SAFELINE_DATA_DIR"] = str(config.DATA_DIR)
        subprocess.Popen(
            [sys.executable, str(config.SYNC_SCRIPT)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def _trigger_sync(self, force=False):
        global LAST_SYNC_TRIGGER
        now = time.time()
        if not force and now - LAST_SYNC_TRIGGER < 20:
            return self._json(202, {"ok": True, "message": "同步任务已在运行"})
        try:
            conn = connect()
            try:
                raw = all_settings(conn)
                if not source.configured(source.from_settings(raw)):
                    return self._json(400, {"ok": False, "message": "数据源尚未配置，请先在设置页填写"})
                info = _sync_info(conn)
            finally:
                conn.close()
            if info["running"]:
                return self._json(202, {"ok": True, "message": "同步任务正在运行"})
        except Exception:
            pass
        self._spawn_sync()
        LAST_SYNC_TRIGGER = now
        return self._json(202, {"ok": True, "message": "同步已开始"})

    def _source_test(self):
        body = self._read_body()
        if not isinstance(body, dict):
            return self._json(400, {"ok": False, "message": "请求格式不正确"})
        if not SOURCE_LOCK.acquire(blocking=False):
            return self._json(429, {"ok": False, "message": "已有数据源测试或保存操作，请稍后再试"})
        conn = connect()
        try:
            cfg, raw, _, _, _ = _source_merge(conn, body)
            errors = source.validate(cfg)
            if errors:
                return self._json(400, {"ok": False, "message": "；".join(errors)})
            probe = source.inspect(cfg)
            pub = source.public(cfg, raw)
            pub["schema_fingerprint"] = probe.get("schema_fingerprint", "")
            pub["schema_warnings"] = probe.get("warnings", [])
            return self._json(200, {
                "ok": True,
                "message": "连接成功，远端会话为只读模式",
                "probe": probe,
                "source": pub,
            })
        except source.SourceError as exc:
            return self._json(400, {"ok": False, "message": str(exc)[:1200]})
        except Exception as exc:
            LOG.exception("source test failed")
            return self._json(500, {"ok": False, "message": "测试失败：%s" % str(exc)[:300]})
        finally:
            conn.close()
            SOURCE_LOCK.release()

    def _source_save(self):
        body = self._read_body()
        if not isinstance(body, dict):
            return self._json(400, {"ok": False, "message": "请求格式不正确"})
        if not SOURCE_LOCK.acquire(blocking=False):
            return self._json(429, {"ok": False, "message": "已有数据源测试或保存操作，请稍后再试"})
        conn = connect()
        try:
            cfg, raw, new_password, changed, key_action = _source_merge(conn, body)
            errors = source.validate(cfg)
            if errors:
                return self._json(400, {"ok": False, "message": "；".join(errors)})
            if changed and not bool(body.get("confirm_rebuild")):
                count = conn.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
                return self._json(409, {
                    "ok": False,
                    "requires_rebuild": True,
                    "message": "数据源发生变化，保存会清空本地镜像并重新全量同步。确认后再次提交。",
                    "old_label": source.label(source.from_settings(raw)),
                    "new_label": source.label(cfg),
                    "local_count": count,
                })
            probe = source.inspect(cfg)
            if changed:
                with _sync_guard() as acquired:
                    if not acquired:
                        return self._json(409, {"ok": False, "message": "同步任务正在运行，请稍后再切换数据源"})
                    old_source = {key: raw.get(key, "") for key in source.SOURCE_KEYS}
                    _save_source_settings(conn, cfg, probe, new_password, key_action)
                    try:
                        reset_mirror(conn)
                    except Exception:
                        _settings_write(conn, old_source)
                        raise
            else:
                _save_source_settings(conn, cfg, probe, new_password, key_action)
            pub = _source_summary(conn)
            self._spawn_sync()
            return self._json(200, {
                "ok": True,
                "message": "数据源已保存，同步已开始" if changed else "数据源已保存，正在校验增量",
                "rebuilt": bool(changed),
                "source": pub,
            })
        except source.SourceError as exc:
            return self._json(400, {"ok": False, "message": str(exc)[:1200]})
        except Exception as exc:
            LOG.exception("source save failed")
            return self._json(500, {"ok": False, "message": "保存失败：%s" % str(exc)[:300]})
        finally:
            conn.close()
            SOURCE_LOCK.release()

    def _source_rebuild(self):
        body = self._read_body()
        if not isinstance(body, dict) or not body.get("confirm_rebuild"):
            return self._json(400, {"ok": False, "message": "需要确认后才会重建本地镜像"})
        if not SOURCE_LOCK.acquire(blocking=False):
            return self._json(429, {"ok": False, "message": "已有数据源操作，请稍后再试"})
        conn = connect()
        try:
            raw = all_settings(conn)
            cfg = source.from_settings(raw)
            if not source.configured(cfg):
                return self._json(400, {"ok": False, "message": "数据源尚未配置"})
            with _sync_guard() as acquired:
                if not acquired:
                    return self._json(409, {"ok": False, "message": "同步任务正在运行，请稍后再重建"})
                reset_mirror(conn)
            self._spawn_sync()
            return self._json(200, {"ok": True, "message": "本地镜像已清空，正在重新同步"})
        except Exception as exc:
            LOG.exception("mirror rebuild failed")
            return self._json(500, {"ok": False, "message": "重建失败：%s" % str(exc)[:300]})
        finally:
            conn.close()
            SOURCE_LOCK.release()

    def _diagnostics_probe(self):
        if not SOURCE_LOCK.acquire(blocking=False):
            return self._json(429, {"ok": False, "message": "已有数据源操作，请稍后再试"})
        conn = connect()
        try:
            raw = all_settings(conn)
            cfg = source.from_settings(raw)
            if not source.configured(cfg):
                return self._json(400, {"ok": False, "message": "数据源尚未配置"})
            probe = source.inspect(cfg)
            _save_source_settings(conn, cfg, probe, False)
            return self._json(200, {"ok": True, "message": "schema 已重新探测", "diagnostics": _diagnostics(conn)})
        except source.SourceError as exc:
            return self._json(400, {"ok": False, "message": str(exc)[:1200]})
        except Exception as exc:
            LOG.exception("schema probe failed")
            return self._json(500, {"ok": False, "message": "探测失败：%s" % str(exc)[:300]})
        finally:
            conn.close()
            SOURCE_LOCK.release()

    def _settings_save(self, user):
        body = self._read_body()
        if not isinstance(body, dict):
            return self._json(400, {"error": "invalid_body", "message": "请求格式不正确"})
        conn = connect()
        try:
            raw = all_settings(conn)
            theme = str(body.get("theme", raw.get("theme", "light"))).strip()
            if theme not in THEMES:
                return self._json(400, {"error": "invalid_theme", "message": "主题取值不正确"})
            ai = body.get("ai") if isinstance(body.get("ai"), dict) else {}
            enabled = ai.get("enabled", raw.get("ai_enabled", "0") == "1")
            if isinstance(enabled, str):
                enabled = enabled.lower() in ("1", "true", "on", "yes")
            enabled = bool(enabled)
            base_url = str(ai.get("base_url", raw.get("ai_base_url", "")) or "").strip()[:500]
            model = str(ai.get("model", raw.get("ai_model", "")) or "").strip()[:200]
            key_input = ai.get("api_key", None)
            existing_key = raw.get("ai_api_key", "") or ""
            api_key = existing_key if key_input is None or str(key_input).strip() == "" else str(key_input).strip()[:8192]
            try:
                temperature = float(ai.get("temperature", raw.get("ai_temperature", "0.2")))
                max_tokens = int(ai.get("max_tokens", raw.get("ai_max_tokens", "1600")))
            except Exception:
                return self._json(400, {"error": "invalid_ai", "message": "温度或最大输出长度不是有效数字"})
            if not 0 <= temperature <= 2:
                return self._json(400, {"error": "invalid_ai", "message": "温度需在 0 到 2 之间"})
            if not 64 <= max_tokens <= 8192:
                return self._json(400, {"error": "invalid_ai", "message": "最大输出长度需在 64 到 8192 之间"})
            if not _valid_base_url(base_url):
                return self._json(400, {"error": "invalid_ai", "message": "模型地址必须是 http 或 https URL"})
            if enabled and not (base_url and model and api_key):
                return self._json(400, {"error": "incomplete_ai", "message": "启用 AI 前请填写模型地址、模型名和 API Key"})
            set_setting(conn, "theme", theme)
            set_setting(conn, "ai_enabled", "1" if enabled else "0")
            set_setting(conn, "ai_base_url", base_url)
            set_setting(conn, "ai_model", model)
            set_setting(conn, "ai_temperature", str(temperature))
            set_setting(conn, "ai_max_tokens", str(max_tokens))
            if key_input is not None and str(key_input).strip() != "":
                set_setting(conn, "ai_api_key", api_key)
            return self._json(200, {"ok": True, "message": "设置已保存", "settings": _public_settings(conn)})
        finally:
            conn.close()

    def _password_change(self, user):
        body = self._read_body()
        if not isinstance(body, dict):
            return self._json(400, {"error": "invalid_body", "message": "请求格式不正确"})
        current = str(body.get("current") or "")
        new = str(body.get("new") or "")
        confirm = str(body.get("confirm") or "")
        if not current or not new or not confirm:
            return self._json(400, {"error": "missing", "message": "请填写当前密码、新密码和确认密码"})
        if new != confirm:
            return self._json(400, {"error": "mismatch", "message": "两次输入的新密码不一致"})
        if len(new) < 10 or len(new) > 200:
            return self._json(400, {"error": "weak", "message": "新密码长度需在 10 到 200 个字符之间"})
        conn = connect()
        try:
            if not _password_ok(conn, current):
                return self._json(400, {"error": "invalid_password", "message": "当前密码不正确"})
            set_setting(conn, "password_hash", _hash_password(new))
            version = _auth_version(conn) + 1
            set_setting(conn, "auth_version", str(version))
            set_setting(conn, "password_changed_at", str(int(time.time())))
            return self._json(200, {"ok": True, "message": "密码已更新，其他会话已失效"},
                              {"Set-Cookie": _session_cookie(user, version)})
        finally:
            conn.close()

    def _ai_credentials(self, body):
        conn = connect()
        try:
            saved = _ai_config(conn)
        finally:
            conn.close()
        base_url = str(body.get("base_url") if body.get("base_url") is not None else saved["base_url"] or "").strip()[:500]
        model = str(body.get("model") if body.get("model") is not None else saved["model"] or "").strip()[:200]
        api_key = str(body.get("api_key") or "").strip() or saved["api_key"]
        cfg = dict(saved)
        cfg.update({"base_url": base_url, "model": model, "api_key": api_key})
        if not _valid_base_url(base_url):
            raise ValueError("模型地址必须是 http 或 https URL")
        if not (base_url and model and api_key):
            raise ValueError("请先填写模型地址、模型名和 API Key")
        return cfg

    def _ai_test(self):
        body = self._read_body()
        if not isinstance(body, dict):
            return self._json(400, {"ok": False, "message": "请求格式不正确"})
        try:
            cfg = self._ai_credentials(body)
        except ValueError as exc:
            return self._json(400, {"ok": False, "message": str(exc)})
        if not AI_LOCK.acquire(blocking=False):
            return self._json(429, {"ok": False, "message": "已有 AI 请求正在执行，请稍后再试"})
        started = time.time()
        try:
            content, data = _openai_chat(cfg, [{"role": "user", "content": "请只回复 OK"}], max_tokens=16, temperature=0)
            return self._json(200, {
                "ok": True, "message": "连接成功", "model": cfg["model"],
                "reply": content[:80], "latency_ms": int((time.time() - started) * 1000),
                "usage": data.get("usage") if isinstance(data, dict) else None,
            })
        except Exception as exc:
            return self._json(502, {"ok": False, "message": str(exc)[:400]})
        finally:
            AI_LOCK.release()

    def _ai_analyze(self, user):
        global AI_LAST, AI_LAST_USER
        body = self._read_body()
        if not isinstance(body, dict):
            return self._json(400, {"error": "invalid_body", "message": "请求格式不正确"})
        conn = connect()
        try:
            cfg = _ai_config(conn)
        finally:
            conn.close()
        if not cfg["enabled"]:
            return self._json(400, {"error": "ai_disabled", "message": "AI 研判未启用，请先在设置中开启并配置模型"})
        if not cfg["configured"]:
            return self._json(400, {"error": "ai_incomplete", "message": "AI 模型配置不完整，请先在设置中补全"})
        range_key = str(body.get("range") or "all").strip()
        if range_key not in ("24h", "7d", "30d", "all", "custom"):
            return self._json(400, {"error": "invalid_range", "message": "时间范围不正确"})
        qs = {"range": [range_key]}
        if range_key == "custom":
            start = str(body.get("start") or "").strip()
            end = str(body.get("end") or "").strip()
            if not start or not end:
                return self._json(400, {"error": "invalid_range", "message": "自定义范围需要开始和结束日期"})
            qs["start"] = [start]
            qs["end"] = [end]
        focus = str(body.get("focus") or "").strip()[:500]
        now = time.time()
        if AI_LAST_USER == user and now - AI_LAST < 15:
            return self._json(429, {"error": "too_frequent", "message": "两次生成之间至少间隔 15 秒"})
        if not AI_LOCK.acquire(blocking=False):
            return self._json(429, {"error": "ai_busy", "message": "已有 AI 请求正在执行，请稍后再试"})
        started = now
        try:
            conn = connect()
            try:
                context = _ai_context(conn, qs)
            finally:
                conn.close()
            if not context["kpi"]["events"]:
                return self._json(400, {"error": "no_data", "message": "当前时间范围没有可分析的事件"})
            AI_LAST = started
            AI_LAST_USER = user
            content, data = _openai_chat(cfg, _ai_messages(context, focus))
            report = _normalize_report(content)
            elapsed = int((time.time() - started) * 1000)
            meta = {
                "model": cfg["model"], "latency_ms": elapsed,
                "range_key": range_key, "range_label": context["range"]["label"],
                "events": context["kpi"]["events"],
                "data_start": context["range"]["data_start"],
                "data_end": context["range"]["data_end"],
                "focus": focus,
                "usage": data.get("usage") if isinstance(data, dict) else None,
            }
            conn = connect()
            try:
                cur = conn.execute(
                    "INSERT INTO ai_reports(created_at,range_key,range_label,model,report_json,meta_json) VALUES(?,?,?,?,?,?)",
                    (int(started), range_key, context["range"]["label"], cfg["model"],
                     json.dumps(report, ensure_ascii=False), json.dumps(meta, ensure_ascii=False)),
                )
                report_id = cur.lastrowid
                prune_ai_reports(conn, 40)
                conn.commit()
            finally:
                conn.close()
            return self._json(200, {
                "ok": True, "id": report_id, "created_at": int(started),
                "range_label": context["range"]["label"], "model": cfg["model"],
                "latency_ms": elapsed, "report": report, "meta": meta,
            })
        except Exception as exc:
            LOG.exception("ai analyze failed")
            return self._json(502, {"error": "ai_failed", "message": str(exc)[:400]})
        finally:
            AI_LOCK.release()

    def _ai_latest(self, conn):
        row = conn.execute("SELECT * FROM ai_reports ORDER BY id DESC LIMIT 1").fetchone()
        return self._json(200, {"report": _public_report(row) if row else None})

    def _overview(self, conn, qs):
        where, args, range_key, lo, hi = _filters(qs)
        row = conn.execute(
            "SELECT COUNT(*) events, COUNT(DISTINCT src_ip) ips, COUNT(DISTINCT host) sites, "
            "COALESCE(SUM(CASE WHEN risk_level=3 THEN 1 ELSE 0 END),0) high, "
            "COALESCE(SUM(CASE WHEN action=1 THEN 1 ELSE 0 END),0) denied, "
            "COUNT(DISTINCT attack_type) types FROM events WHERE " + where, args
        ).fetchone()
        events = row["events"] or 0
        denied = row["denied"] or 0
        high = row["high"] or 0
        kpi = {
            "events": events, "ips": row["ips"] or 0, "sites": row["sites"] or 0,
            "types": row["types"] or 0, "denied": denied, "allowed": max(0, events - denied),
            "high": high, "high_pct": round(high * 100.0 / events, 1) if events else 0,
            "allow_pct": round((events - denied) * 100.0 / events, 2) if events else 0,
            "denied_pct": round(denied * 100.0 / events, 2) if events else 0,
        }
        types = [dict(r) for r in conn.execute(
            "SELECT attack_type, COUNT(*) n FROM events WHERE " + where +
            " GROUP BY attack_type ORDER BY n DESC", args
        )]
        for t in types:
            t["name"] = type_name(t["attack_type"])
        sites = [dict(r) for r in conn.execute(
            "SELECT host, COUNT(*) n FROM events WHERE " + where +
            " GROUP BY host ORDER BY n DESC LIMIT 8", args
        )]
        sources = [dict(r) for r in conn.execute(
            "SELECT src_ip, COUNT(*) n, MAX(country) country, MAX(province) province FROM events WHERE " + where +
            " GROUP BY src_ip ORDER BY n DESC LIMIT 8", args
        )]
        risk = [dict(r) for r in conn.execute(
            "SELECT risk_level, COUNT(*) n FROM events WHERE " + where +
            " GROUP BY risk_level ORDER BY risk_level DESC", args
        )]
        bounds = conn.execute(
            "SELECT MIN(created_at) min_ts, MAX(created_at) max_ts FROM events WHERE " + where, args
        ).fetchone()
        span = (bounds["max_ts"] - bounds["min_ts"]) if bounds and bounds["max_ts"] and bounds["min_ts"] else 0
        bucket = 3600 if span <= 3 * 86400 else 86400
        trend = [dict(r) for r in conn.execute(
            "SELECT ((created_at + 28800) / ?) * ? - 28800 AS t, COUNT(*) n, COUNT(DISTINCT src_ip) ips "
            "FROM events WHERE " + where + " GROUP BY t ORDER BY t", [bucket, bucket] + args
        )]
        for point in trend:
            point["label"] = datetime.fromtimestamp(point["t"], TZ).strftime("%m-%d %H:%M" if bucket == 3600 else "%m-%d")
        top_source = sources[0]["n"] if sources else 0
        top_site = sites[0]["n"] if sites else 0
        return self._json(200, {
            "kpi": kpi, "types": types, "sites": sites, "sources": sources, "risk": risk,
            "trend": {"granularity": "hour" if bucket == 3600 else "day", "points": trend},
            "range": {"key": range_key, "start": lo, "end": hi},
            "notable": {
                "top_source_share": round(top_source * 100.0 / events, 1) if events else 0,
                "top_site_share": round(top_site * 100.0 / events, 1) if events else 0,
            },
            "sync": _sync_info(conn),
        })

    def _meta(self, conn):
        sites = [dict(r) for r in conn.execute(
            "SELECT host, COUNT(*) n FROM events GROUP BY host ORDER BY n DESC LIMIT 500"
        )]
        types = [dict(r) for r in conn.execute(
            "SELECT attack_type, COUNT(*) n FROM events GROUP BY attack_type ORDER BY n DESC"
        )]
        for t in types:
            t["name"] = type_name(t["attack_type"])
        bounds = conn.execute("SELECT MIN(created_at) min_ts, MAX(created_at) max_ts, COUNT(*) n FROM events").fetchone()
        return self._json(200, {
            "sites": sites, "types": types,
            "risk": [{"value": k, "name": v} for k, v in sorted(RISK_NAMES.items(), reverse=True)],
            "actions": [{"value": k, "name": v} for k, v in sorted(ACTION_NAMES.items())],
            "range": dict(bounds) if bounds else {},
            "theme": get_setting(conn, "theme", "light"),
            "app_version": config.APP_VERSION,
            "source": _source_summary(conn),
            "sync": _sync_info(conn),
        })

    def _logs(self, conn, qs):
        where, args, range_key, lo, hi = _filters(qs)
        page = max(1, _int(_qs(qs, "page", "1"), 1))
        page_size = min(200, max(10, _int(_qs(qs, "page_size", "50"), 50)))
        total = conn.execute("SELECT COUNT(*) n FROM events WHERE " + where, args).fetchone()["n"]
        pages = max(1, math.ceil(total / page_size))
        page = min(page, pages)
        sort = _sort_sql(_qs(qs, "sort", "time_desc"))
        rows = [dict(r) for r in conn.execute(
            "SELECT event_id, created_at, host, src_ip, country, province, city, asn_org, "
            "attack_type, risk_level, action, rule_id, method, status_code, url_path, query_string "
            "FROM events WHERE " + where + " ORDER BY " + sort + " LIMIT ? OFFSET ?",
            args + [page_size, (page - 1) * page_size]
        )]
        for row in rows:
            row.update(_event_row(row))
        return self._json(200, {
            "total": total, "page": page, "page_size": page_size, "pages": pages,
            "rows": rows, "range": {"key": range_key, "start": lo, "end": hi},
            "sync": _sync_info(conn),
        })

    def _detail(self, conn, event_id):
        event_id = urllib.parse.unquote(event_id)
        row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
        if not row:
            return self._json(404, {"error": "not_found", "message": "事件不存在"})
        data = _event_row(row)
        data["rule_name"] = rule_label(data.get("rule_id"), data.get("attack_type"))
        return self._json(200, {"event": data})

    def _rules(self, conn):
        rules = [dict(r) for r in conn.execute(
            "SELECT rule_id, policy_name, COUNT(*) n, COUNT(DISTINCT src_ip) ips, COUNT(DISTINCT host) sites, "
            "MAX(attack_type) attack_type FROM events GROUP BY rule_id, policy_name ORDER BY n DESC LIMIT 100"
        )]
        for rule in rules:
            rule["name"] = rule_label(rule.get("rule_id"), rule.get("attack_type"))
            rule["attack_type_name"] = type_name(rule.get("attack_type"))
        types = [dict(r) for r in conn.execute(
            "SELECT attack_type, COUNT(*) n FROM events GROUP BY attack_type ORDER BY n DESC"
        )]
        for t in types:
            t["name"] = type_name(t["attack_type"])
        return self._json(200, {"rules": rules, "types": types, "sync": _sync_info(conn)})

    def _export(self, conn, qs):
        where, args, _, _, _ = _filters(qs)
        query = (
            "SELECT event_id, created_at, host, src_ip, country, province, city, asn_org, "
            "attack_type, risk_level, action, rule_id, policy_name, method, status_code, "
            "url_path, query_string, payload, req_body, req_header, rsp_header, rsp_body, "
            "location, decode_path FROM events WHERE " + where + " ORDER BY created_at DESC, event_id DESC"
        )
        filename = "safeline-logs-" + datetime.now(TZ).strftime("%Y%m%d-%H%M") + ".csv"
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", "attachment; filename=\"%s\"" % filename)
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        header = ["时间", "站点", "来源 IP", "国家", "省", "市", "ASN/运营商", "攻击类型", "风险",
                  "处置", "规则 ID", "策略", "方法", "状态码", "URL", "Query", "命中内容",
                  "请求体", "请求头", "响应头", "响应体", "位置", "解码路径", "Event ID"]
        try:
            self._write_chunk(("\ufeff" + self._csv_line(header)).encode("utf-8"))
            for row in conn.execute(query, args):
                values = [
                    datetime.fromtimestamp(row["created_at"], TZ).strftime("%Y-%m-%d %H:%M:%S"),
                    row["host"], row["src_ip"], row["country"], row["province"], row["city"],
                    row["asn_org"], type_name(row["attack_type"]), RISK_NAMES.get(row["risk_level"], "未知"),
                    ACTION_NAMES.get(row["action"], "未知"), row["rule_id"], row["policy_name"],
                    row["method"], row["status_code"], row["url_path"], row["query_string"],
                    row["payload"], row["req_body"], row["req_header"], row["rsp_header"],
                    row["rsp_body"], row["location"], row["decode_path"], row["event_id"],
                ]
                self._write_chunk(self._csv_line(values).encode("utf-8", "replace"))
            self.wfile.write(b"0\r\n\r\n")
        except BrokenPipeError:
            return

    @staticmethod
    def _csv_line(values):
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\r\n").writerow(values)
        return buf.getvalue()

    def _write_chunk(self, data: bytes):
        self.wfile.write(("%X\r\n" % len(data)).encode("ascii") + data + b"\r\n")

def main():
    if not config.SECRET_KEY:
        LOG.error("SECRET_KEY is empty; set /etc/safeline-console.env")
        return 2
    conn = connect()
    try:
        init_db(conn)
        ensure_settings(conn, SETTINGS_DEFAULTS)
        source.seed_settings(conn)
        if not get_setting(conn, "password_hash", ""):
            if not config.PASSWORD_HASH:
                LOG.error("PASSWORD_HASH is empty and no password exists in the local DB")
                return 2
            set_setting(conn, "password_hash", config.PASSWORD_HASH)
    finally:
        conn.close()
    srv = ThreadingHTTPServer((config.BIND_HOST, config.BIND_PORT), Handler)
    srv.daemon_threads = True
    LOG.info("listening on %s:%s", config.BIND_HOST, config.BIND_PORT)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
