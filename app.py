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
import secrets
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
                   prune_ai_reports, prune_events, reset_mirror, set_setting)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("waf-log-mirror")

COOKIE = "waf_log_mirror_session"
TZ = timezone(timedelta(hours=8))
LOGIN_WINDOW = 300
LOGIN_MAX = 8
MAX_ATTEMPT_IPS = 1024
ATTEMPTS = defaultdict(list)
LAST_SYNC_TRIGGER = 0.0
AI_LOCK = threading.Lock()
AI_LAST = 0.0
AI_LAST_USER = ""
AI_STATE_LOCK = threading.Lock()
AI_STATE = {
    "running": False, "started_at": 0, "finished_at": 0,
    "range_key": "", "range_label": "", "focus": "", "model": "",
    "events": 0, "report_id": None, "error": "",
}
SOURCE_LOCK = threading.Lock()
THEMES = ("light", "dark", "system")
SETTINGS_DEFAULTS = {
    "theme": "light",
    "auth_version": "1",
    "ai_enabled": "0",
    "ai_base_url": "",
    "ai_api_key": "",
    "ai_api_key_enc": "",
    "ai_model": "",
    "ai_temperature": "0.2",
    "ai_max_tokens": str(config.AI_DEFAULT_MAX_TOKENS),
    "ai_reasoning_effort": config.AI_DEFAULT_REASONING_EFFORT,
    "ai_timeout_seconds": str(config.AI_TIMEOUT_SECONDS),
    "ai_settings_version": "1",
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

# Browsers ignore this over plain HTTP; only emit it once the operator has
# declared TLS termination via COOKIE_SECURE=1.
if config.COOKIE_SECURE:
    SECURITY_HEADERS["Strict-Transport-Security"] = "max-age=31536000"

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

def _sign_session(user: str, version: int, csrf: str = "") -> str:
    csrf = csrf or secrets.token_urlsafe(32)
    payload = _b64e(json.dumps({"u": user, "v": int(version), "csrf": csrf,
                               "exp": int(time.time()) + config.SESSION_HOURS * 3600},
                               separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(config.SECRET_KEY.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return payload + "." + sig

def _session_cookie(user: str, version: int, csrf: str = "") -> str:
    cookie = (COOKIE + "=" + _sign_session(user, version, csrf) +
              "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + str(config.SESSION_HOURS * 3600))
    if config.COOKIE_SECURE:
        cookie += "; Secure"
    return cookie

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
        csrf = str(data.get("csrf") or "")
        if not user or version <= 0 or len(csrf) < 16:
            return None
        return {"u": user, "v": version, "csrf": csrf}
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

SYNC_STALE_SECONDS = 1800

def _sync_info(conn):
    row = conn.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 1").fetchone()
    count = conn.execute("SELECT COUNT(*) AS n, MAX(created_at) AS max_ts FROM events").fetchone()
    latest = dict(row) if row else None
    max_ts = count["max_ts"] if count else None
    running = bool(latest and latest.get("status") == "running" and
                   int(latest.get("started_at") or 0) >= int(time.time()) - SYNC_STALE_SECONDS)
    return {
        "last": latest,
        "db_count": count["n"] if count else 0,
        "max_ts": max_ts,
        "lag_seconds": max(0, int(time.time()) - max_ts) if max_ts else None,
        "running": running,
        "stale_running": bool(latest and latest.get("status") == "running" and not running),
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
        cfg["ssh_password"] = str(password)
        new_password = True
    key_action = ""
    key_text = payload.get("ssh_key_text")
    if key_text is not None:
        text = str(key_text or "").strip()
        if text:
            cfg["ssh_key_text"] = text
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
    if new_password or key_action in ("new", "clear"):
        cfg["credential_error"] = ""
    return cfg, raw, new_password, identity_changed, key_action


def _settings_write(conn, pairs: dict) -> None:
    now = int(time.time())
    conn.executemany(
        "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        [(key, str(value), now) for key, value in pairs.items()],
    )
    conn.commit()


def _save_source_settings(conn, cfg: dict, probe: dict, new_password: bool, key_action: str = "", tested: bool = True) -> None:
    pairs = source.to_settings(cfg)
    pairs["source_fingerprint"] = source.fingerprint(cfg)
    pairs["source_schema_json"] = json.dumps(probe["schema"], ensure_ascii=False, sort_keys=True)
    pairs["source_version"] = str(probe.get("server_version", ""))
    if tested:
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

METADATA_HOSTS = {
    "metadata.google.internal", "metadata.goog", "instance-data",
    "169.254.169.254", "100.100.100.200", "fd00:ec2::254",
}

def _ai_host_allowed(host: str) -> bool:
    if not config.AI_ALLOWED_HOSTS:
        return True
    host = (host or "").lower().rstrip(".")
    for item in config.AI_ALLOWED_HOSTS:
        item = item.lower().rstrip(".")
        if item.startswith("."):
            if host == item[1:] or host.endswith(item):
                return True
        elif host == item:
            return True
    return False

def _valid_base_url(value: str) -> bool:
    if not value:
        return True
    try:
        parsed = urllib.parse.urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        if parsed.username or parsed.password:
            return False
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is not None and not 1 <= port <= 65535:
            return False
        if host in METADATA_HOSTS:
            # Cloud metadata endpoints stay blocked even when private
            # networks are explicitly allowed for a local model.
            return False
        if host.endswith(".local") or host == "localhost":
            return bool(config.AI_ALLOW_PRIVATE_NETWORKS)
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host):
                return False
        else:
            if addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
                return False
            if (addr.is_private or addr.is_loopback) and not config.AI_ALLOW_PRIVATE_NETWORKS:
                return False
        return _ai_host_allowed(host)
    except Exception:
        return False

def _ai_config(conn) -> dict:
    raw = all_settings(conn)
    api_key = ""
    api_key_error = ""
    encrypted = (raw.get("ai_api_key_enc") or "").strip()
    if encrypted:
        try:
            api_key = crypto.decrypt(encrypted)
        except Exception:
            api_key_error = "已保存的 API Key 无法解密（SECRET_KEY 可能已更换），请重新填写"
    else:
        # Legacy plaintext row; main() migrates it, this keeps reads working
        # during a rolling restart.
        api_key = (raw.get("ai_api_key") or "").strip()
        if api_key:
            api_key_error = "API Key 仍为旧版明文存储，保存一次设置即可迁移为加密存储"
    effort = (raw.get("ai_reasoning_effort") or config.AI_DEFAULT_REASONING_EFFORT).strip().lower()
    if effort not in config.AI_REASONING_EFFORTS:
        effort = config.AI_DEFAULT_REASONING_EFFORT
    timeout_seconds = _int(
        raw.get("ai_timeout_seconds", str(config.AI_TIMEOUT_SECONDS)),
        config.AI_TIMEOUT_SECONDS,
    )
    ai = {
        "enabled": raw.get("ai_enabled", "0") == "1",
        "base_url": (raw.get("ai_base_url") or "").strip(),
        "api_key": api_key,
        "api_key_error": api_key_error,
        "model": (raw.get("ai_model") or "").strip(),
        "temperature": max(0.0, min(2.0, _float(raw.get("ai_temperature", "0.2"), 0.2))),
        "max_tokens": max(
            64,
            min(
                config.AI_MAX_TOKENS,
                _int(raw.get("ai_max_tokens", str(config.AI_DEFAULT_MAX_TOKENS)), config.AI_DEFAULT_MAX_TOKENS),
            ),
        ),
        "reasoning_effort": effort,
        "timeout_seconds": max(
            config.AI_MIN_TIMEOUT_SECONDS,
            min(config.AI_MAX_TIMEOUT_SECONDS, timeout_seconds),
        ),
    }
    ai["configured"] = bool(ai["base_url"] and ai["model"] and ai["api_key"] and not ai["api_key_error"])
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
            "max_tokens_limit": config.AI_MAX_TOKENS,
            "reasoning_effort": ai["reasoning_effort"],
            "timeout_seconds": ai["timeout_seconds"],
            "timeout_min": config.AI_MIN_TIMEOUT_SECONDS,
            "timeout_max": config.AI_MAX_TIMEOUT_SECONDS,
            "api_key_set": bool(ai["api_key"]),
            "api_key_masked": _mask_key(ai["api_key"]),
            "api_key_error": ai.get("api_key_error", ""),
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

def _ai_state_set(**updates):
    with AI_STATE_LOCK:
        AI_STATE.update(updates)

def _ai_state_snapshot() -> dict:
    with AI_STATE_LOCK:
        state = dict(AI_STATE)
    started = int(state.get("started_at") or 0)
    if state.get("running") and started:
        state["elapsed_ms"] = max(0, int((time.time() - started) * 1000))
    else:
        state["elapsed_ms"] = 0
    return state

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

def _ai_report_cards(conn, limit: int = 40) -> list:
    rows = conn.execute(
        "SELECT id, created_at, range_key, range_label, model, report_json, meta_json "
        "FROM ai_reports ORDER BY created_at DESC, id DESC LIMIT ?",
        (max(1, min(int(limit), 40)),),
    ).fetchall()
    cards = []
    for row in rows:
        try:
            report = json.loads(row["report_json"])
        except Exception:
            report = {}
        try:
            meta = json.loads(row["meta_json"] or "{}")
        except Exception:
            meta = {}
        if not isinstance(report, dict):
            report = {}
        if not isinstance(meta, dict):
            meta = {}
        findings = report.get("findings")
        recommendations = report.get("recommendations")
        caveats = report.get("caveats")
        cards.append({
            "id": row["id"],
            "created_at": row["created_at"],
            "range_key": row["range_key"],
            "range_label": row["range_label"],
            "model": row["model"],
            "summary": _ai_text(report.get("summary"), 800),
            "findings": len(findings) if isinstance(findings, list) else 0,
            "recommendations": len(recommendations) if isinstance(recommendations, list) else 0,
            "caveats": len(caveats) if isinstance(caveats, list) else 0,
            "focus": _ai_text(meta.get("focus"), 200),
            "events": meta.get("events"),
            "latency_ms": meta.get("latency_ms"),
        })
    return cards

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _openai_chat(cfg: dict, messages: list, max_tokens=None, temperature=None, timeout=None):
    base = (cfg.get("base_url") or "").rstrip("/")
    if not _valid_base_url(base):
        raise RuntimeError("模型地址不在允许范围")
    if base.endswith("/chat/completions"):
        url = base
    else:
        url = base + "/chat/completions"
    payload = {
        "model": cfg.get("model"),
        "messages": messages,
        "temperature": cfg.get("temperature", 0.2) if temperature is None else temperature,
        "max_tokens": int(max_tokens or cfg.get("max_tokens", config.AI_DEFAULT_MAX_TOKENS)),
    }
    effort = (cfg.get("reasoning_effort") or config.AI_DEFAULT_REASONING_EFFORT).strip().lower()
    if effort in config.AI_REASONING_EFFORTS:
        payload["reasoning_effort"] = effort
    request = urllib.request.Request(
        url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"), method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": "Bearer " + str(cfg.get("api_key") or ""),
        },
    )
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        timeout_seconds = int(timeout or cfg.get("timeout_seconds") or config.AI_TIMEOUT_SECONDS)
        with opener.open(request, timeout=timeout_seconds) as response:
            raw = response.read(config.AI_MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        # Never echo the upstream body: it can contain request echoes, keys or
        # internal URLs.  Redirects are refused by _NoRedirect.
        raise RuntimeError("模型接口返回 HTTP %s（已拒绝重定向或响应体回显）" % exc.code)
    except urllib.error.URLError as exc:
        raise RuntimeError("连接模型接口失败：%s" % (str(exc.reason)[:200],))
    except Exception as exc:
        raise RuntimeError("调用模型接口失败：%s" % (str(exc)[:200],))
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise RuntimeError("模型接口返回的不是 JSON")
    content = ""
    finish_reason = ""
    try:
        choice = data["choices"][0]
        content = choice["message"]["content"]
        finish_reason = str(choice.get("finish_reason") or "")
    except Exception:
        content = ""
    if isinstance(content, list):
        content = "".join(str(part.get("text", "")) if isinstance(part, dict) else str(part) for part in content)
    if not isinstance(content, str) or not content.strip():
        if finish_reason == "length":
            raise RuntimeError("模型返回了空内容：输出额度被思考过程耗尽（finish_reason=length），请提高最大输出或降低思考深度")
        raise RuntimeError("模型返回了空内容")
    return content, data

class Handler(BaseHTTPRequestHandler):
    server_version = "WAFLogMirror/" + config.APP_VERSION
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15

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

    def _cookie_claims(self):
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
        return claims

    def _cookie_user(self):
        claims = self._cookie_claims()
        return claims["u"] if claims else None

    def _require_api(self):
        if not _ip_allowed(self.client_address[0]):
            self._json(403, {"error": "forbidden", "message": "来源地址不在允许范围"})
            return None
        claims = self._cookie_claims()
        if not claims:
            self._json(401, {"error": "unauthorized", "message": "请先登录"})
            return None
        self._claims = claims
        return claims["u"]

    def _csrf_ok(self):
        claims = getattr(self, "_claims", None) or {}
        expected = str(claims.get("csrf") or "")
        supplied = str(self.headers.get("X-CSRF-Token") or "")
        return bool(expected) and hmac.compare_digest(expected, supplied)

    def _json_content_type(self):
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        return ctype == "application/json"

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
            return self._json(200, {"ok": True, "service": "waf-log-mirror"})
        if path == "/login":
            if self._cookie_user():
                return self._redirect("/")
            return self._serve_page("login.html")
        if path == "/logout":
            if self._cookie_claims():
                conn = connect()
                try:
                    set_setting(conn, "auth_version", str(_auth_version(conn) + 1))
                finally:
                    conn.close()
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
                if path == "/api/ai/status":
                    return self._ai_status(conn)
                if path == "/api/ai/reports":
                    return self._ai_reports(conn)
                if path.startswith("/api/ai/report/"):
                    return self._ai_report(conn, path[len("/api/ai/report/"):])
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

    def do_HEAD(self):
        return self.do_GET()

    def do_POST(self):
        # A Handler instance serves every request on a keep-alive connection;
        # never let the previous request body leak into this one.
        self.__dict__.pop("_body_cache", None)
        if not _ip_allowed(self.client_address[0]):
            self.close_connection = True
            return self._json(403, {"error": "forbidden"})
        if not self._json_content_type():
            self.close_connection = True
            return self._json(415, {"error": "unsupported_media_type", "message": "请求必须为 application/json"})
        # Consume the body before any auth/CSRF rejection.  Otherwise a
        # rejected keep-alive request leaves JSON in the socket and the next
        # request line is parsed as a method.
        self._read_body()
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/login":
            return self._login()
        user = self._require_api()
        if not user:
            return
        if not self._csrf_ok():
            return self._json(403, {"error": "csrf", "message": "请求校验失败，请刷新页面后重试"})
        if path == "/api/logout":
            conn = connect()
            try:
                set_setting(conn, "auth_version", str(_auth_version(conn) + 1))
            finally:
                conn.close()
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
        if hasattr(self, "_body_cache"):
            return self._body_cache
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except Exception:
            length = 0
        if length <= 0 or length > 65536:
            if length > 65536:
                self.close_connection = True
            self._body_cache = None
            return None
        raw = self.rfile.read(length)
        try:
            self._body_cache = json.loads(raw.decode("utf-8"))
        except Exception:
            self._body_cache = None
        return self._body_cache

    def _login(self):
        ip = self.client_address[0]
        now = time.time()
        if len(ATTEMPTS) > MAX_ATTEMPT_IPS:
            for key in list(ATTEMPTS):
                if not ATTEMPTS[key] or now - ATTEMPTS[key][-1] >= LOGIN_WINDOW:
                    ATTEMPTS.pop(key, None)
            while len(ATTEMPTS) > MAX_ATTEMPT_IPS:
                ATTEMPTS.pop(next(iter(ATTEMPTS)), None)
        ATTEMPTS[ip] = [t for t in ATTEMPTS[ip] if now - t < LOGIN_WINDOW]
        if len(ATTEMPTS[ip]) >= LOGIN_MAX:
            return self._json(429, {"error": "too_many", "message": "尝试次数过多，请稍后再试"})
        body = self._read_body()
        if not isinstance(body, dict):
            ATTEMPTS[ip].append(now)
            return self._json(400, {"error": "invalid_body", "message": "请求格式不正确"})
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
        env["WAF_LOG_MIRROR_DATA_DIR"] = str(config.DATA_DIR)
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
            credential_changed = bool(new_password or key_action)
            needs_probe = bool(changed or credential_changed)
            saved_schema = _source_schema(raw)
            if needs_probe or not saved_schema:
                probe = source.inspect(cfg)
                tested = True
            else:
                # No connection change: reuse the stored schema and never
                # open a new SSH session just because the form was submitted.
                probe = {"schema": saved_schema, "server_version": raw.get("source_version", "")}
                tested = False
            if changed:
                with _sync_guard() as acquired:
                    if not acquired:
                        return self._json(409, {"ok": False, "message": "同步任务正在运行，请稍后再切换数据源"})
                    old_values = {key: raw.get(key, "") for key in source.SOURCE_KEYS}
                    old_values.update({key: raw.get(key, "") for key in
                                       ("source_schema_json", "source_version", "source_tested_at")})
                    _save_source_settings(conn, cfg, probe, new_password, key_action, tested=tested)
                    try:
                        reset_mirror(conn)
                    except Exception:
                        _settings_write(conn, old_values)
                        raise
            else:
                _save_source_settings(conn, cfg, probe, new_password, key_action, tested=tested)
            try:
                source.prune_key_files(source._key_path(cfg))
            except Exception:
                LOG.warning("could not prune materialized SSH keys", exc_info=True)
            pub = _source_summary(conn)
            try:
                self._spawn_sync()
            except Exception as exc:
                LOG.exception("could not start sync after source save")
                return self._json(502, {
                    "ok": False, "saved": True, "message": "配置已保存，但同步进程启动失败：%s" % str(exc)[:300],
                    "source": pub,
                })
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
            try:
                self._spawn_sync()
            except Exception as exc:
                LOG.exception("could not start sync after rebuild")
                return self._json(502, {"ok": False, "rebuilt": True, "message": "镜像已清空，但同步进程启动失败：%s" % str(exc)[:300]})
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
            clear_key = bool(ai.get("clear_api_key"))
            old_base = (raw.get("ai_base_url") or "").strip().rstrip("/")
            existing_key = ""
            existing_key_error = ""
            encoded_key = (raw.get("ai_api_key_enc") or "").strip()
            if encoded_key:
                try:
                    existing_key = crypto.decrypt(encoded_key)
                except Exception:
                    existing_key_error = "已保存的 API Key 无法解密，请重新填写"
            elif (raw.get("ai_api_key") or "").strip():
                existing_key = (raw.get("ai_api_key") or "").strip()
            provided_key = str(key_input).strip()[:8192] if key_input is not None else ""
            keep_key = not clear_key and not provided_key
            if clear_key:
                api_key = ""
            elif provided_key:
                api_key = provided_key
            else:
                api_key = existing_key
            if existing_key and not provided_key and not clear_key and base_url.rstrip("/") != old_base:
                return self._json(400, {"error": "api_key_required", "message": "更换模型地址时必须重新输入 API Key"})
            if existing_key_error and keep_key and enabled:
                return self._json(400, {"error": "api_key_broken", "message": existing_key_error})
            try:
                temperature = float(ai.get("temperature", raw.get("ai_temperature", "0.2")))
                max_tokens = int(ai.get("max_tokens", raw.get("ai_max_tokens", str(config.AI_DEFAULT_MAX_TOKENS))))
                timeout_seconds = int(ai.get("timeout_seconds", raw.get("ai_timeout_seconds", str(config.AI_TIMEOUT_SECONDS))))
            except Exception:
                return self._json(400, {"error": "invalid_ai", "message": "温度、最大输出或超时时间不是有效数字"})
            effort = str(ai.get("reasoning_effort", raw.get("ai_reasoning_effort", config.AI_DEFAULT_REASONING_EFFORT)) or "").strip().lower()
            if not 0 <= temperature <= 2:
                return self._json(400, {"error": "invalid_ai", "message": "温度需在 0 到 2 之间"})
            if not 64 <= max_tokens <= config.AI_MAX_TOKENS:
                return self._json(400, {"error": "invalid_ai", "message": "最大输出长度需在 64 到 %d 之间" % config.AI_MAX_TOKENS})
            if not config.AI_MIN_TIMEOUT_SECONDS <= timeout_seconds <= config.AI_MAX_TIMEOUT_SECONDS:
                return self._json(400, {"error": "invalid_ai", "message": "超时时间需在 %d 到 %d 秒之间" % (config.AI_MIN_TIMEOUT_SECONDS, config.AI_MAX_TIMEOUT_SECONDS)})
            if effort not in config.AI_REASONING_EFFORTS:
                return self._json(400, {"error": "invalid_ai", "message": "思考深度只能是 low、medium 或 high"})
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
            set_setting(conn, "ai_reasoning_effort", effort)
            set_setting(conn, "ai_timeout_seconds", str(timeout_seconds))
            if clear_key:
                set_setting(conn, "ai_api_key_enc", "")
            elif provided_key:
                set_setting(conn, "ai_api_key_enc", crypto.encrypt(provided_key))
            elif encoded_key:
                # Keep the existing envelope (including one that cannot be
                # decrypted) so a theme-only save never destroys a credential.
                set_setting(conn, "ai_api_key_enc", encoded_key)
            elif existing_key:
                set_setting(conn, "ai_api_key_enc", crypto.encrypt(existing_key))
            else:
                set_setting(conn, "ai_api_key_enc", "")
            # Clear the legacy plaintext column on every save.
            set_setting(conn, "ai_api_key", "")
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
        provided_key = str(body.get("api_key") or "").strip()[:8192]
        same_target = base_url.rstrip("/") == (saved.get("base_url") or "").rstrip("/")
        if provided_key:
            api_key = provided_key
        elif same_target and saved.get("api_key"):
            api_key = saved["api_key"]
        else:
            raise ValueError("更换模型地址时必须重新输入 API Key")
        if saved.get("api_key_error") and not provided_key:
            raise ValueError(saved["api_key_error"])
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
            content, data = _openai_chat(cfg, [{"role": "user", "content": "请只回复 OK"}], max_tokens=8192, temperature=0)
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
        _ai_state_set(running=True, started_at=int(started), finished_at=0,
                      range_key=range_key, range_label="", focus=focus[:200],
                      model=cfg["model"], events=0, report_id=None, error="")
        try:
            conn = connect()
            try:
                context = _ai_context(conn, qs)
            finally:
                conn.close()
            if not context["kpi"]["events"]:
                _ai_state_set(error="当前时间范围没有可分析的事件")
                return self._json(400, {"error": "no_data", "message": "当前时间范围没有可分析的事件"})
            _ai_state_set(range_label=context["range"]["label"],
                          events=context["kpi"]["events"])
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
                _ai_state_set(report_id=report_id)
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
            _ai_state_set(error=str(exc)[:300])
            return self._json(502, {"error": "ai_failed", "message": str(exc)[:400]})
        finally:
            _ai_state_set(running=False, finished_at=int(time.time()))
            AI_LOCK.release()

    def _ai_latest(self, conn):
        row = conn.execute("SELECT * FROM ai_reports ORDER BY id DESC LIMIT 1").fetchone()
        return self._json(200, {"report": _public_report(row) if row else None})

    def _ai_status(self, conn):
        state = _ai_state_snapshot()
        row = conn.execute("SELECT id, created_at FROM ai_reports ORDER BY id DESC LIMIT 1").fetchone()
        state["last_report_id"] = row["id"] if row else None
        state["last_created_at"] = row["created_at"] if row else None
        state["total_reports"] = conn.execute("SELECT COUNT(*) FROM ai_reports").fetchone()[0]
        return self._json(200, {"status": state})

    def _ai_reports(self, conn):
        cards = _ai_report_cards(conn, 40)
        return self._json(200, {"reports": cards, "total": len(cards)})

    def _ai_report(self, conn, report_id):
        try:
            rid = int(report_id)
        except (TypeError, ValueError):
            return self._json(404, {"error": "not_found"})
        row = conn.execute("SELECT * FROM ai_reports WHERE id=?", (rid,)).fetchone()
        if not row:
            return self._json(404, {"error": "not_found"})
        return self._json(200, {"report": _public_report(row)})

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
            "csrf_token": str((getattr(self, "_claims", None) or {}).get("csrf") or ""),
            "account": {"username": config.CONSOLE_USER},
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
        if self.command == "HEAD":
            return self._json(405, {"error": "method_not_allowed", "message": "导出接口不支持 HEAD"})
        where, args, _, _, _ = _filters(qs)
        query = (
            "SELECT event_id, created_at, host, src_ip, country, province, city, asn_org, "
            "attack_type, risk_level, action, rule_id, policy_name, method, status_code, "
            "url_path, query_string, payload, req_body, req_header, rsp_header, rsp_body, "
            "location, decode_path FROM events WHERE " + where + " ORDER BY created_at DESC, event_id DESC"
        )
        filename = "waf-log-mirror-logs-" + datetime.now(TZ).strftime("%Y%m%d-%H%M") + ".csv"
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
        # Spreadsheet formula injection: a cell beginning with = + - @ is
        # executed by Excel on open.  Prefix it with an apostrophe so the
        # value is treated as text while remaining readable.
        safe = []
        for value in values:
            text = "" if value is None else str(value)
            if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
                text = "'" + text
            safe.append(text)
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\r\n").writerow(safe)
        return buf.getvalue()

    def _write_chunk(self, data: bytes):
        self.wfile.write(("%X\r\n" % len(data)).encode("ascii") + data + b"\r\n")

def _migrate_ai_key(conn) -> None:
    """Move the legacy plaintext AI key into the encrypted settings row."""
    raw = all_settings(conn)
    legacy = (raw.get("ai_api_key") or "").strip()
    if not legacy:
        return
    if not (raw.get("ai_api_key_enc") or "").strip():
        try:
            set_setting(conn, "ai_api_key_enc", crypto.encrypt(legacy))
        except Exception:
            LOG.error("could not encrypt legacy AI key", exc_info=True)
            return
    set_setting(conn, "ai_api_key", "")


def _migrate_ai_defaults(conn) -> None:
    """Apply the new AI defaults once to older settings rows.

    Older releases shipped max_tokens=1600/2048 and had no reasoning or
    timeout settings.  Never touch an explicitly larger max_tokens value.
    """
    raw = all_settings(conn)
    if (raw.get("ai_settings_version") or "").strip() == "2":
        return
    current = (raw.get("ai_max_tokens") or "").strip()
    if current in ("", "1600", "2048"):
        set_setting(conn, "ai_max_tokens", str(config.AI_DEFAULT_MAX_TOKENS))
    if not (raw.get("ai_reasoning_effort") or "").strip():
        set_setting(conn, "ai_reasoning_effort", config.AI_DEFAULT_REASONING_EFFORT)
    if not (raw.get("ai_timeout_seconds") or "").strip():
        set_setting(conn, "ai_timeout_seconds", str(config.AI_TIMEOUT_SECONDS))
    set_setting(conn, "ai_settings_version", "2")


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = 64):
        self._slots = threading.BoundedSemaphore(max(1, int(max_workers)))
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def main():
    if not config.SECRET_KEY:
        LOG.error("SECRET_KEY is empty; set /etc/waf-log-mirror.env")
        return 2
    conn = connect()
    try:
        init_db(conn)
        ensure_settings(conn, SETTINGS_DEFAULTS)
        _migrate_ai_key(conn)
        _migrate_ai_defaults(conn)
        source.seed_settings(conn)
        # A SIGKILLed sync leaves a running row; clear it before serving status.
        conn.execute(
            "UPDATE sync_runs SET finished_at=?, status='error', error=? "
            "WHERE status='running' AND started_at < ?",
            (int(time.time()), "同步进程在完成前退出（超时或被杀）", int(time.time()) - SYNC_STALE_SECONDS),
        )
        conn.commit()
        try:
            prune_events(conn, config.EVENT_RETENTION_DAYS)
        except Exception:
            LOG.warning("event retention cleanup failed", exc_info=True)
        if not get_setting(conn, "password_hash", ""):
            if not config.PASSWORD_HASH:
                LOG.error("PASSWORD_HASH is empty and no password exists in the local DB")
                return 2
            set_setting(conn, "password_hash", config.PASSWORD_HASH)
    finally:
        conn.close()
    srv = BoundedThreadingHTTPServer((config.BIND_HOST, config.BIND_PORT), Handler, max_workers=64)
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
