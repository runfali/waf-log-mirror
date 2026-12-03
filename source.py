# -*- coding: utf-8 -*-
"""SafeLine read-only data source adapter.

A source describes where the SafeLine PostgreSQL database is reached:

  ssh_docker  ssh to a host, then docker exec <container> psql
  ssh_psql    ssh to a host, then run psql directly
  local_psql  run psql on the console host

Every SQL call starts a session with default_transaction_read_only=on and a
statement timeout.  Only catalog reads and one COPY (SELECT ...) stream are
sent.  No INSERT/UPDATE/DELETE/DDL is ever built here.

The table shape is discovered from information_schema instead of being
assumed.  Required columns must exist; optional columns are filled with empty
values when a SafeLine version does not have them.  This keeps the console
working across SafeLine upgrades without writing to the WAF database.
"""
import hashlib
import json
import os
import re
import shlex
import subprocess
import time

import config
import crypto

MODES = ("ssh_docker", "ssh_psql", "local_psql")
AUTHS = ("key", "password")
BASIC_TABLE = "mgt_detect_log_basic"
DETAIL_TABLE = "mgt_detect_log_detail"

# Output order is part of the CSV contract shared with sync.py.
OUTPUT_COLUMNS = (
    "source_id", "event_id", "created_at", "host", "src_ip", "country", "province", "city",
    "asn_org", "attack_type", "risk_level", "action", "rule_id", "policy_name",
    "url_path", "ja4_fingerprint", "method", "status_code", "query_string",
    "payload", "req_body", "req_header", "location", "decode_path",
    "rsp_header", "rsp_body", "basic_json", "detail_json",
)

TEXT_COLUMNS = {
    "event_id", "host", "src_ip", "country", "province", "city", "asn_org",
    "rule_id", "policy_name", "url_path", "ja4_fingerprint", "method",
    "query_string", "payload", "req_body", "req_header", "location",
    "decode_path", "rsp_header", "rsp_body",
}
INT_COLUMNS = {"created_at", "attack_type", "risk_level", "action", "status_code"}
DETAIL_COLUMNS = {
    "method", "status_code", "query_string", "payload", "req_body",
    "req_header", "location", "decode_path", "rsp_header", "rsp_body",
}
REQUIRED_BASIC = {"event_id", "src_ip", "host", "url_path", "attack_type", "risk_level", "action"}
OPTIONAL_BASIC = {
    "created_at", "timestamp", "country", "province", "city", "asn_org",
    "rule_id", "policy_name", "ja4_fingerprint", "protocol", "dst_port",
    "site_uuid",
}
OPTIONAL_DETAIL = {
    "method", "status_code", "query_string", "payload", "req_body",
    "req_header", "location", "decode_path", "rsp_header", "rsp_body",
}

SOURCE_KEYS = (
    "source_mode", "source_label", "source_ssh_host", "source_ssh_port",
    "source_ssh_user", "source_auth", "source_ssh_key", "source_ssh_key_enc",
    "source_ssh_password_enc", "source_container", "source_db_user",
    "source_db_name", "source_psql_path", "source_db_host", "source_db_port",
    "source_initial_days", "source_timeout", "source_fingerprint",
    "source_schema_json", "source_tested_at", "source_version",
)


class SourceError(Exception):
    """A source problem safe to show to an administrator."""


def _int(value, default=0):
    try:
        return int(str(value).strip())
    except Exception:
        try:
            return int(float(str(value).strip()))
        except Exception:
            return default


def _bool(value) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _split_ssh(value: str):
    text = (value or "").strip()
    if "@" in text:
        user, host = text.rsplit("@", 1)
        return (user or "root"), host
    return "root", text


def default_source() -> dict:
    """Seed from environment for a first install; the UI owns it afterwards."""
    user, host = _split_ssh(_env("SSH_HOST"))
    mode = _env("SOURCE_MODE")
    if not mode:
        mode = "ssh_docker" if host else ""
    return {
        "mode": mode,
        "label": _env("SOURCE_LABEL") or ("WAF 数据源 @ " + host if host else ""),
        "ssh_host": host,
        "ssh_port": _int(_env("SSH_PORT", "22"), 22),
        "ssh_user": _env("SSH_USER") or user,
        "auth": _env("SSH_AUTH", "key") or "key",
        "ssh_key": _env("SSH_KEY") or os.path.expanduser("~/.ssh/id_rsa"),
        "ssh_key_text": "",
        "ssh_password": "",
        "container": _env("SAFELINE_PG_CONTAINER", "safeline-pg"),
        "db_user": _env("SAFELINE_DB_USER", "safeline-ce"),
        "db_name": _env("SAFELINE_DB_NAME", "safeline-ce"),
        "psql_path": _env("PSQL_PATH", "psql"),
        "db_host": _env("SAFELINE_DB_HOST"),
        "db_port": _int(_env("SAFELINE_DB_PORT", "0"), 0),
        "initial_days": _int(_env("SOURCE_INITIAL_DAYS", "30"), 30),
        "timeout": _int(_env("SOURCE_TIMEOUT", "120"), 120),
    }


def from_settings(values: dict) -> dict:
    password = ""
    credential_errors = []
    encrypted = values.get("source_ssh_password_enc", "")
    if encrypted:
        try:
            password = crypto.decrypt(encrypted)
        except Exception:
            credential_errors.append("已保存的 SSH 密码无法解密（SECRET_KEY 可能已更换），请重新输入密码")
    key_text = ""
    encrypted_key = values.get("source_ssh_key_enc", "")
    if encrypted_key:
        try:
            key_text = crypto.decrypt(encrypted_key)
        except Exception:
            credential_errors.append("已保存的 SSH 私钥无法解密（SECRET_KEY 可能已更换），请重新粘贴私钥")
    return {
        "mode": values.get("source_mode", ""),
        "label": values.get("source_label", ""),
        "ssh_host": values.get("source_ssh_host", ""),
        "ssh_port": _int(values.get("source_ssh_port", "22"), 22),
        "ssh_user": values.get("source_ssh_user", "root") or "root",
        "auth": values.get("source_auth", "key") or "key",
        "ssh_key": values.get("source_ssh_key", ""),
        "ssh_key_text": key_text,
        "ssh_password": password,
        "container": values.get("source_container", "safeline-pg") or "safeline-pg",
        "db_user": values.get("source_db_user", "safeline-ce") or "safeline-ce",
        "db_name": values.get("source_db_name", "safeline-ce") or "safeline-ce",
        "psql_path": values.get("source_psql_path", "psql") or "psql",
        "db_host": values.get("source_db_host", ""),
        "db_port": _int(values.get("source_db_port", "0"), 0),
        "initial_days": _int(values.get("source_initial_days", "30"), 30),
        "timeout": _int(values.get("source_timeout", "120"), 120),
        "credential_error": "；".join(credential_errors),
    }


def to_settings(source: dict) -> dict:
    """Serialize non-secret fields.  The password is encrypted separately."""
    return {
        "source_mode": source.get("mode", ""),
        "source_label": source.get("label", ""),
        "source_ssh_host": source.get("ssh_host", ""),
        "source_ssh_port": str(_int(source.get("ssh_port", 22), 22)),
        "source_ssh_user": source.get("ssh_user", "root") or "root",
        "source_auth": source.get("auth", "key") or "key",
        "source_ssh_key": source.get("ssh_key", ""),
        "source_container": source.get("container", "safeline-pg") or "safeline-pg",
        "source_db_user": source.get("db_user", "safeline-ce") or "safeline-ce",
        "source_db_name": source.get("db_name", "safeline-ce") or "safeline-ce",
        "source_psql_path": source.get("psql_path", "psql") or "psql",
        "source_db_host": source.get("db_host", ""),
        "source_db_port": str(_int(source.get("db_port", 0), 0)),
        "source_initial_days": str(_int(source.get("initial_days", 30), 30)),
        "source_timeout": str(_int(source.get("timeout", 120), 120)),
    }


def seed_settings(conn) -> None:
    """If no source is configured, seed defaults from the process environment."""
    from store import all_settings, set_setting

    values = all_settings(conn)
    if (values.get("source_mode") or "").strip():
        return
    src = default_source()
    if not src.get("mode"):
        return
    for key, value in to_settings(src).items():
        set_setting(conn, key, value)
    set_setting(conn, "source_fingerprint", fingerprint(src))

def configured(source: dict) -> bool:
    if source.get("mode") not in MODES:
        return False
    if source.get("mode") in ("ssh_docker", "ssh_psql"):
        return bool(source.get("ssh_host"))
    return True


def label(source: dict) -> str:
    name = (source.get("label") or "").strip()
    if name:
        return name
    mode = source.get("mode", "")
    if mode in ("ssh_docker", "ssh_psql"):
        host = source.get("ssh_host", "")
        return "WAF 数据源 @ %s" % host if host else "未配置数据源"
    if mode == "local_psql":
        return "本机 PostgreSQL"
    return "未配置数据源"


def fingerprint(source: dict) -> str:
    identity = {
        "mode": source.get("mode", ""),
        "ssh_host": source.get("ssh_host", ""),
        "ssh_port": _int(source.get("ssh_port", 22), 22),
        "ssh_user": source.get("ssh_user", "root"),
        "auth": source.get("auth", "key"),
        "container": source.get("container", ""),
        "db_user": source.get("db_user", ""),
        "db_name": source.get("db_name", ""),
        "psql_path": source.get("psql_path", ""),
        "db_host": source.get("db_host", ""),
        "db_port": _int(source.get("db_port", 0), 0),
    }
    raw = json.dumps(identity, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def validate(source: dict) -> list:
    errors = []
    credential_error = str(source.get("credential_error") or "")
    if credential_error:
        if source.get("auth") == "key" and "私钥" in credential_error:
            errors.append(credential_error)
        elif source.get("auth") == "password" and "密码" in credential_error:
            errors.append(credential_error)
    mode = source.get("mode", "")
    if mode not in MODES:
        return ["请选择数据源连接方式"]
    if mode in ("ssh_docker", "ssh_psql"):
        host = (source.get("ssh_host") or "").strip()
        user = (source.get("ssh_user") or "").strip()
        if not host:
            errors.append("SSH 主机不能为空")
        elif host.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.:%\[\]-]+", host):
            errors.append("SSH 主机格式不合法")
        if not user:
            errors.append("SSH 用户不能为空")
        elif user.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.-]+", user):
            errors.append("SSH 用户格式不合法")
        port = _int(source.get("ssh_port", 22), 22)
        if not 1 <= port <= 65535:
            errors.append("SSH 端口必须在 1-65535 之间")
        auth = source.get("auth", "key")
        if auth not in AUTHS:
            errors.append("SSH 认证方式无效")
        if auth == "key":
            if not (source.get("ssh_key") or "").strip() and not (source.get("ssh_key_text") or "").strip():
                errors.append("SSH 私钥路径或私钥内容不能为空")
            elif len((source.get("ssh_key_text") or "").strip()) > 65536:
                errors.append("SSH 私钥内容过长")
        elif not (source.get("ssh_password") or ""):
            errors.append("SSH 密码不能为空")
        elif len(source.get("ssh_password") or "") > 500:
            errors.append("SSH 密码内容过长")
    if mode == "ssh_docker":
        container = (source.get("container") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", container or ""):
            errors.append("PostgreSQL 容器名不合法")
    if mode in ("ssh_docker", "ssh_psql", "local_psql"):
        if not (source.get("db_user") or "").strip():
            errors.append("数据库用户不能为空")
        if not (source.get("db_name") or "").strip():
            errors.append("数据库名不能为空")
    if mode in ("ssh_psql", "local_psql"):
        psql_path = (source.get("psql_path") or "").strip()
        if not psql_path:
            errors.append("psql 路径不能为空")
        elif not os.path.basename(psql_path).startswith("psql"):
            errors.append("psql 路径必须以 psql 开头（例如 psql 或 /usr/bin/psql）")
    if _int(source.get("db_port", 0), 0) not in range(0, 65536):
        errors.append("数据库端口无效")
    if not 0 <= _int(source.get("initial_days", 30), 30) <= 3650:
        errors.append("初始回溯天数必须在 0-3650 之间")
    if not 10 <= _int(source.get("timeout", 120), 120) <= 600:
        errors.append("查询超时必须在 10-600 秒之间")
    return errors


def public(source: dict, values: dict = None) -> dict:
    values = values or {}
    pasted_key = bool((source.get("ssh_key_text") or "").strip())
    credential_error = str(source.get("credential_error") or "")
    key_error = "私钥" in credential_error
    password_error = "密码" in credential_error
    key_available = pasted_key or bool((source.get("ssh_key") or "").strip())
    password_available = bool(source.get("ssh_password") or "")
    return {
        "configured": configured(source),
        "label": label(source),
        "mode": source.get("mode", ""),
        "ssh_host": source.get("ssh_host", ""),
        "ssh_port": _int(source.get("ssh_port", 22), 22),
        "ssh_user": source.get("ssh_user", "root"),
        "auth": source.get("auth", "key"),
        "ssh_key": "" if pasted_key else source.get("ssh_key", ""),
        "ssh_key_set": bool(key_available and not key_error),
        "ssh_key_pasted": pasted_key,
        "ssh_password_set": bool(password_available and not password_error),
        "credential_error": credential_error,
        "container": source.get("container", "safeline-pg"),
        "db_user": source.get("db_user", "safeline-ce"),
        "db_name": source.get("db_name", "safeline-ce"),
        "psql_path": source.get("psql_path", "psql"),
        "db_host": source.get("db_host", ""),
        "db_port": _int(source.get("db_port", 0), 0),
        "initial_days": _int(source.get("initial_days", 30), 30),
        "timeout": _int(source.get("timeout", 120), 120),
        "fingerprint": values.get("source_fingerprint", ""),
        "schema_fingerprint": "",
        "tested_at": _int(values.get("source_tested_at", "0"), 0),
        "version": values.get("source_version", ""),
        "schema_warnings": [],
    }


def _askpass_path() -> str:
    data_dir = os.fspath(config.DATA_DIR)
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, "ssh-askpass.sh")
    body = "#!/bin/sh\nprintf '%s\\n' \"$SAFELINE_SSH_PASSWORD\"\n"
    try:
        old = open(path, "r", encoding="utf-8").read()
    except Exception:
        old = None
    if old != body:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(body)
        os.chmod(tmp, 0o700)
        os.replace(tmp, path)
    return path


def _key_path(source: dict) -> str:
    """Materialize a pasted private key as a 0600 file; path auth stays untouched."""
    text = (source.get("ssh_key_text") or "").strip()
    if not text:
        return os.path.expanduser(source.get("ssh_key", "") or "")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").rstrip() + "\n"
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    folder = os.path.join(os.fspath(config.DATA_DIR), "ssh-keys")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    path = os.path.join(folder, digest + ".key")
    if not os.path.exists(path):
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(normalized)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def prune_key_files(keep_path: str = "", min_age_seconds: int = 3600) -> int:
    """Delete materialized pasted keys that are no longer referenced.

    Keeps a grace period so a concurrently starting sync cannot lose the key
    between reading the settings and opening the SSH process.
    """
    folder = os.path.join(os.fspath(config.DATA_DIR), "ssh-keys")
    if not os.path.isdir(folder):
        return 0
    keep = os.path.abspath(os.path.expanduser(keep_path)) if keep_path else ""
    now = time.time()
    removed = 0
    for name in os.listdir(folder):
        if not (name.endswith(".key") or name.endswith(".tmp")):
            continue
        full = os.path.join(folder, name)
        if keep and os.path.abspath(full) == keep:
            continue
        try:
            if now - os.path.getmtime(full) < max(0, int(min_age_seconds)):
                continue
            os.unlink(full)
            removed += 1
        except OSError:
            continue
    return removed


def _ssh_command(source: dict, remote_command: str) -> list:
    policy = getattr(config, "SSH_HOST_KEY_CHECKING", "yes")
    if policy not in ("yes", "accept-new", "no"):
        policy = "yes"
    args = [
        "ssh", "-T",
        "-o", "ConnectTimeout=8",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=2",
        "-o", "LogLevel=ERROR",
        "-o", "StrictHostKeyChecking=" + policy,
    ]
    if os.name != "nt":
        # Batch sync opens one psql per 1000 rows.  Reuse a single SSH
        # transport so the WAF host does not see a new handshake per batch.
        try:
            control_dir = config.DATA_DIR / "ssh-control"
            control_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(control_dir, 0o700)
        except OSError:
            control_dir = None
        if control_dir is not None:
            token = hashlib.sha256(("%s@%s:%s" % (
                source.get("ssh_user", "root"), source.get("ssh_host", ""),
                source.get("ssh_port", 22))).encode("utf-8")).hexdigest()[:16]
            args += [
                "-o", "ControlMaster=auto",
                "-o", "ControlPath=" + str(control_dir / (token + ".sock")),
                "-o", "ControlPersist=120",
            ]
    if source.get("auth") == "password":
        args += [
            "-o", "BatchMode=no",
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password",
            "-o", "NumberOfPasswordPrompts=1",
        ]
    else:
        args += [
            "-i", _key_path(source),
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "PreferredAuthentications=publickey",
        ]
    port = _int(source.get("ssh_port", 22), 22)
    if port != 22:
        args += ["-p", str(port)]
    args += ["%s@%s" % (source.get("ssh_user", "root"), source.get("ssh_host", "")), remote_command]
    return args


def _source_env(source: dict) -> dict:
    env = os.environ.copy()
    env["HOME"] = os.fspath(config.BASE_DIR)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PGTZ"] = "UTC"
    env["PGCLIENTENCODING"] = "UTF8"
    if source.get("auth") == "password":
        env["SSH_ASKPASS"] = _askpass_path()
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = ":0"
        env["SAFELINE_SSH_PASSWORD"] = source.get("ssh_password", "")
    else:
        env.pop("SSH_ASKPASS", None)
        env.pop("SSH_ASKPASS_REQUIRE", None)
        env.pop("SAFELINE_SSH_PASSWORD", None)
    return env

def _psql_args(source: dict, inspect: bool) -> list:
    args = [
        source.get("psql_path", "psql"), "-X", "-q", "-v", "ON_ERROR_STOP=1",
        "-U", source.get("db_user", "safeline-ce"),
        "-d", source.get("db_name", "safeline-ce"),
    ]
    if (source.get("db_host") or "").strip():
        args += ["-h", source.get("db_host").strip()]
    if _int(source.get("db_port", 0), 0):
        args += ["-p", str(_int(source.get("db_port", 0), 0))]
    if inspect:
        args += ["-A", "-t", "-P", "pager=off"]
    else:
        args += ["-P", "pager=off"]
    timeout = _int(source.get("timeout", 120), 120)
    setup = [
        "SET default_transaction_read_only=on",
        "SET statement_timeout=%d" % (timeout * 1000),
        "SET lock_timeout=5000",
        "SET idle_in_transaction_session_timeout=%d" % ((timeout + 5) * 1000),
    ]
    for statement in setup:
        args += ["-c", statement]
    return args


def build_command(source: dict, sql: str, inspect: bool = False):
    """Return (argv, env) for one read-only psql session."""
    psql = _psql_args(source, inspect)
    if source.get("mode") == "ssh_docker":
        remote = ["docker", "exec", source.get("container", "safeline-pg")] + psql
    elif source.get("mode") == "ssh_psql":
        remote = psql
    else:
        return psql + ["-c", sql], _source_env(source)
    remote_cmd = " ".join(shlex.quote(part) for part in remote + ["-c", sql])
    return _ssh_command(source, remote_cmd), _source_env(source)


def _scrub(text: str, source: dict) -> str:
    for secret in (source.get("ssh_password") or "", source.get("ssh_key_text") or ""):
        if secret:
            text = text.replace(secret, "***")
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return "\n".join(lines[-4:])[:1200] or "无详细错误"


def _run(source: dict, sql: str, inspect: bool = False, timeout: int = None) -> str:
    argv, env = build_command(source, sql, inspect=inspect)
    wait = (timeout or _int(source.get("timeout", 120), 120)) + 10
    try:
        proc = subprocess.run(
            argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=wait,
        )
    except FileNotFoundError as exc:
        raise SourceError("找不到命令：%s" % exc.filename)
    except subprocess.TimeoutExpired:
        raise SourceError("连接或查询超时（%s 秒）" % wait)
    except Exception as exc:
        raise SourceError("执行失败：%s" % exc)
    if proc.returncode != 0:
        raise SourceError("连接失败（exit %s）：%s" % (proc.returncode, _scrub(proc.stderr, source)))
    return proc.stdout


def _catalog_sql() -> str:
    tables = "('%s','%s')" % (BASIC_TABLE, DETAIL_TABLE)
    return (
        "SELECT json_build_object("
        "'server_version', current_setting('server_version'),"
        "'database', current_database(),"
        "'user', current_user,"
        "'readonly', current_setting('default_transaction_read_only'),"
        "'tables', (SELECT coalesce(json_agg(table_name ORDER BY table_name), '[]'::json) "
        "FROM information_schema.tables WHERE table_schema = ANY(current_schemas(false)) "
        "AND table_name IN " + tables + "),"
        "'columns', (SELECT coalesce(json_agg(json_build_object("
        "'table', table_name, 'name', column_name, 'type', data_type,"
        "'nullable', is_nullable, 'position', ordinal_position) ORDER BY table_name, ordinal_position), '[]'::json) "
        "FROM information_schema.columns WHERE table_schema = ANY(current_schemas(false)) "
        "AND table_name IN " + tables + ")"
        ")::text"
    )


def inspect(source: dict) -> dict:
    """Probe the source and return a normalized, serializable schema."""
    errors = validate(source)
    if errors:
        raise SourceError("；".join(errors))
    started = time.time()
    out = _run(source, _catalog_sql(), inspect=True, timeout=30)
    text = (out or "").strip()
    if not text:
        raise SourceError("探测没有返回数据")
    try:
        payload = json.loads(text)
    except Exception:
        raise SourceError("探测返回格式异常：%s" % text[:300])
    if not isinstance(payload, dict):
        raise SourceError("探测返回格式异常")
    if str(payload.get("readonly", "")).lower() != "on":
        raise SourceError("远端会话不是只读模式，已拒绝继续")
    tables = payload.get("tables") or []
    columns = payload.get("columns") or []
    basic = {}
    detail = {}
    for col in columns:
        if not isinstance(col, dict):
            continue
        name = col.get("name", "")
        if col.get("table") == BASIC_TABLE:
            basic[name] = {
                "type": col.get("type", ""),
                "nullable": col.get("nullable") == "YES",
                "position": _int(col.get("position", 0), 0),
            }
        elif col.get("table") == DETAIL_TABLE:
            detail[name] = {
                "type": col.get("type", ""),
                "nullable": col.get("nullable") == "YES",
                "position": _int(col.get("position", 0), 0),
            }
    missing_required = sorted(REQUIRED_BASIC - set(basic))
    missing_optional = sorted((OPTIONAL_BASIC - set(basic)) | (OPTIONAL_DETAIL - set(detail)))
    if missing_required:
        raise SourceError("必需字段缺失：%s（这不像 WAF 检测日志表）" % ", ".join(missing_required))
    if "created_at" not in basic and "timestamp" not in basic:
        raise SourceError("缺少 created_at 与 timestamp，无法按时间增量同步")
    if BASIC_TABLE not in tables:
        raise SourceError("没有找到 %s 表" % BASIC_TABLE)
    warnings = []
    if "created_at" not in basic:
        warnings.append("basic.created_at 不存在，已回退到 timestamp；该版本可能存在时间精度问题")
    if DETAIL_TABLE not in tables:
        warnings.append("没有找到 %s 表，详情字段将为空" % DETAIL_TABLE)
    if missing_optional:
        warnings.append("可选字段缺失：%s" % ", ".join(missing_optional))
    schema = {
        "server_version": payload.get("server_version", ""),
        "database": payload.get("database", ""),
        "user": payload.get("user", ""),
        "readonly": payload.get("readonly", ""),
        "tables": {"basic": BASIC_TABLE in tables, "detail": DETAIL_TABLE in tables},
        "columns": {"basic": basic, "detail": detail},
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "warnings": warnings,
        "probed_at": int(time.time()),
    }
    schema["fingerprint"] = hashlib.sha256(
        json.dumps(schema["columns"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "ok": True,
        "elapsed_ms": int((time.time() - started) * 1000),
        "server_version": schema["server_version"],
        "database": schema["database"],
        "user": schema["user"],
        "readonly": schema["readonly"],
        "tables": schema["tables"],
        "columns": schema["columns"],
        "schema_fingerprint": schema["fingerprint"],
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "warnings": warnings,
        "schema": schema,
    }

def _column_expr(alias: str, col: str, available: dict) -> str:
    if col not in available:
        return "''" if col in TEXT_COLUMNS else "0"
    if col in TEXT_COLUMNS:
        return "COALESCE(%s.%s, '')" % (alias, col)
    return "COALESCE(%s.%s, 0)" % (alias, col)


def select_sql(schema: dict, cursor: int = 0, batch_rows: int = 500) -> str:
    basic = schema.get("columns", {}).get("basic", {})
    detail = schema.get("columns", {}).get("detail", {})
    has_detail = bool(schema.get("tables", {}).get("detail")) and bool(detail)
    if "id" not in basic:
        raise SourceError("基本表缺少 id，无法使用 id 游标同步")
    if "created_at" in basic:
        created_expr = "COALESCE(b.created_at, 0)"
    elif "timestamp" in basic:
        created_expr = "COALESCE(b.timestamp, 0)"
    else:
        raise SourceError("缺少时间字段，无法同步")
    selected = []
    for col in OUTPUT_COLUMNS:
        if col == "source_id":
            selected.append("b.id AS source_id")
        elif col == "basic_json":
            selected.append("row_to_json(b)::text AS basic_json")
        elif col == "detail_json":
            if has_detail:
                selected.append("row_to_json(d)::text AS detail_json")
            else:
                selected.append("NULL::text AS detail_json")
        elif col == "created_at":
            selected.append("%s AS created_at" % created_expr)
        elif col in DETAIL_COLUMNS:
            if has_detail:
                selected.append(_column_expr("d", col, detail) + " AS " + col)
            else:
                selected.append(("''" if col in TEXT_COLUMNS else "0") + " AS " + col)
        else:
            selected.append(_column_expr("b", col, basic) + " AS " + col)
    join = " LEFT JOIN %s d ON d.event_id = b.event_id" % DETAIL_TABLE if has_detail else ""
    cursor = max(0, int(cursor or 0))
    batch_rows = max(1, min(int(batch_rows or 500), 10000))
    where = "b.id > %d" % cursor
    return "COPY (SELECT %s FROM %s b%s WHERE %s ORDER BY b.id LIMIT %d) TO STDOUT WITH CSV HEADER" % (
        ", ".join(selected), BASIC_TABLE, join, where, batch_rows,
    )


def stream(source: dict, schema: dict, cursor: int = 0, batch_rows: int = 500):
    """Start a single read-only COPY stream and return (proc, wait_seconds)."""
    argv, env = build_command(source, select_sql(schema, cursor, batch_rows), inspect=False)
    wait = _int(source.get("timeout", 120), 120) + 30
    try:
        proc = subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
    except FileNotFoundError as exc:
        raise SourceError("找不到命令：%s" % exc.filename)
    except Exception as exc:
        raise SourceError("无法启动同步进程：%s" % exc)
    return proc, wait


def max_source_id(source: dict) -> int:
    """Read the current maximum basic.id; the session stays read-only."""
    out = _run(source, "SELECT COALESCE(max(id), 0) FROM %s" % BASIC_TABLE,
               inspect=True, timeout=30)
    return _int((out or "").strip(), 0)


def initial_cursor(source: dict, initial_days: int) -> int:
    """First id inside the configured initial window, or the current max."""
    days = max(0, _int(initial_days, 0))
    if not days:
        return 0
    cutoff = max(0, int(time.time()) - days * 86400)
    out = _run(source, "SELECT COALESCE(min(id), 0) FROM %s WHERE created_at >= %d" %
               (BASIC_TABLE, cutoff), inspect=True, timeout=30)
    cursor = _int((out or "").strip(), 0)
    return cursor if cursor > 0 else max_source_id(source)


def probe_saved(conn) -> dict:
    from store import all_settings

    values = all_settings(conn)
    src = from_settings(values)
    return inspect(src)


__all__ = [
    "MODES", "AUTHS", "OUTPUT_COLUMNS", "SOURCE_KEYS", "SourceError",
    "default_source", "from_settings", "to_settings", "seed_settings",
    "configured", "label", "fingerprint", "validate", "public", "inspect",
    "select_sql", "build_command", "stream", "max_source_id", "initial_cursor",
    "probe_saved", "prune_key_files",
]



