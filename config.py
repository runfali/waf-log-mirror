# -*- coding: utf-8 -*-
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("SAFELINE_DATA_DIR", "/var/lib/safeline-console"))
DB_PATH = DATA_DIR / "safeline.db"
STATIC_DIR = BASE_DIR / "static"
ENV_FILE = Path(os.environ.get("SAFELINE_ENV_FILE", "/etc/safeline-console.env"))

def _load_env_file() -> None:
    if not ENV_FILE.is_file():
        return
    for raw in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))

_load_env_file()

APP_VERSION = "1.2.0"
AI_TIMEOUT_SECONDS = int(os.environ.get("AI_TIMEOUT_SECONDS", "90"))

BIND_HOST = os.environ.get("BIND_HOST", "0.0.0.0")
BIND_PORT = int(os.environ.get("BIND_PORT", "18081"))
CONSOLE_USER = os.environ.get("CONSOLE_USER", "admin")
PASSWORD_HASH = os.environ.get("PASSWORD_HASH", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
ALLOW_CIDRS = [x.strip() for x in os.environ.get("ALLOW_CIDRS", "10.0.0.0/8,127.0.0.1/32").split(",") if x.strip()]
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "12"))
SYNC_SCRIPT = BASE_DIR / "sync.py"
SSH_HOST = os.environ.get("SSH_HOST", "root@10.5.0.61")

ATTACK_TYPES = {
    0: "SQL 注入", 1: "XSS 跨站脚本", 2: "CSRF", 3: "SSRF", 5: "WebShell",
    6: "Java 反序列化", 7: "远程代码执行", 8: "代码执行", 9: "命令注入",
    10: "文件上传", 11: "文件包含", 14: "敏感路径扫描", 17: "组件漏洞利用",
    20: "文件上传（规则）", 22: "业务 API 异常", 29: "SSTI 模板注入",
}
RISK_NAMES = {3: "高危", 2: "中危", 1: "低危"}
ACTION_NAMES = {0: "放行", 1: "拦截"}

# 引擎内置规则 ID -> 可读名称（m_rule/<hash> 为规则库规则）
RULE_NAMES = {
    "m_sqli": "SQL 注入",
    "m_xss": "XSS 跨站脚本",
    "m_cmd_injection": "命令注入",
    "m_file_upload": "文件上传",
    "m_php_code_injection": "PHP 代码注入",
    "m_java": "Java 代码注入",
    "m_asp_code_injection": "ASP 代码注入",
    "m_file_include": "文件包含",
    "m_ssrf": "SSRF",
    "m_java_unserialize": "Java 反序列化",
    "m_php_unserialize": "PHP 反序列化",
    "m_ssti": "SSTI 模板注入",
    "m_csrf": "CSRF",
    "m_path_traversal": "路径穿越",
}

def rule_label(rule_id, attack_type=None) -> str:
    rid = str(rule_id or "")
    if rid in RULE_NAMES:
        return RULE_NAMES[rid]
    if rid.startswith("m_rule/"):
        return "内置规则 · %s" % rid.split("/", 1)[1][:8]
    if rid.startswith("m_"):
        return rid[2:].replace("_", " ")
    return "其他规则"

def type_name(value) -> str:
    try:
        return ATTACK_TYPES.get(int(value), "其他（%s）" % value)
    except Exception:
        return "未知"
