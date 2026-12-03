# -*- coding: utf-8 -*-
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("WAF_LOG_MIRROR_DATA_DIR", "/var/lib/waf-log-mirror"))
DB_PATH = DATA_DIR / "waf-log-mirror.db"
STATIC_DIR = BASE_DIR / "static"
ENV_FILE = Path(os.environ.get("WAF_LOG_MIRROR_ENV_FILE", "/etc/waf-log-mirror.env"))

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

APP_VERSION = "1.4.0"
AI_TIMEOUT_SECONDS = int(os.environ.get("AI_TIMEOUT_SECONDS", "120"))
AI_DEFAULT_MAX_TOKENS = 16384
AI_MAX_TOKENS = 262144
AI_DEFAULT_REASONING_EFFORT = "low"
AI_REASONING_EFFORTS = ("low", "medium", "high")
AI_MIN_TIMEOUT_SECONDS = 5
AI_MAX_TIMEOUT_SECONDS = 1800
AI_MAX_RESPONSE_BYTES = int(os.environ.get("AI_MAX_RESPONSE_BYTES", "16777216"))
# 有据模式：事实包 + 证据编号 + 服务端校验。默认开；AI_GROUNDED_MODE=0 可一键回退旧提示词。
AI_GROUNDED_MODE = (os.environ.get("AI_GROUNDED_MODE", "1").strip().lower() in ("1", "true", "yes", "on"))
# 部署在 HTTPS 反向代理之后时设为 1，会话 Cookie 才会带 Secure。
COOKIE_SECURE = (os.environ.get("COOKIE_SECURE", "0").strip().lower() in ("1", "true", "yes", "on"))
# 可选：只允许访问这些模型主机（逗号分隔，支持精确主机名或 .suffix 后缀）。
AI_ALLOWED_HOSTS = [x.strip().lower() for x in os.environ.get("AI_ALLOWED_HOSTS", "").split(",") if x.strip()]
# 允许模型地址指向回环/私网。默认关闭，避免把已保存的 Key 发给内网任意地址。
AI_ALLOW_PRIVATE_NETWORKS = (os.environ.get("AI_ALLOW_PRIVATE_NETWORKS", "0").strip().lower() in ("1", "true", "yes", "on"))
# 本地镜像事件保留天数；0 表示不自动清理。全量镜像默认长期保留。
EVENT_RETENTION_DAYS = int(os.environ.get("EVENT_RETENTION_DAYS", "0"))
# SSH 主机密钥策略。默认 yes；首次接入新主机时可由运维预置 known_hosts。
SSH_HOST_KEY_CHECKING = os.environ.get("SSH_HOST_KEY_CHECKING", "yes").strip().lower()

BIND_HOST = os.environ.get("BIND_HOST", "0.0.0.0")
BIND_PORT = int(os.environ.get("BIND_PORT", "18081"))
CONSOLE_USER = os.environ.get("CONSOLE_USER", "admin")
PASSWORD_HASH = os.environ.get("PASSWORD_HASH", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
ALLOW_CIDRS = [x.strip() for x in os.environ.get("ALLOW_CIDRS", "10.0.0.0/8,127.0.0.1/32").split(",") if x.strip()]
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "12"))
SYNC_SCRIPT = BASE_DIR / "sync.py"
# 开源默认不预置任何生产地址。首次安装可用 SSH_HOST 播种数据源，之后由设置页管理。
SSH_HOST = os.environ.get("SSH_HOST", "")

# 官方 management/pkg/constants/detectlog.go 的 AttackType 全量映射
ATTACK_TYPES = {
    -4: "超长数据", -3: "黑名单", -2: "白名单", -1: "非攻击",
    0: "SQL 注入", 1: "XSS", 2: "CSRF", 3: "SSRF", 4: "拒绝服务",
    5: "后门", 6: "反序列化", 7: "代码执行", 8: "代码注入",
    9: "命令注入", 10: "文件上传", 11: "文件包含", 12: "重定向",
    13: "权限不当", 14: "信息泄露", 15: "未授权访问", 16: "不安全的配置",
    17: "XXE", 18: "XPath 注入", 19: "LDAP 注入", 20: "目录穿越",
    21: "扫描器", 22: "水平权限绕过", 23: "垂直权限绕过", 24: "文件修改",
    25: "文件读取", 26: "文件删除", 27: "逻辑错误", 28: "CRLF 注入",
    29: "模板注入", 30: "点击劫持", 31: "缓冲区溢出", 32: "整数溢出",
    33: "格式化字符串", 34: "条件竞争", 35: "HTTP 协议违规",
    61: "超时", 62: "未知", 63: "威胁情报", 64: "Cookie 篡改",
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
