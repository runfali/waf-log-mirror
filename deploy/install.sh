#!/usr/bin/env bash
# WAF Log Mirror installer (read-only WAF observation console).
# Idempotent: re-running updates code and units, but preserves the existing env,
# local mirror and credentials.
#
# Optional first-install seed:
#   WAF_HOST=10.0.0.10 SSH_USER=root bash deploy/install.sh
# If WAF_HOST is omitted, the console starts unconfigured and the data source is
# entered in Settings after the first login.
set -euo pipefail

APP_DIR="/opt/waf-log-mirror"
DATA_DIR="/var/lib/waf-log-mirror"
ENV_FILE="/etc/waf-log-mirror.env"
CRED_FILE="/root/waf-log-mirror-credentials.txt"
SERVICE_USER="waf-log-mirror"
PORT="${PORT:-18081}"
WAF_HOST="${WAF_HOST:-}"
SSH_USER="${SSH_USER:-root}"
SSH_HOST="${SSH_HOST:-}"
CONSOLE_HOST="${CONSOLE_HOST:-}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ALLOW_CIDRS="${ALLOW_CIDRS:-10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32}"

if [[ "${EUID}" -ne 0 ]]; then echo "must run as root" >&2; exit 1; fi
if [[ ! -f "${SRC_DIR}/app.py" ]]; then echo "package incomplete: ${SRC_DIR}/app.py missing" >&2; exit 1; fi
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 - <<'PY'
import sys
if sys.version_info < (3, 9):
    raise SystemExit("Python 3.9+ is required")
PY

if [[ -z "${SSH_HOST}" && -n "${WAF_HOST}" ]]; then
  SSH_HOST="${SSH_USER}@${WAF_HOST}"
fi
if [[ -z "${CONSOLE_HOST}" ]]; then
  CONSOLE_HOST="$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
[[ -n "${CONSOLE_HOST}" ]] || CONSOLE_HOST="<server-ip>"

# --- service account -------------------------------------------------------
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${APP_DIR}" --shell /usr/sbin/nologin "${SERVICE_USER}"
fi
install -d -m 0755 -o root -g root "${APP_DIR}" "${APP_DIR}/static" "${APP_DIR}/deploy"
install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${DATA_DIR}" "${APP_DIR}/.ssh"

# --- code and assets -------------------------------------------------------
install -m 0644 "${SRC_DIR}/app.py" "${SRC_DIR}/sync.py" "${SRC_DIR}/store.py" \
  "${SRC_DIR}/config.py" "${SRC_DIR}/source.py" "${SRC_DIR}/crypto.py" "${APP_DIR}/"
install -m 0644 "${SRC_DIR}/static/"* "${APP_DIR}/static/"
install -m 0644 "${SRC_DIR}/README.md" "${APP_DIR}/README.md" 2>/dev/null || true
chown -R root:"${SERVICE_USER}" "${APP_DIR}"
find "${APP_DIR}" -type d -exec chmod 0755 {} +
find "${APP_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 "${APP_DIR}/deploy" 2>/dev/null || true
chmod 0700 "${APP_DIR}/.ssh"
chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.ssh"
# Re-running the installer must not relax an existing key or known_hosts.
find "${APP_DIR}/.ssh" -type f -exec chown "${SERVICE_USER}:${SERVICE_USER}" {} + -exec chmod 0600 {} + 2>/dev/null || true

# --- optional SSH material for a first-install seed ------------------------
KEY=""
if [[ -n "${WAF_HOST}" ]]; then
  if [[ -n "${SSH_KEY:-}" && -f "${SSH_KEY}" ]]; then
    KEY="${SSH_KEY}"
  elif [[ -f /root/.ssh/id_rsa ]]; then
    KEY="/root/.ssh/id_rsa"
  elif [[ -f /root/.ssh/id_ed25519 ]]; then
    KEY="/root/.ssh/id_ed25519"
  fi
  if [[ -n "${KEY}" ]]; then
    install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${KEY}" "${APP_DIR}/.ssh/id_rsa"
    if [[ -f /root/.ssh/known_hosts ]]; then
      install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" /root/.ssh/known_hosts "${APP_DIR}/.ssh/known_hosts"
    else
      : > "${APP_DIR}/.ssh/known_hosts"
    fi
    ssh-keyscan -H "${WAF_HOST}" >> "${APP_DIR}/.ssh/known_hosts" 2>/dev/null || true
    sort -u "${APP_DIR}/.ssh/known_hosts" -o "${APP_DIR}/.ssh/known_hosts" 2>/dev/null || true
    chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.ssh/known_hosts"
    chmod 0600 "${APP_DIR}/.ssh/known_hosts"
    echo "[1/5] checking SSH as root and service account"
    ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes "${SSH_HOST}" "hostname" >/dev/null || true
    runuser -u "${SERVICE_USER}" -- env HOME="${APP_DIR}" ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes "${SSH_HOST}" "hostname" >/dev/null || {
      echo "WARNING: SSH preflight as ${SERVICE_USER} failed; configure credentials in Settings." >&2
    }
  else
    echo "[1/5] no SSH key found; skipping first-install seed (configure in Settings)"
  fi
else
  echo "[1/5] WAF_HOST not set; starting unconfigured (configure in Settings)"
fi

# --- environment and credentials ------------------------------------------
if [[ ! -f "${ENV_FILE}" ]]; then
  umask 077
  read -r ADMIN_PASSWORD ADMIN_HASH < <(python3 - <<'PY'
import hashlib, secrets
password = secrets.token_urlsafe(12)
salt = secrets.token_hex(16)
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 260000).hex()
print(password, "pbkdf2_sha256$260000$%s$%s" % (salt, digest))
PY
)
  SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  {
    printf 'CONSOLE_USER=%s\n' 'admin'
    printf 'PASSWORD_HASH=%s\n' "${ADMIN_HASH}"
    printf 'SECRET_KEY=%s\n' "${SECRET}"
    printf 'BIND_HOST=%s\n' '0.0.0.0'
    printf 'BIND_PORT=%s\n' "${PORT}"
    printf 'SESSION_HOURS=%s\n' '12'
    printf 'ALLOW_CIDRS=%s\n' "${ALLOW_CIDRS}"
    printf 'COOKIE_SECURE=%s\n' '0'
    printf 'AI_ALLOW_PRIVATE_NETWORKS=%s\n' '0'
    printf 'EVENT_RETENTION_DAYS=%s\n' '90'
    printf 'SSH_HOST_KEY_CHECKING=%s\n' 'yes'
    printf 'SOURCE_INITIAL_DAYS=%s\n' '30'
    if [[ -n "${SSH_HOST}" ]]; then printf 'SSH_HOST=%s\n' "${SSH_HOST}"; fi
  } > "${ENV_FILE}"
  chown root:"${SERVICE_USER}" "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
  {
    printf 'WAF Log Mirror 控制台凭据\n'
    printf 'URL:      http://%s:%s\n' "${CONSOLE_HOST}" "${PORT}"
    printf '账号:     admin\n'
    printf '密码:     %s\n' "${ADMIN_PASSWORD}"
    printf '生成时间: %s\n' "$(date -Is)"
    printf '\n首次登录后请在“设置 → 账号安全”修改密码。\n'
  } > "${CRED_FILE}"
  chmod 0600 "${CRED_FILE}"
  unset ADMIN_PASSWORD ADMIN_HASH SECRET
  echo "[2/5] generated credentials -> ${CRED_FILE}"
else
  echo "[2/5] existing ${ENV_FILE} preserved"
  if [[ ! -f "${CRED_FILE}" ]]; then
    echo "WARNING: ${CRED_FILE} is missing; password cannot be recovered from the hash." >&2
  fi
fi

# --- units -----------------------------------------------------------------
install -m 0644 "${SRC_DIR}/deploy/waf-log-mirror.service" /etc/systemd/system/waf-log-mirror.service
install -m 0644 "${SRC_DIR}/deploy/waf-log-mirror-sync.service" /etc/systemd/system/waf-log-mirror-sync.service
install -m 0644 "${SRC_DIR}/deploy/waf-log-mirror-sync.timer" /etc/systemd/system/waf-log-mirror-sync.timer
systemctl daemon-reload

# --- port preflight --------------------------------------------------------
if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${PORT}$"; then
  if ! systemctl is-active --quiet waf-log-mirror.service; then
    echo "port ${PORT} is occupied by another process" >&2
    ss -ltnp | grep -E "[:.]${PORT}\b" >&2 || true
    exit 1
  fi
fi

# --- start -----------------------------------------------------------------
echo "[3/5] starting API service"
systemctl enable waf-log-mirror.service >/dev/null
systemctl restart waf-log-mirror.service
sleep 1
curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null || {
  echo "health check failed; recent logs:" >&2
  journalctl -u waf-log-mirror.service -n 40 --no-pager >&2 || true
  exit 1
}

echo "[4/5] running initial mirror sync (one-shot)"
if grep -q '^SSH_HOST=' "${ENV_FILE}" 2>/dev/null; then
  if ! systemctl start waf-log-mirror-sync.service; then
    echo "initial sync failed; recent logs:" >&2
    journalctl -u waf-log-mirror-sync.service -n 50 --no-pager >&2 || true
    echo "API is up; configure or fix the data source in Settings, then sync again." >&2
  fi
else
  echo "no SSH_HOST seed; open Settings and save a data source to start syncing"
fi

echo "[5/5] enabling five-minute timer"
systemctl enable --now waf-log-mirror-sync.timer >/dev/null

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
  echo "ufw: allowed ${PORT}/tcp"
fi

echo
echo "WAF Log Mirror is ready."
echo "  URL:  http://${CONSOLE_HOST}:${PORT}"
echo "  Credentials: ${CRED_FILE}"
echo "  Health: curl -fsS http://127.0.0.1:${PORT}/healthz"
echo "  Logs:   journalctl -u waf-log-mirror.service -f"
