#!/usr/bin/env bash
# SafeLine read-only console installer for 10.200.0.5.
# Idempotent: re-running updates code and units, but preserves credentials.
set -euo pipefail

APP_DIR="/opt/safeline-console"
DATA_DIR="/var/lib/safeline-console"
ENV_FILE="/etc/safeline-console.env"
CRED_FILE="/root/safeline-console-credentials.txt"
SERVICE_USER="safeline-console"
PORT="18081"
WAF_HOST="10.5.0.61"
SSH_HOST="root@${WAF_HOST}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then echo "must run as root" >&2; exit 1; fi
if [[ ! -f "${SRC_DIR}/app.py" ]]; then echo "package incomplete: ${SRC_DIR}/app.py missing" >&2; exit 1; fi
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
python3 - <<'PY'
import sys
if sys.version_info < (3, 9):
    raise SystemExit("Python 3.9+ is required")
PY

# --- service account -------------------------------------------------------
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${APP_DIR}" --shell /usr/sbin/nologin "${SERVICE_USER}"
fi
install -d -m 0755 -o root -g root "${APP_DIR}" "${APP_DIR}/static" "${APP_DIR}/deploy"
install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${DATA_DIR}" "${APP_DIR}/.ssh"

# --- code and assets -------------------------------------------------------
install -m 0644 "${SRC_DIR}/app.py" "${SRC_DIR}/sync.py" "${SRC_DIR}/store.py" "${SRC_DIR}/config.py" "${APP_DIR}/"
install -m 0644 "${SRC_DIR}/static/"* "${APP_DIR}/static/"
install -m 0644 "${SRC_DIR}/README.md" "${APP_DIR}/README.md" 2>/dev/null || true
chown -R root:"${SERVICE_USER}" "${APP_DIR}"
find "${APP_DIR}" -type d -exec chmod 0755 {} +
find "${APP_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 "${APP_DIR}/deploy" 2>/dev/null || true
chmod 0700 "${APP_DIR}/.ssh"
chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.ssh"

# --- SSH material for the service account ----------------------------------
if [[ ! -f /root/.ssh/id_rsa && ! -f /root/.ssh/id_ed25519 ]]; then
  echo "no /root/.ssh/id_rsa or id_ed25519 found; add a key first" >&2
  exit 1
fi
KEY="/root/.ssh/id_rsa"
[[ -f "${KEY}" ]] || KEY="/root/.ssh/id_ed25519"
install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${KEY}" "${APP_DIR}/.ssh/id_rsa"
if [[ -f /root/.ssh/known_hosts ]]; then
  install -m 0600 -o "${SERVICE_USER}" -g "${SERVICE_USER}" /root/.ssh/known_hosts "${APP_DIR}/.ssh/known_hosts"
else
  : > "${APP_DIR}/.ssh/known_hosts"
  chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.ssh/known_hosts"
  chmod 0600 "${APP_DIR}/.ssh/known_hosts"
fi
ssh-keyscan -H "${WAF_HOST}" >> "${APP_DIR}/.ssh/known_hosts" 2>/dev/null || true
sort -u "${APP_DIR}/.ssh/known_hosts" -o "${APP_DIR}/.ssh/known_hosts"
chown "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/.ssh/known_hosts"
chmod 0600 "${APP_DIR}/.ssh/known_hosts"

echo "[1/5] checking SSH as root and service account"
ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new "${SSH_HOST}" "hostname" >/dev/null
runuser -u "${SERVICE_USER}" -- env HOME="${APP_DIR}" ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes "${SSH_HOST}" "hostname" >/dev/null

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
    printf 'ALLOW_CIDRS=%s\n' '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32'
    printf 'SSH_HOST=%s\n' "${SSH_HOST}"
  } > "${ENV_FILE}"
  chown root:"${SERVICE_USER}" "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
  {
    printf 'SafeLine 雷池观测台\n'
    printf 'URL:      http://10.200.0.5:%s\n' "${PORT}"
    printf '账号:     admin\n'
    printf '密码:     %s\n' "${ADMIN_PASSWORD}"
    printf '生成时间: %s\n' "$(date -Is)"
    printf '\n重置密码请重新生成本文件并重启 safeline-console.service。\n'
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
install -m 0644 "${SRC_DIR}/deploy/safeline-console.service" /etc/systemd/system/safeline-console.service
install -m 0644 "${SRC_DIR}/deploy/safeline-console-sync.service" /etc/systemd/system/safeline-console-sync.service
install -m 0644 "${SRC_DIR}/deploy/safeline-console-sync.timer" /etc/systemd/system/safeline-console-sync.timer
systemctl daemon-reload

# --- port preflight --------------------------------------------------------
if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${PORT}$"; then
  if ! systemctl is-active --quiet safeline-console.service; then
    echo "port ${PORT} is occupied by another process" >&2
    ss -ltnp | grep -E "[:.]${PORT}\b" >&2 || true
    exit 1
  fi
fi

# --- start -----------------------------------------------------------------
echo "[3/5] starting API service"
systemctl enable safeline-console.service >/dev/null
systemctl restart safeline-console.service
sleep 1
curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null || {
  echo "health check failed; recent logs:" >&2
  journalctl -u safeline-console.service -n 40 --no-pager >&2 || true
  exit 1
}

echo "[4/5] running initial mirror sync (one-shot)"
if ! systemctl start safeline-console-sync.service; then
  echo "initial sync failed; recent logs:" >&2
  journalctl -u safeline-console-sync.service -n 50 --no-pager >&2 || true
  echo "API is up, but the mirror may be empty. Fix sync before using reports." >&2
fi

echo "[5/5] enabling five-minute timer"
systemctl enable --now safeline-console-sync.timer >/dev/null

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
  echo "ufw: allowed ${PORT}/tcp"
fi

echo
echo "SafeLine console is ready."
echo "  URL:  http://10.200.0.5:${PORT}"
echo "  Credentials: ${CRED_FILE}"
echo "  Health: curl -fsS http://127.0.0.1:${PORT}/healthz"
echo "  Logs:   journalctl -u safeline-console.service -f"
