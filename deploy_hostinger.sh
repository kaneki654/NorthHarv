#!/usr/bin/env bash
# NorthHarv deployment for a Hostinger Linux VPS behind Cloudflare Tunnel.
#
# Run from the repository root as root on the VPS:
#   sudo bash deploy_hostinger.sh
#
# The script never writes a plaintext admin password to the repository. It
# prompts for one and stores only the PBKDF2 verifier in /etc/northharv.env.
# Cloudflare's published application route must point at:
#   http://127.0.0.1:8081
# The optional tunnel token is read silently and stored root-only.

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SOURCE_ROOT="${NORTHHARV_SOURCE_ROOT:-$SCRIPT_DIR}"
APP_ROOT="${NORTHHARV_APP_ROOT:-/opt/northharv}"
SERVICE_NAME="northharv"
SERVICE_USER="${NORTHHARV_SERVICE_USER:-northharv}"
APP_PORT="${NORTHHARV_PORT:-8081}"
ENV_FILE="/etc/northharv.env"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
TUNNEL_TOKEN_FILE="/etc/cloudflared/${SERVICE_NAME}.token"
TUNNEL_SERVICE_FILE="/etc/systemd/system/cloudflared-${SERVICE_NAME}.service"
PROTECT_HOME="true"
if [[ "$APP_ROOT" == /home/* || "$APP_ROOT" == /root/* ]]; then
  # Hostinger users commonly upload the repository below /home.  Hiding /home
  # would make the service unable to read its own working directory.
  PROTECT_HOME="false"
fi

log() { printf '\n[NorthHarv] %s\n' "$*"; }
die() { printf '\n[NorthHarv] ERROR: %s\n' "$*" >&2; exit 1; }

trap 'die "Deployment failed at line $LINENO. Check the output above."' ERR

[[ "$(id -u)" -eq 0 ]] || die "Run this script as root on a Hostinger VPS."
[[ -f "$SOURCE_ROOT/run.py" ]] || die "run.py was not found under $SOURCE_ROOT. Upload the full repository or set NORTHHARV_SOURCE_ROOT."
[[ -f "$SOURCE_ROOT/requirements.txt" ]] || die "requirements.txt was not found under $SOURCE_ROOT."

if ! command -v apt-get >/dev/null 2>&1; then
  die "This installer targets a Debian/Ubuntu Hostinger VPS. Install the dependencies manually on another Linux distribution."
fi

log "Installing system prerequisites"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl iproute2 rsync python3 python3-venv python3-pip

if systemctl cat "$SERVICE_NAME.service" >/dev/null 2>&1; then
  # A previous interrupted deployment may have left a restart loop behind.
  systemctl stop "$SERVICE_NAME.service" || true
fi

if [[ "$SOURCE_ROOT" != "$APP_ROOT" ]]; then
  log "Staging the application under $APP_ROOT"
  install -d -m 0755 "$APP_ROOT"
  rsync -a \
    --exclude '.venv/' \
    --exclude '__pycache__/' \
    --exclude '*.pyc' \
    "$SOURCE_ROOT/" "$APP_ROOT/"
fi

[[ -f "$APP_ROOT/run.py" ]] || die "run.py was not found under $APP_ROOT after staging."
[[ -f "$APP_ROOT/requirements.txt" ]] || die "requirements.txt was not found under $APP_ROOT after staging."

if command -v ss >/dev/null 2>&1 \
  && ss -ltnH | awk -v port=":$APP_PORT" 'index($4, port) > 0 { found=1 } END { exit found ? 0 : 1 }'; then
  die "TCP port $APP_PORT is already in use. Set NORTHHARV_PORT to a free port before deploying."
fi

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  log "Creating the least-privileged service account"
  useradd --system --home-dir "$APP_ROOT" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

log "Creating the Python virtual environment"
python3 -m venv "$APP_ROOT/.venv"
"$APP_ROOT/.venv/bin/python" -m pip install --upgrade pip
"$APP_ROOT/.venv/bin/python" -m pip install --requirement "$APP_ROOT/requirements.txt"

if [[ -e "$ENV_FILE" && "${NORTHHARV_FORCE_CONFIG:-0}" != "1" ]]; then
  log "Keeping the existing root-only configuration at $ENV_FILE"
else
  if [[ -n "${NORTHHARV_ADMIN_PASSWORD_HASH:-}" ]]; then
    ADMIN_PASSWORD_HASH="$NORTHHARV_ADMIN_PASSWORD_HASH"
  else
    log "Creating the admin password verifier"
    ADMIN_PASSWORD_HASH="$(cd -- "$APP_ROOT" && "$APP_ROOT/.venv/bin/python" - <<'PY'
from getpass import getpass
from northharv.auth import hash_password

first = getpass("Admin password: ")
second = getpass("Confirm admin password: ")
if not first or first != second:
    raise SystemExit("Passwords were empty or did not match")
print(hash_password(first))
PY
    )"
  fi

  ADMIN_USERNAME="${NORTHHARV_ADMIN_USERNAME:-kaneki}"
  SESSION_SECRET="${NORTHHARV_SESSION_SECRET:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(64))')}"

  log "Writing root-only application configuration"
  umask 077
  if [[ -e "$ENV_FILE" ]]; then
    cp --preserve=mode,ownership "$ENV_FILE" "${ENV_FILE}.bak.$(date -u +%Y%m%d%H%M%S)"
  fi
  cat > "$ENV_FILE" <<EOF
NORTHHARV_ADMIN_USERNAME=$ADMIN_USERNAME
NORTHHARV_ADMIN_PASSWORD_HASH=$ADMIN_PASSWORD_HASH
NORTHHARV_SESSION_SECRET=$SESSION_SECRET
NORTHHARV_COOKIE_SECURE=1
NORTHHARV_SESSION_MAX_AGE=3600
EOF
  chmod 600 "$ENV_FILE"
fi

log "Installing the NorthHarv systemd service"
chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_ROOT"
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=NorthHarv intelligence dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$APP_ROOT
EnvironmentFile=$ENV_FILE
ExecStart=$APP_ROOT/.venv/bin/python $APP_ROOT/run.py web --host 127.0.0.1 --port $APP_PORT
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=$PROTECT_HOME
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$SERVICE_FILE"

systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME.service"

log "Waiting for the local application health check"
healthy=0
for _ in $(seq 1 90); do
  if curl --fail --silent --output /dev/null "http://127.0.0.1:${APP_PORT}/login"; then
    healthy=1
    break
  fi
  sleep 1
done
[[ "$healthy" -eq 1 ]] || die "NorthHarv did not answer on http://127.0.0.1:${APP_PORT}/login. Check: journalctl -u $SERVICE_NAME -n 100 --no-pager"

if [[ "${NORTHHARV_ENABLE_CLOUDFLARE_TUNNEL:-1}" == "1" ]]; then
  # Reuse a token saved during browser-assisted setup rather than asking the
  # administrator to copy credentials through a terminal or shell history.
  TOKEN_SOURCE_FILE="${CLOUDFLARE_TUNNEL_TOKEN_FILE:-}"
  if [[ -z "$TOKEN_SOURCE_FILE" && -r "$TUNNEL_TOKEN_FILE" ]]; then
    TOKEN_SOURCE_FILE="$TUNNEL_TOKEN_FILE"
  fi
  if [[ -z "$TOKEN_SOURCE_FILE" && -n "${SUDO_USER:-}" ]]; then
    DEPLOY_USER_DIR="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    if [[ -n "$DEPLOY_USER_DIR" && -r "$DEPLOY_USER_DIR/.config/northharv/cloudflare-tunnel.token" ]]; then
      TOKEN_SOURCE_FILE="$DEPLOY_USER_DIR/.config/northharv/cloudflare-tunnel.token"
    fi
  fi
  if [[ -z "${CLOUDFLARE_TUNNEL_TOKEN:-}" && -n "$TOKEN_SOURCE_FILE" ]]; then
    [[ -r "$TOKEN_SOURCE_FILE" ]] || die "Cannot read the Cloudflare Tunnel token file."
    CLOUDFLARE_TUNNEL_TOKEN="$(< "$TOKEN_SOURCE_FILE")"
    log "Using the saved Cloudflare Tunnel token"
  fi
  if [[ -z "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    read -r -s -p "Cloudflare Tunnel token (press Enter to skip): " CLOUDFLARE_TUNNEL_TOKEN
    printf '\n'
  fi

  if [[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]]; then
    [[ "$CLOUDFLARE_TUNNEL_TOKEN" =~ ^[A-Za-z0-9_+/=.-]{80,4096}$ ]] || die "The Cloudflare Tunnel token has an invalid format."
    log "Installing cloudflared from Cloudflare's signed APT repository"
    install -d -m 0755 /usr/share/keyrings /etc/cloudflared
    curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg \
      | tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
    printf '%s\n' \
      'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' \
      > /etc/apt/sources.list.d/cloudflared.list
    apt-get update
    apt-get install -y --no-install-recommends cloudflared

    if [[ -e "$TUNNEL_TOKEN_FILE" ]]; then
      cp --preserve=mode,ownership "$TUNNEL_TOKEN_FILE" "${TUNNEL_TOKEN_FILE}.bak.$(date -u +%Y%m%d%H%M%S)"
    fi
    umask 077
    printf '%s\n' "$CLOUDFLARE_TUNNEL_TOKEN" > "$TUNNEL_TOKEN_FILE"
    chmod 600 "$TUNNEL_TOKEN_FILE"

    cat > "$TUNNEL_SERVICE_FILE" <<EOF
[Unit]
Description=Cloudflare Tunnel for NorthHarv
After=network-online.target $SERVICE_NAME.service
Wants=network-online.target
Requires=$SERVICE_NAME.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
LoadCredential=tunnel-token:$TUNNEL_TOKEN_FILE
ExecStart=/usr/bin/cloudflared tunnel run --token-file %d/tunnel-token
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$TUNNEL_SERVICE_FILE"
    systemctl daemon-reload
    systemctl enable --now "cloudflared-${SERVICE_NAME}.service"
    log "Cloudflare Tunnel service started"
  else
    log "Cloudflare Tunnel skipped"
  fi
fi

log "Deployment complete"
printf '%s\n' \
  "Local health: http://127.0.0.1:${APP_PORT}/login" \
  "NorthHarv logs: journalctl -u ${SERVICE_NAME} -f" \
  "Service status: systemctl status ${SERVICE_NAME} --no-pager"
if systemctl list-unit-files --type=service | grep -q '^cloudflared-northharv.service'; then
  printf '%s\n' \
    "Tunnel logs: journalctl -u cloudflared-${SERVICE_NAME} -f" \
    "Cloudflare route target: http://127.0.0.1:${APP_PORT}"
fi
