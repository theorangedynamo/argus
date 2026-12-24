#!/usr/bin/env bash
# ARGUS bare-metal installer for Debian, Ubuntu and Raspberry Pi OS.
#
# One-line install:
#   curl -fsSL https://raw.githubusercontent.com/theorangedynamo/argus/main/install.sh | sudo bash
#
# Options:
#   --version TAG        Release tag to install (default: latest GitHub release)
#   --source DIR         Install from a local ARGUS checkout instead of downloading
#   --prefix DIR         App directory (default: /opt/argus)
#   --data DIR           Data directory (default: /var/lib/argus)
#   --etc DIR            Config/key directory (default: /etc/argus)
#   --port PORT          HTTP port (default: 8099)
#   --router-host HOST   Initial router address (default: 192.168.1.1)
#   --router-user USER   Initial router SSH user (default: admin)
#   --router-port PORT   Initial router SSH port (default: 22)
#   --no-systemd         Do not install/start the systemd service (testing)
#   --skip-user          Do not create the service user (testing)
#   --no-apt             Do not install system packages (testing)
#   --uninstall          Stop/remove the service and app; keep data and config
#   --help               Show this help
set -Eeuo pipefail

REPO="${ARGUS_REPO:-theorangedynamo/argus}"
VERSION="${ARGUS_VERSION:-latest}"
PREFIX="${ARGUS_PREFIX:-/opt/argus}"
DATA="${ARGUS_DATA:-/var/lib/argus}"
ETC="${ARGUS_ETC:-/etc/argus}"
SERVICE_NAME="${ARGUS_SERVICE:-argus}"
SERVICE_USER="${ARGUS_USER:-argus}"
PORT="${ARGUS_PORT:-8099}"
ROUTER_HOST="${ROUTER_HOST:-192.168.1.1}"
ROUTER_USER="${ROUTER_USER:-admin}"
ROUTER_SSH_PORT="${ROUTER_SSH_PORT:-22}"
SOURCE="${ARGUS_SOURCE:-}"
NO_SYSTEMD=0
SKIP_USER=0
NO_APT=0
UNINSTALL=0
TMP_DIR=""
PYTHON=""

say()  { printf '%s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() { awk 'NR>1 && /^#/ {sub(/^# ?/, ""); print; next} NR>1 {exit}' "$0"; }
cleanup() { [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]] && rm -rf "$TMP_DIR"; }
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)     [[ $# -ge 2 ]] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
    --source)      [[ $# -ge 2 ]] || die "--source needs a value"; SOURCE="$2"; shift 2 ;;
    --prefix)      [[ $# -ge 2 ]] || die "--prefix needs a value"; PREFIX="$2"; shift 2 ;;
    --data)        [[ $# -ge 2 ]] || die "--data needs a value"; DATA="$2"; shift 2 ;;
    --etc)         [[ $# -ge 2 ]] || die "--etc needs a value"; ETC="$2"; shift 2 ;;
    --port)        [[ $# -ge 2 ]] || die "--port needs a value"; PORT="$2"; shift 2 ;;
    --router-host) [[ $# -ge 2 ]] || die "--router-host needs a value"; ROUTER_HOST="$2"; shift 2 ;;
    --router-user) [[ $# -ge 2 ]] || die "--router-user needs a value"; ROUTER_USER="$2"; shift 2 ;;
    --router-port) [[ $# -ge 2 ]] || die "--router-port needs a value"; ROUTER_SSH_PORT="$2"; shift 2 ;;
    --no-systemd)  NO_SYSTEMD=1; shift ;;
    --skip-user)   SKIP_USER=1; shift ;;
    --no-apt)      NO_APT=1; shift ;;
    --uninstall)   UNINSTALL=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             die "unknown option: $1 (try --help)" ;;
  esac
done

[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) || die "invalid port: $PORT"
[[ "$ROUTER_SSH_PORT" =~ ^[0-9]+$ ]] && (( ROUTER_SSH_PORT >= 1 && ROUTER_SSH_PORT <= 65535 )) || die "invalid router SSH port: $ROUTER_SSH_PORT"
PREFIX="${PREFIX%/}"; DATA="${DATA%/}"; ETC="${ETC%/}"

if [[ "$UNINSTALL" == 0 && "$NO_SYSTEMD" == 0 && "$SKIP_USER" == 0 && "$EUID" -ne 0 ]]; then
  die "run the installer with sudo (or use --no-systemd --skip-user --no-apt for local testing)"
fi

# ---------------------------------------------------------------- uninstall
if [[ "$UNINSTALL" == 1 ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
  if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  rm -rf "$PREFIX"
  say "ARGUS service and app removed."
  say "Kept data: $DATA"
  say "Kept config and key: $ETC"
  exit 0
fi

# ---------------------------------------------------------------- packages
install_packages() {
  if [[ "$NO_APT" == 1 ]]; then return; fi
  command -v apt-get >/dev/null 2>&1 || die "this installer supports Debian/Ubuntu/Raspberry Pi OS (apt). Use Docker or install manually on other distros."
  local missing=()
  command -v python3 >/dev/null 2>&1 || missing+=("python3")
  command -v ssh >/dev/null 2>&1 || missing+=("openssh-client")
  command -v ssh-keygen >/dev/null 2>&1 || missing+=("openssh-client")
  command -v curl >/dev/null 2>&1 || missing+=("curl")
  dpkg -s ca-certificates >/dev/null 2>&1 || missing+=("ca-certificates")
  if (( ${#missing[@]} > 0 )); then
    say "Installing required packages: ${missing[*]}"
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
  fi
}
install_packages
command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v ssh >/dev/null 2>&1 || die "openssh-client is required"
command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is required"
PYTHON="$(command -v python3)"
"$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
  || die "Python 3.10 or newer is required (found $("$PYTHON" --version 2>&1)). Use Docker or install a newer Python."

# ---------------------------------------------------------------- source
prepare_source() {
  local src=""
  if [[ -n "$SOURCE" ]]; then
    [[ -d "$SOURCE" ]] || die "source directory not found: $SOURCE"
    src="$SOURCE"
  else
    command -v curl >/dev/null 2>&1 || die "curl is required to download ARGUS"
    TMP_DIR="$(mktemp -d)"
    if [[ "$VERSION" == "latest" ]]; then
      local api
      api="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest")" \
        || die "could not look up the latest ARGUS release"
      VERSION="$(printf '%s' "$api" | "$PYTHON" -c 'import json,sys; print(json.load(sys.stdin).get("tag_name", ""))')"
      [[ -n "$VERSION" ]] || die "could not determine the latest ARGUS release tag"
    fi
    case "$VERSION" in
      v*) ;;
      *) VERSION="v$VERSION" ;;
    esac
    local tarball="$TMP_DIR/argus.tar.gz"
    say "Downloading ARGUS $VERSION"
    curl -fsSL "https://github.com/${REPO}/archive/refs/tags/${VERSION}.tar.gz" -o "$tarball" \
      || die "could not download ARGUS $VERSION"
    tar -xzf "$tarball" -C "$TMP_DIR"
    src="$(find "$TMP_DIR" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    [[ -n "$src" ]] || die "downloaded archive did not contain a source directory"
  fi
  for f in app.py auth.py store.py dns_service.py mcp_service.py crowdsec_service.py index.html login.html world.js VERSION tools; do
    [[ -e "$src/$f" ]] || die "source is missing $f"
  done
  SRC="$src"
}
prepare_source

# ---------------------------------------------------------------- user/files
if [[ "$SKIP_USER" == 0 ]]; then
  if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    groupadd --system "$SERVICE_USER"
  fi
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SERVICE_USER" --home-dir "$DATA" --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
fi

mkdir -p "$PREFIX" "$DATA" "$ETC"
cp "$SRC/app.py" "$SRC/auth.py" "$SRC/store.py" "$SRC/crowdsec_service.py" "$SRC/dns_service.py" "$SRC/mcp_service.py" "$SRC/index.html" "$SRC/login.html" "$SRC/world.js" "$SRC/VERSION" "$PREFIX/"
rm -rf "$PREFIX/tools"
cp -a "$SRC/tools" "$PREFIX/tools"
chmod -R a+rX "$PREFIX"
if [[ "$EUID" -eq 0 ]]; then chown -R root:root "$PREFIX"; fi

if [[ "$SKIP_USER" == 0 ]]; then chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA"; fi
chmod 755 "$ETC"

KEY="$ETC/argus_key"
if [[ ! -f "$KEY" ]]; then
  ssh-keygen -q -t ed25519 -f "$KEY" -N "" -C "argus"
fi
chmod 600 "$KEY"
chmod 644 "$KEY.pub"
if [[ "$SKIP_USER" == 0 ]]; then chown "$SERVICE_USER:$SERVICE_USER" "$KEY" "$KEY.pub"; fi

ENV_FILE="$ETC/argus.env"
if [[ ! -f "$ENV_FILE" ]]; then
  cat > "$ENV_FILE" <<EOF
DATA=$DATA
SSH_KEY=$KEY
PORT=$PORT
ROUTER_HOST=$ROUTER_HOST
ROUTER_USER=$ROUTER_USER
ROUTER_SSH_PORT=$ROUTER_SSH_PORT
PULL_INTERVAL=30
RETENTION_DAYS=365
TZ=UTC
EOF
  chmod 640 "$ENV_FILE"
  if [[ "$EUID" -eq 0 && "$SKIP_USER" == 0 ]]; then chown root:"$SERVICE_USER" "$ENV_FILE"; fi
fi

# ---------------------------------------------------------------- systemd
if [[ "$NO_SYSTEMD" == 0 ]]; then
  command -v systemctl >/dev/null 2>&1 || die "systemd not found; use --no-systemd for local testing or Docker"
  cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=ARGUS firewall analytics dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$PREFIX
EnvironmentFile=$ENV_FILE
ExecStart=$PYTHON $PREFIX/app.py
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "/etc/systemd/system/${SERVICE_NAME}.service"
  systemctl daemon-reload
  systemctl enable --now "$SERVICE_NAME"

  if command -v curl >/dev/null 2>&1; then
    for _ in $(seq 1 15); do
      if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then break; fi
      sleep 2
    done
    if ! curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
      say "ARGUS did not pass its health check. Check logs with: journalctl -u $SERVICE_NAME -n 100 --no-pager"
    fi
  fi
fi

HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
say ""
say "ARGUS installed."
say "Dashboard: http://${HOST_IP:-<host-ip>}:$PORT"
say "Service:   $SERVICE_NAME"
if [[ "$NO_SYSTEMD" == 0 ]]; then
  say "Logs:      journalctl -u $SERVICE_NAME -f"
  say "Restart:   sudo systemctl restart $SERVICE_NAME"
fi
say ""
say "Router setup:"
say "  1. Enable SSH on the router (Administration > System, LAN only)."
say "  2. Paste this public key into Administration > System > SSH Authentication Key:"
say ""
cat "$KEY.pub"
say ""
say "  3. Open the dashboard > Setup tab, enter router address, SSH user and key path:"
say "       $KEY"
say "  4. Press Test connection, then Save & apply."
say ""
say "Config/key directory: $ETC"
say "Data directory:       $DATA"
say "Keep ARGUS on your LAN or tailnet; it has no login or TLS of its own."
