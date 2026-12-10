#!/usr/bin/env bash
set -euo pipefail

# Zero-Silhouette Mode A VPS Companion Installer
# Run on Ubuntu/Debian VPS as root to deploy noisy-crap-vps-stripper on UDP/51820.

BIN_SRC="${1:-./target/release/noisy-crap-vps-stripper}"
INSTALL_BIN="/usr/local/bin/noisy-crap-vps-stripper"
CONF_DIR="/etc/noisy-crap"

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary not found at $BIN_SRC. Build with: cargo build --release -p noisy-crap-vps-stripper"
  exit 1
fi

install -Dm755 "$BIN_SRC" "$INSTALL_BIN"
mkdir -p "$CONF_DIR"
chmod 700 "$CONF_DIR"

PUBLIC_IP="$(curl -fsS https://api.ipify.org || echo 'YOUR_VPS_IP')"
BUNDLE="$("$INSTALL_BIN" --generate-keys --endpoint "${PUBLIC_IP}:51820")"
echo "$BUNDLE" | grep '^SERVER_PRIVATE_KEY=' | cut -d= -f2- > "${CONF_DIR}/server.key"
chmod 600 "${CONF_DIR}/server.key"
CLIENT_PUB="$(echo "$BUNDLE" | grep '^CLIENT_PUBLIC_KEY=' | cut -d= -f2-)"

cat > "${CONF_DIR}/stripper.env" <<EOF
CLIENT_PUBLIC_KEY=${CLIENT_PUB}
EOF
chmod 600 "${CONF_DIR}/stripper.env"

if command -v ufw >/dev/null 2>&1; then
  ufw allow 51820/udp || true
fi

cp "$(dirname "$0")/noisy-crap-vps-stripper.service" /etc/systemd/system/noisy-crap-vps-stripper.service
systemctl daemon-reload
systemctl enable --now noisy-crap-vps-stripper

echo "=== Import this WireGuard .conf into Noisy Crap Desktop (Mode A) ==="
echo "$BUNDLE" | sed -n '/^\[Interface\]/,$p'
