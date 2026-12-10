#!/usr/bin/env bash
set -euo pipefail

# Zero-Silhouette (Noisy Crap) Linux systemd daemon installer / uninstaller.
# Usage:
#   sudo ./scripts/linux/install-service.sh [path-to-noisy-crap-daemon]
#   sudo ./scripts/linux/install-service.sh --uninstall

SERVICE_NAME="noisy-crap-daemon.service"
BIN_DEST="/usr/local/bin/noisy-crap-daemon"
UNIT_DEST="/etc/systemd/system/${SERVICE_NAME}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_SRC="${SCRIPT_DIR}/${SERVICE_NAME}"

if [[ ${EUID} -ne 0 ]]; then
  echo "Please run as root (e.g. sudo $0 $*)" >&2
  exit 1
fi

if [[ "${1:-}" == "--uninstall" ]]; then
  systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "${UNIT_DEST}" "${BIN_DEST}"
  systemctl daemon-reload
  echo "Removed ${SERVICE_NAME} and ${BIN_DEST}."
  exit 0
fi

BIN_SRC="${1:-${SCRIPT_DIR}/../../target/release/noisy-crap-daemon}"
if [[ ! -f "${BIN_SRC}" ]]; then
  echo "Could not find noisy-crap-daemon binary at '${BIN_SRC}'." >&2
  echo "Build it first with: cargo build --release -p noisy-crap-daemon --bin noisy-crap-daemon" >&2
  exit 1
fi

if ! getent group noisy-crap >/dev/null; then
  groupadd --system noisy-crap
  echo "Created system group 'noisy-crap'."
fi

if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  usermod -aG noisy-crap "${SUDO_USER}"
  echo "Added user '${SUDO_USER}' to 'noisy-crap' group for desktop IPC socket access."
fi

install -d -m 0750 -o root -g noisy-crap /etc/noisy-crap /run/noisy-crap
install -m 0755 -o root -g root "${BIN_SRC}" "${BIN_DEST}"
install -m 0644 -o root -g root "${UNIT_SRC}" "${UNIT_DEST}"

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"
systemctl status "${SERVICE_NAME}" --no-pager || true
