#!/usr/bin/env bash
set -euo pipefail

# Build Zero-Silhouette (Noisy Crap) Release 2 Linux binaries, daemon sidecar,
# and .deb / .AppImage bundles.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

HOST_TRIPLE="$(rustc -vV | awk -F': ' '/^host:/{print $2}')"
if [[ -z "${HOST_TRIPLE}" ]]; then
  echo "Failed to determine rustc host target triple." >&2
  exit 1
fi

echo "[1/4] Building release daemon & VPS chaff stripper (${HOST_TRIPLE})..."
cargo build --release -p noisy-crap-daemon --bin noisy-crap-daemon
cargo build --release -p noisy-crap-vps-stripper

echo "[2/4] Staging daemon sidecar binary for Tauri..."
BIN_DIR="${REPO_ROOT}/apps/desktop/src-tauri/binaries"
mkdir -p "${BIN_DIR}"
cp -f "${REPO_ROOT}/target/release/noisy-crap-daemon" "${BIN_DIR}/noisy-crap-daemon-${HOST_TRIPLE}"
chmod +x "${BIN_DIR}/noisy-crap-daemon-${HOST_TRIPLE}"

echo "[3/4] Building desktop frontend bundle..."
pushd "${REPO_ROOT}/apps/desktop" >/dev/null
npm ci
npm run build

echo "[4/4] Building Tauri Linux .deb and .AppImage packages..."
npx tauri build --config src-tauri/tauri.linux-release.json --bundles deb,appimage
popd >/dev/null

BUNDLE_ROOT="${REPO_ROOT}/target/release/bundle"
if [[ -d "${BUNDLE_ROOT}" ]]; then
  echo "Generated Linux bundle artifacts:"
  find "${BUNDLE_ROOT}" -type f -exec ls -lh {} +
fi
