# Noisy Crap — Zero-Silhouette

**Noisy Crap** implements the **Zero-Silhouette** software-only defensive framework for commodity laptops and desktops: shrinking the device's RF footprint, scrambling unintentional display/bus electromagnetic emissions, hardening wireless radios, and optionally morphing encrypted network traffic with zero external hardware.

## Two-Release Architecture

- **Release 1 (Windows):** Direct3D 11 HLSL Soft TEMPEST overlay, DRAM/L3 cache EMI masking, `wlanapi.dll`/WMI RF bubble & band preference control, WinRT Bluetooth auto-cloak, `wintun` + `boringtun` (VPS Mode) and `WinDivert` (Serverless Mode).
- **Release 2 (Linux):** Wayland/X11 GLSL overlay, direct `nl80211` granular dBm TX power control & band locking, BlueZ D-Bus/HCI downgrade protection, and native `tun` / `NFQUEUE` + eBPF traffic morphing.

## Workspace Layout

- `crates/shared-ipc` (`noisy-crap-ipc`) — OS-agnostic IPC protocol, config/telemetry schemas, and Mode A chaff framing codec.
- `crates/core` (`noisy-crap-core`) — OS abstraction traits (`EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, `WindowWatcher`).
- `crates/platform-win` (`noisy-crap-win`) — Windows platform backend (Release 1).
- `crates/platform-linux` (`noisy-crap-linux`) — Linux platform backend stub (Release 2).
- `crates/daemon` (`noisy-crap-daemon`) — Privileged background policy daemon.
- `crates/vps-chaff-stripper` (`noisy-crap-vps-stripper`) — Companion VPS endpoint daemon for Mode A chaff stripping.
- `apps/desktop` — Tauri v2 + React + TypeScript + Tailwind CSS desktop control panel.

## Build & Verification

```powershell
# 1. Build frontend assets first (required by Tauri compile-time context)
cd "apps/desktop"
npm install
npm run build

# 2. Run Rust workspace tests and CLI checks
cd "../.."
cargo test --workspace
cargo run -p noisy-crap-daemon -- --check-config
cargo run -p noisy-crap-vps-stripper -- --self-test
```
