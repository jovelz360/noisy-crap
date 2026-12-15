# Zero-Silhouette (Noisy Crap) — Cross-Platform Parity & Overhead Audit (R1 Windows vs. R2 Linux)

This document audits complete feature parity, driver/kernel capabilities, shared crate architecture, test coverage, and CPU/RAM overhead across **Release 1 (Windows `v0.1.0`)** and **Release 2 (Linux)**.

---

## 1. Shared Abstraction & Zero-Drift Architecture

All policy decisions (`crates/daemon`), wire protocols (`crates/shared-ipc`), and UI components (`apps/desktop`) remain **100% shared** across Windows and Linux via `PlatformBackend` (`crates/core`):

| Shared Layer | Crate / App | Parity Status |
| --- | --- | --- |
| Wire protocol, config schemas, `0x5A` chaff codec | `noisy-crap-ipc` | Identical binary & JSON protocol v1 across Windows and Linux |
| Trait boundary (`EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, `WindowWatcher`) | `noisy-crap-core` | Identical async trait dispatch; runtime capability flags handle `CoarseSteps` vs. `ExactDbm` cleanly |
| Level 0/1/2 FSM, `.wg.key` vault, telemetry sampler | `noisy-crap-daemon` | Shared MCS-locked, retry-guarded FSM (`8 dBm` conservative floor + automatic `256 B` RTS/CTS protection) with `ExactDbm` vs. `PowerStep` dispatch; Win32 `GetProcessTimes`/`GetProcessMemoryInfo` vs. Linux `/proc/self/{stat,status}` |
| Desktop UI & System Tray | `apps/desktop` | Single React/TypeScript codebase; `ipc_client.rs` abstracts Named Pipe vs. `UnixStream` via `AsyncRead + AsyncWrite` |
| Mode A VPS Peer Stripper | `noisy-crap-vps-stripper` | Identical `boringtun` UDP endpoint serving Windows and Linux clients interchangeably |

---

## 2. Subsystem Parity Matrix

| Subsystem / Pillar | Release 1: Windows (`noisy-crap-win`) | Release 2: Linux (`noisy-crap-linux`) |
| --- | --- | --- |
| **Daemon IPC** | Named Pipe `\\.\pipe\noisy-crap-daemon` (`ipc_server.rs`) | Unix Domain Socket `/run/noisy-crap/daemon.sock` (`0o660`, `Group=noisy-crap`, `SIGTERM` + `SIGINT` shutdown) |
| **Service Unit** | `scripts/windows/install-service.ps1` (Elevated Scheduled Task) | `scripts/linux/noisy-crap-daemon.service` + `install-service.sh` (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_NICE`, `ProtectSystem=strict`) |
| **Window Watcher** | `GetForegroundWindow` + `GetWindowRect` (`250 ms` watch thread) | Hyprland IPC (`j/activewindow`), Sway/i3 binary `i3-ipc` (`GET_TREE`), Wayland (`kdotool`/XWayland), X11 (`xprop`/`xwininfo`) + `/proc/<pid>` (`250 ms` watch thread) |
| **EM Overlay (`EmShield`)** | Direct3D 11 HLSL click-through (`soft_tempest.hlsl`, `WS_EX_LAYERED \| TRANSPARENT \| TOPMOST`) | GLSL `#version 300 es` (`soft_tempest.{vert,frag}.glsl`), X11 + XFixes click-through + EGL/GLES3 (`dlopen`), Wayland `zwlr_layer_shell_v1` layout margins, headless paced fallback |
| **Bus Masking (`EmShield`)** | 16 MiB (`> L3`) `ChaCha20` 64B cache-line bursts (`THREAD_PRIORITY_BELOW_NORMAL`, `Condvar`-parked) | Same 16 MiB `ChaCha20` arena + Linux `sched_setaffinity` (isolated to last logical CPU), `SCHED_BATCH`, `setpriority(PRIO_PROCESS, 0, 15)`, `madvise(MADV_RANDOM \| MADV_NOHUGEPAGE)` |
| **Wi-Fi RF Control (`RfController`)** | `wlanapi.dll` (`ulTxRate`, `ullRetryCount`, RSSI) + NDIS/WlanSvc registry (`CoarseSteps`, `RTSThreshold`, band pref, bg-scan toggle) | Direct `AF_NETLINK` / `NETLINK_GENERIC` `nl80211` (MCS-guarded `ExactDbm` `8..=20 dBm` floor, `NL80211_ATTR_WIPHY_RTS_THRESHOLD` `256 B` hidden-node guard, `NL80211_CMD_STOP_SCHED_SCAN`, `NL80211_CMD_GET_STATION` `TX_BITRATE`/`TX_RETRIES`), `wpa_cli` `freq_list` band lock & per-session MAC randomization |
| **Bluetooth Guard (`BluetoothGuard`)** | Win32 BT + WinRT `Radio` sleep + `BTHPORT` KNOB registry | BlueZ D-Bus (`org.bluez.Adapter1`) + raw `AF_BLUETOOTH` / `BTPROTO_HCI` `HCI_Write_Scan_Enable` (`0x0C1A`) + `btmgmt sc only` + `min_key_size = 16` + `rfkill` fallback |
| **Traffic Mode A (`TrafficMorpher`)** | `wintun.dll` + `boringtun 0.7.1` (`[512, 1360]` B fixed buckets + `0x5A` chaff, inner UDP port `51821` + fragment rejection) | `/dev/net/tun` (`TUNSETIFF`, MTU `1350`) + `boringtun 0.7.1` (`[512, 1360]` B fixed buckets + `0x5A` chaff) |
| **Traffic Mode B (`TrafficMorpher`)** | `WinDivert.dll` payload-preserving TCP/TLS segmentation (`WinDivertShutdown` teardown) + `TTL=1` LAN / async UDP `DecoyNoiseEngine` | `nftables` (`table inet noisy_crap_morph`, `bypass`) + `NETLINK_NETFILTER` `NFQUEUE` (`NFQA_VERDICT_HDR = 2`, native Netlink byte order, non-mutating `NF_ACCEPT` monitor) + `TTL=1` LAN / async UDP `DecoyNoiseEngine` |
| **Packaging** | `build-release.ps1` -> NSIS (`Noisy Crap_0.1.0_x64-setup.exe`) + WiX MSI (`Noisy Crap_0.1.0_x64_en-US.msi`) | `scripts/linux/build-release.sh` & CI template `scripts/linux/github-actions-release-linux.yml` -> `.deb` (with systemd unit) & `.AppImage` |

---

## 3. CPU / RAM Overhead Targets & Verification Summary

- **Target Overhead Contracts (`noisy-crap-bench` asserts all three automatically):**
  - **Level 0 (Dormant):** `< 0.5%` CPU (Windows measured `0.000%`, `12.87 MB` RAM)
  - **Level 1 (Public Shield):** `~1%` CPU (`<= 1.5%` assert; Windows measured `0.103%`, `13.03 MB` RAM)
  - **Level 2 (Phantom Mode):** `< 10%` CPU (Windows measured `1.593%`, `76.34 MB` RAM at `107.9 FPS` D3D11 overlay + `0.25%` bus masking + 85 Mode B decoy bursts)
- **Deep Code Review Hardening Summary:**
  - **Kernel ABI & Drivers:** Corrected Linux `nl80211` attribute IDs (`WIPHY_RTS_THRESHOLD = 64`, `TX_POWER_SETTING = 97`, `TX_POWER_LEVEL = 98`, `STA_INFO_TX_PACKETS = 10`) and `NFQA_VERDICT_HDR = 2` with native host Netlink endianness; fixed premultiplied-alpha LSB dithering double-multiplication in HLSL/GLSL shaders; eliminated CWD DLL search fallback on `wintun.dll`/`WinDivert.dll`; serialized Bluetooth radio/pairing state transitions under a monotonic `pairing_gen` guard.
  - **Daemon & IPC Security:** Enforced `.reject_remote_clients(true)` and 32-client semaphore caps on Windows Named Pipes, symlink refusal + `0o660` permission masking on Linux Unix sockets, atomic symlink-safe config/WireGuard key persistence with canonical 32-byte Base64 validation, headroom-based RF power stepping, and explicit `SubscribeEvents` `Ack` handshakes + rollback in the Tauri/React client.
- **Honest RF Scope & Roadmap Notes:** Both backends control client **uplink** TX power only (AP downlink remains `20–23 dBm`) and are tuned against casual omnidirectional capture rather than `+14..+24 dBi` directional antennas; MCS/retry guardrails prevent `1/2`-FEC low-rate collapse while `256 B` RTS/CTS prevents hidden-node collisions. Extending Mode A (`noisy-crap-vps-stripper`) to **bidirectional** VPS→client chaffing/padding is tracked as the next upgrade to cover downlink bursts.
- **Automated Verification Scope:**
  - Windows host tests (`cargo test --workspace -- --skip loopback` + 3 live `boringtun` UDP WireGuard loopback tests): **47 passed, 0 failed, 0 warnings**.
  - Linux `x86_64-unknown-linux-gnu` cross-compilation check (`--no-default-features --tests --bins` across `ipc`, `core`, `linux`, `daemon`): verifies all Linux-only `libc`, `AF_NETLINK`, `nl80211`, `AF_BLUETOOTH`, `/dev/net/tun`, `NETLINK_NETFILTER`, `sched_setaffinity`, `UnixStream`, and `/proc` code compiles cleanly.
  - Native Linux test execution, live `noisy-crap-bench` profiling on Ubuntu, and `.deb` / `.AppImage` packaging are defined in `scripts/linux/github-actions-release-linux.yml` (`ubuntu-24.04` — copy to `.github/workflows/release-linux.yml` after granting OAuth `workflow` scope to trigger GitHub Actions).
