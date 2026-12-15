# Zero-Silhouette (`noisy-crap`) — Pre-Public Ultimate Verification & Benchmark Report

**Verification Date:** December 15, 2026  
**Workspace:** `d:\Projects\noisy crap`  
**Pre-Public Verdict:** **GO — PASS** *(47/47 Rust tests pass across workspace + loopback suites, 0 warnings; Linux cross-check passes; Windows release benchmarks exceed all targets; desktop UI production build passes with 0 TS/Vite errors; 0 secret leaks in tracked files).*

> [!NOTE]
> **Honest Scope Disclosure:** All Windows builds, D3D11 DirectX shaders, Named Pipe IPC, interactive UI controls, and Windows release benchmarks were executed and verified live on this Windows 11/10 (`12` logical CPUs) host. Native Linux compilation (`x86_64-unknown-linux-gnu`) was verified via `cargo check --no-default-features --tests --bins`, while live Linux kernel `nl80211`/`tun`/`NFQUEUE` runtime execution requires a native Linux host (WSL/Docker are unavailable on this workstation).

---

## 1. Rust Workspace Test Suite & Cross-Platform Audit

**Commands Executed:**
1. `$env:PATH = "$env:LOCALAPPDATA\Programs\llvm-mingw\bin;$env:PATH"; cargo +stable-x86_64-pc-windows-gnullvm test --workspace -- --skip loopback` -> **44 passed, 0 failed, 0 warnings**
2. `cargo +stable-x86_64-pc-windows-gnullvm test -p noisy-crap-win loopback` -> **1 passed, 0 failed**
3. `cargo +stable-x86_64-pc-windows-gnullvm test -p noisy-crap-linux --features wireguard loopback` -> **1 passed, 0 failed**
4. `cargo +stable-x86_64-pc-windows-gnullvm test -p noisy-crap-vps-stripper` -> **2 passed, 0 failed** *(includes 1 non-loopback + 1 loopback)*
5. `cargo +stable-x86_64-pc-windows-gnullvm check --target x86_64-unknown-linux-gnu --no-default-features --tests --bins -p noisy-crap-ipc -p noisy-crap-core -p noisy-crap-linux -p noisy-crap-daemon` -> **exit 0, 0 warnings**

| Crate / Test Target | Suite Scope | Passed | Failed |
|---|---|---:|---:|
| `noisy-crap-core` (`lib.rs`) | Trait object `Send + Sync` guarantees (`EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, `WindowWatcher`) | 1 | 0 |
| `noisy-crap-ipc` (`lib.rs`) | Envelope serde roundtrip, frame size/version guards, `AppConfig::sanitize()`, Mode A ChaCha20 chaff buckets (`512B`/`1360B`), IPv4+UDP checksums & fragment/port guards | 7 | 0 |
| `noisy-crap-daemon` (unit tests) | Level 0/1/2 FSM transitions, headroom RSSI stepping & MCS/retry guards, encryption alerts, `/proc` parsers, atomic `ConfigStore` roundtrip, canonical WireGuard `.conf` validation & secret separation, Named Pipe smoke | 8 | 0 |
| `noisy-crap-daemon` (`tests/e2e_levels.rs`) | Full Named Pipe lifecycle (Levels 0→1→2→0) + Bluetooth idle auto-sleep reconciliation | 2 | 0 |
| `noisy-crap-daemon` (`tests/ultimate_verification.rs`) | Exhaustive Named Pipe IPC matrix across all config structs, Mode A/B traffic, secret non-leakage check, malformed `.conf` resilience, restart persistence | 2 | 0 |
| `noisy-crap-win` (`lib.rs`) | Live D3D11 HLSL compile & overlay lifecycle, CSPRNG DRAM/L3 bus masking, `wlanapi.dll` live poll, WinRT Bluetooth radio smoke & pairing re-cloak, RFC 7685 TLS codec & TCP segmentation, Mode B decoy cap, **+ live BoringTun UDP loopback** | 12 | 0 |
| `noisy-crap-linux` (`lib.rs`) | GLSL ES 3.00 shaders & layer margins, `nl80211` Netlink codecs, X11/Hyprland/Sway/i3 window parsers, BlueZ HCI/KNOB codecs, `tun`/`NFQUEUE` binary codecs, Mode B decoy/TLS checks, **+ live BoringTun UDP loopback** | 13 | 0 |
| `noisy-crap-vps-stripper` (`main.rs`) | Keypair generator formatting & **live WireGuard UDP chaff-stripping loopback** | 2 | 0 |
| **Total Verified** | **Full Rust Workspace (Windows + Linux cross-target, unique tests)** | **47** | **0** |

---

## 2. Live Daemon & IPC Control Matrix (`ultimate_verification.rs`)

Verified end-to-end over a live Windows Named Pipe (`\\.\pipe\noisy-crap-ultimate-<pid>`) driving real `DaemonController`, `WinEmShield` (Direct3D 11 + DRAM/L3 bus masking), `WinRfController`, `WinTrafficMorpher`, `WinBluetoothGuard`, `WinWindowWatcher`, and `ConfigStore`:

| IPC Command / Subsystem | Controls & Edge Cases Exercised | Observed Verification Result |
|---|---|---|
| `Ping` & `SubscribeEvents` | Protocol version `1`, OS ID `"windows"`, `150 ms` telemetry ticks | **PASS** — Handshake & streaming verified |
| `SetSecurityMode` | `ManualOverride(Level0Dormant)` -> `Level1PublicShield` -> `Level2PhantomMode` -> `AutoContext` -> `Level0Dormant` | **PASS** — `active_level` & `security_mode` matched; Level 0 cleanly disarmed EM & traffic |
| `UpdateEmConfig` (Pillar 1) | `ActiveSensitiveWindow` vs. `FullDisplay`; `lsb_dithering_enabled` (`false`/`true`), `1-bit`/`2-bit`, `intensity`; `edge_softening_enabled`/`strength`; `bus_masking_enabled`/`intensity` | **PASS** — Live D3D11 overlay activated (`overlay_fps > 0.0`), LSB, Edge, and Bus Masking reported active at Level 2 |
| `UpdateWifiConfig` (Pillar 2) | All 3 bands (`Band2_4GhzOnly`, `Band5GhzOnly`, `DualBand`), `dynamic_tx_power`, `probe_suppression`, `mac_randomization`, `rssi_floor_dbm` (`-68`/`-72`), `trusted_ssids` add/remove | **PASS** — Config & telemetry reflected active band lock, probe suppression, and MAC state |
| `UpdateTrafficConfig` (Pillar 3 Mode B) | All 3 `DecoyScope` modes (`LanDummyBursts`, `CoverHttpsDns`, `Both`) + bandwidth caps (`64`, `512`, `2048 kbps`) | **PASS** — Active at Level 2 with `chaff_packets_total > 0` |
| `ImportVpsWireGuardConfig` (Pillar 3 Mode A) | Valid `[Interface]`/`[Peer]` `.conf` import + malformed `.conf` error handling (`IpcErrorCode::InvalidRequest`) | **PASS** — Private key absent from `GetSnapshot` JSON and `config.json`; stored solely in sibling `vps_peer.wg.key` |
| `UpdateBluetoothConfig` & `TriggerBluetoothPairing` (Pillar 4) | All 4 `idle_timeout_secs` (`60`, `180`, `300`, `600`), cloak/LE Secure/auto-sleep toggles, `60s` pairing trigger | **PASS** — Radio transitioned to `PairingWindowOpen` with active pairing countdown |
| `UpdateWatchlist` & Restart Persistence | Default 3 rules verified; added/disabled/removed custom rules; shut down server and reloaded `ConfigStore` from disk | **PASS** — Reloaded `AppConfig` matched every final setting identically |

---

## 3. Desktop UI Production Build & Interactive Browser QA

- **TypeScript & Vite Build:** `npm run build` (`tsc && vite build` in `apps/desktop`) exited `0` (`38 modules transformed`, `dist/index.html` `0.48 kB`, CSS `14.39 kB`, JS `179.73 kB`).
- **Interactive UI Audit:** Served via `vite preview` at `http://127.0.0.1:4173/` and exercised interactively across every visible component (**0 uncaught JS/console errors**, visual state verified in [final_step_16.png](file:///C:/Users/johna/.gemini/antigravity/brain/47167840-b1fd-4ce9-aa47-e9e7080dcf84/browser_evidence/6b7eb04d-37d6-472c-b5db-5f46517a8849/final_step_16.png)):

| UI Component | Every Interactive Element Tested | Status |
|---|---|---|
| `TelemetryHeader` | Brand badge, level pill, `Daemon Offline — Local Preview` indicator, `Refresh` button, IPC notice banner, all 5 telemetry cards | **PASS** |
| `SecurityStatePanel` | `Foreground Window` readout, `Auto-Context: ON`/`MANUAL LOCK` toggle, clickable cards for `Level 0`, `Level 1`, `Level 2` with `Active` badge | **PASS** |
| `EmShieldPanel` (Pillar 1) | `Sensitive Window Only` / `Full Display`, `Temporal LSB Dithering` toggle + `1-bit`/`2-bit` + `Intensity %` slider (`90%`), `Edge Softening` toggle + `Strength %` slider (`65%`), `Reverse-AirHopper` toggle + `Duty %` slider (`50%`) | **PASS** |
| `WifiControlPanel` (Pillar 2) | `2.4 GHz Only` / `5 GHz Only` / `2.4 + 5 GHz` buttons, `Dynamic TX Shrink` / `Probe Suppression` / `MAC Randomization` checkboxes, `RSSI Stability Floor` slider (`-64 dBm`), `Trusted SSIDs` input + `Add` + `×` removal | **PASS** |
| `TrafficMorphPanel` (Pillar 3) | Master `Off (Optional)` / `Enabled` toggle, `Mode B · No-VPS Fallback` (`TLS Record Padding`, `Local Decoy Noise`, `LAN Dummy Bursts` / `Cover HTTPS / DNS` / `Both`), `Mode A · VPS WireGuard` (`.conf` textarea + `Import WireGuard .conf` preview notice), `Bandwidth Cap` slider (`1024 kbps`) | **PASS** |
| `BluetoothGuardPanel` (Pillar 4) | `Auto-Cloak`, `Enforce LE Secure Connections (KNOB Mitigation)`, `Auto-Sleep Idle Bluetooth Radio` checkboxes, `Idle Timeout` select (`60s`, `180s`, `300s`, `600s`), `Allow Pairing (60s)` -> `Pairing Open (60s)` + `pairing window open` badge | **PASS** |
| `WatchlistPanel` & Footer | Default 3 rules (`keepassxc.exe`, `1Password.exe`, `Bitwarden.exe`), custom `Process` (`chrome.exe`) + `Title contains` (`Bank`) `Add Rule`, enable/disable toggle, `Remove`, and platform capability footer | **PASS** |

---

## 4. Fresh Release Benchmarks (`noisy-crap-bench --release`)

Measured on this Windows host (`12` logical CPUs, steady-state `2500 ms` windows per level, release optimization):

| Security Level | Target CPU | Measured CPU | Measured RAM | Subsystems Active During Window | Verdict |
|---|---:|---:|---:|---|---|
| **Level 0 (Dormant)** | `< 0.5%` | **0.000%** | **12.87 MB** | Policy engine + Window Watcher (`Overlay=false`, `BusMasking=false`, `Chaff=0`) | **PASS** |
| **Level 1 (Public Shield)** | `~1.0%` | **0.103%** | **13.03 MB** | Active RF/BT hardening polling (`Overlay=false`, `BusMasking=false`, `Chaff=0`) | **PASS** |
| **Level 2 (Phantom Mode)** | `< 10.0%` | **1.593%** | **76.34 MB** | Full D3D11 Soft TEMPEST (**107.9 FPS**) + Bus Masking (**0.25% worker**) + Mode B Decoy (**85 bursts**) | **PASS** |

**Core Engine Micro-Benchmarks (`10,000` iterations each):**

| Operation (`10,000` iterations) | Total Time | Per-Operation Latency |
|---|---:|---:|
| Mode A Chaff Encode + Decode (`512B`/`1360B` ChaCha20 buckets) | `4.45 ms` | **`0.45 us/op`** |
| Mode B RFC 7685 TLS `ClientHello` Padding (`512B`, IPv4/TCP checksum) | `2.08 ms` | **`0.21 us/op`** |
| IPC Length-Prefixed Envelope Encode + Decode | `7.22 ms` | **`0.72 us/op`** |

---

## 5. Initial Release 1 Packaged Binary Checksums (Pre-Audit Snapshot)

| Artifact Path | Size (bytes) | SHA-256 |
|---|---:|---|
| `target\release\noisy-crap-daemon.exe` | `4,891,136` | `E82825A1B656A4159B96204216378672FCDD7621C0883E35861B3582B9B013A6` |
| `target\release\noisy-crap-desktop.exe` | `12,824,064` | `3333890F574B878778F8C280AE6A05D1FBDB2F21F27661FF3D567C817B7EC503` |
| `target\release\noisy-crap-vps-stripper.exe` | `2,732,544` | `0CAB777A095802813026A8C8AFEA7A97FFB294A86B28D923A6D3F172292289D7` |
| `target\release\bundle\nsis\Noisy Crap_0.1.0_x64-setup.exe` | `3,542,277` | `1F9E6B1CC7EC6AA9292AB007B10F58BB97F04DD9C1C9AA1C69F1AD21EB9EEAB0` |
| `target\release\bundle\msi\Noisy Crap_0.1.0_x64_en-US.msi` | `5,472,256` | `716773818F219977F88E6E2232B2D4DB9859F1464229E2D88E9A5D60F633267A` |

---

## 6. Pre-Public Repository Hygiene & Deployment Notes

- **Secret Scan (`git ls-files`, `109` tracked files):** `0` matching private keys, certificates, `.env`, `.conf`, or WireGuard key files (`*.wg.key` and `.env` are explicitly ignored in `.gitignore`).
- **Two untracked local additions ready to commit before going public:**
  - `crates/daemon/tests/ultimate_verification.rs` (new exhaustive IPC & policy test suite)
  - `docs/user-tutorial-ui-walkthrough.md` & `docs/ultimate-test-report.md` (user guide + this verification report)
- **Operational Caveats to Document Clearly for Users:**
  1. **Windows Privilege Model:** Standard users get full UI/Tray control, D3D11 Soft TEMPEST overlay, DRAM/L3 masking, Active Window Watcher, `wlanapi.dll` RSSI telemetry, and Mode B decoy bursts. Elevated Administrator rights (`scripts\windows\install-service.ps1`) are required for `HKLM` NDIS/WlanSvc/BTHPORT hardware policy writes and kernel driver attachment.
  2. **Optional Driver DLLs:** Mode A TUN routing (`wintun.dll`) and Mode B kernel TCP/443 TLS padding (`WinDivert.dll` + `WinDivert64.sys`) require the user to place those signed third-party driver files next to `noisy-crap-daemon.exe`; if absent, the daemon safely skips driver attachment without crashing.
  3. **Linux Live Builds:** Release `v0.2.0` compiles cleanly cross-target (`x86_64-unknown-linux-gnu`), with native `.deb` / `.AppImage` packaging and live `nl80211`/Wayland testing handled by `scripts/linux/build-release.sh` or `scripts/linux/github-actions-release-linux.yml` on Linux.
