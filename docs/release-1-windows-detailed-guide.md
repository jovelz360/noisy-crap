# Zero-Silhouette (Noisy Crap) — Release 1 (Windows `v0.1.0`) Complete Technical Guide

> Comprehensive architectural, implementation, protocol, benchmark, and packaging reference for **Release 1 (Windows)** of **Noisy Crap (`Zero-Silhouette Camouflage`)**.
> Companion visual diagrams: [zero-silhouette-r1-architecture.drawio](diagrams/zero-silhouette-r1-architecture.drawio) · Benchmarks: [benchmarks-windows-r1.md](benchmarks-windows-r1.md)

---

## Table of Contents
1. [Threat Model & Why Software RF Jamming Fails](#1-threat-model--why-software-rf-jamming-fails)
2. [System Architecture & Trait Abstraction](#2-system-architecture--trait-abstraction)
3. [Core Context & Policy Engine, IPC Protocol, and Key Vault](#3-core-context--policy-engine-ipc-protocol-and-key-vault)
4. [Pillar 1: Windows EM Shielding Engine (Anti-Van Eck)](#4-pillar-1-windows-em-shielding-engine-anti-van-eck)
5. [Pillar 2: Windows RF Footprint Manager & Bluetooth Guard](#5-pillar-2-windows-rf-footprint-manager--bluetooth-guard)
6. [Pillar 3: Windows Dual-Mode Traffic Morphing Engine & VPS Stripper](#6-pillar-3-windows-dual-mode-traffic-morphing-engine--vps-stripper)
7. [Desktop User Interface (Tauri v2 + React + TypeScript)](#7-desktop-user-interface-tauri-v2--react--typescript)
8. [Verification, Measured Overhead & Release Packaging](#8-verification-measured-overhead--release-packaging)
9. [Honest Physical & Driver Limits (Windows vs. Release 2 Linux)](#9-honest-physical--driver-limits-windows-vs-release-2-linux)

---

## 1. Threat Model & Why Software RF Jamming Fails

Passive radio and electromagnetic eavesdroppers transmit nothing, making them undetectable over the air. Under the Zero-Silhouette threat model, an adversary sits **1 to 50 meters** away with directional antennas, a **30 MHz–6 GHz** Software-Defined Radio (SDR), and a monitor-mode Wi-Fi/Bluetooth adapter. Even with WPA3/WPA2-AES and TLS 1.3 active, three side-channel exposures persist:

1. **Unintentional EM Emissions (Van Eck Phreaking / TEMPEST):** Repeating pixel-clock transitions on HDMI, DisplayPort, or eDP ribbons produce VHF/UHF harmonics (**30 MHz–1 GHz**) that can be recovered via refresh-rate frame averaging.
2. **Excessive Wi-Fi RF Bubble & Metadata:** Consumer laptops default to maximum transmit power (**15–20 dBm**), letting attackers capture frames through walls while passive background SSID probes and encrypted burst sizes reveal network history and keystroke/website fingerprints.
3. **Bluetooth Discovery Leakage & KNOB Downgrades:** Idle adapters advertise presence continuously and weak stack policies expose pairing/link keys to low-entropy negotiation attacks.

Software RF jamming fails against four barriers: omnidirectional **self-interference** (no MIMO channel matrix $\mathbf{H}\mathbf{V} = \mathbf{0}$ for null-space Artificial Noise), **closed signed NIC firmware**, **frequency mismatch** (2.4/5 GHz cannot jam 30 MHz–1 GHz video harmonics), and **telecommunications illegality**. Zero-Silhouette instead implements **Zero-Silhouette Camouflage**.

---

## 2. System Architecture & Trait Abstraction

Every OS-specific subsystem sits behind an `async_trait` boundary defined in `crates/core/src/traits/`, bundled inside `PlatformBackend` so the Policy Engine (`crates/daemon`) and Tauri UI (`apps/desktop`) remain 100% portable between Release 1 (Windows) and Release 2 (Linux).

```mermaid
flowchart LR
    subgraph UI["Desktop Control Panel (apps/desktop)"]
        REACT["React 18 + TypeScript + Tailwind<br/>7 Control Panels + Live Telemetry"]
        TAURI["Tauri v2 Host + System Tray<br/>IpcClient"]
        REACT <-->|"Tauri Commands / Events"| TAURI
    end

    PIPE["Windows Named Pipe<br/>\\\\.\\pipe\\noisy-crap-daemon<br/>4-byte LE Length + JSON Envelope (v1)"]

    subgraph DAEMON["Background Policy Daemon (crates/daemon)"]
        IPC["Named Pipe IPC Server<br/>ipc_server.rs"]
        FSM["DaemonController FSM<br/>Level 0 / Level 1 / Level 2<br/>policy.rs"]
        STORE["ConfigStore + .wg.key Vault<br/>config_store.rs"]
        IPC <--> FSM
        FSM <--> STORE
    end

    subgraph TRAITS["OS Abstraction Traits (crates/core)"]
        T_EM["EmShield"]
        T_RF["RfController"]
        T_TM["TrafficMorpher"]
        T_BT["BluetoothGuard"]
        T_WW["WindowWatcher"]
    end

    subgraph WIN["Windows Release 1 Backend (crates/platform-win)"]
        W_EM["D3D11 HLSL Overlay +<br/>ChaCha20 DRAM/L3 Bursts"]
        W_RF["wlanapi.dll RSSI +<br/>NDIS/WlanSvc Band & Power"]
        W_TM["Mode A: wintun + boringtun<br/>Mode B: WinDivert TLS + Decoy"]
        W_BT["Win32 BT + WinRT Radio +<br/>BTHPORT KNOB Registry"]
        W_WW["Win32 GetForegroundWindow<br/>250 ms Watch Channel"]
    end

    VPS["VPS Companion Peer<br/>noisy-crap-vps-stripper<br/>boringtun + 0x5A Chaff Stripper"]

    TAURI <--> PIPE <--> IPC
    FSM --> TRAITS
    T_EM --> W_EM
    T_RF --> W_RF
    T_TM --> W_TM
    T_BT --> W_BT
    T_WW --> W_WW
    W_TM -. "WireGuard UDP (Mode A)" .-> VPS
```

### Workspace Crate Inventory

| Crate / Path | Package Name | Responsibility |
| --- | --- | --- |
| `crates/shared-ipc` | `noisy-crap-ipc` | `AppConfig`, `TelemetrySnapshot`, `IpcEnvelope`/`IpcRequest`/`IpcResponse`/`IpcEvent`, and Mode A `0x5A` chaff codec (`chaff.rs`). |
| `crates/core` | `noisy-crap-core` | `EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, `WindowWatcher`, `PlatformError`, `PlatformBackend`. |
| `crates/platform-win` | `noisy-crap-win` | Complete Windows Release 1 driver/Win32/D3D11/WinRT/traffic implementations. |
| `crates/platform-linux` | `noisy-crap-linux` | Release 2 stub reporting capability metadata cleanly on non-Windows targets. |
| `crates/daemon` | `noisy-crap-daemon` | `DaemonController` FSM, Named Pipe IPC server, offline JSON config + `.wg.key` vault, E2E test suite, and `noisy-crap-bench`. |
| `crates/vps-chaff-stripper` | `noisy-crap-vps-stripper` | Userspace WireGuard (`boringtun`) server daemon decoding real `0x5A` frames and discarding dummy chaff. |
| `apps/desktop` | `noisy-crap-desktop` | Tauri v2 desktop dashboard + system tray + bundled sidecar packaging. |

---

## 3. Core Context & Policy Engine, IPC Protocol, and Key Vault

### Context-Aware Finite State Machine (`crates/daemon/src/policy.rs`)

`evaluate_desired_state()` computes the target security posture cleanly on every reconciliation pass (event-driven wakeups from `WindowWatcher::subscribe()` plus a `1500 ms` periodic poll):

```mermaid
stateDiagram-v2
    [*] --> Level0_Dormant : Startup / Trusted SSID
    Level0_Dormant --> Level1_PublicShield : Untrusted Wi-Fi connected
    Level1_PublicShield --> Level0_Dormant : Trusted SSID / Disconnected
    Level0_Dormant --> Level2_PhantomMode : Sensitive app in focus
    Level1_PublicShield --> Level2_PhantomMode : Sensitive app in focus
    Level2_PhantomMode --> Level1_PublicShield : Sensitive app unfocused (Untrusted Wi-Fi)
    Level2_PhantomMode --> Level0_Dormant : Sensitive app unfocused (Trusted / Disconnected)
    Level0_Dormant --> ManualLock : ManualOverride(0/1/2)
    Level1_PublicShield --> ManualLock : ManualOverride(0/1/2)
    Level2_PhantomMode --> ManualLock : ManualOverride(0/1/2)
```

1. **Level 0 (Dormant):** Probe suppression enabled, Bluetooth non-discoverable cloak enforced (and idle sleep once `idle_seconds >= idle_timeout_secs` with 0 connections), Wi-Fi encryption policy audited (`WIFI_OPEN_NETWORK`, `WIFI_WEP_DEPRECATED`, `WIFI_WPA_TKIP_WEAK`). Emits `0.000%` measured steady-state CPU.
2. **Level 1 (Public Shield):** Adds per-session MAC randomization, automatic **256-byte RTS/CTS** hidden-node protection, and MCS-locked, retry-guarded dynamic TX power stepping via `select_tx_power_step_guarded()`:
   - Snaps immediately to `PowerStep::Highest` (100%) and disarms RTS/CTS whenever `packet_loss > 2.0%`, `tx_retry_percent > 5.0%`, `rssi < rssi_floor_dbm` (default `-72 dBm`), PHY bitrate drops `< 54 Mbps`, or PHY bitrate drops `>= 25%` below link baseline (preventing `1/2`-FEC low-MCS downshifts).
   - `rssi >= -48 dBm` → `PowerStep::Lowest` (15%)
   - `rssi >= -56 dBm` → `PowerStep::MediumLow` (35%)
   - `rssi >= -64 dBm` → `PowerStep::Medium` (55%)
   - Otherwise → `PowerStep::MediumHigh` (80%)
3. **Level 2 (Phantom Mode):** Arms `WinEmShield` (targeting active sensitive window rect or full display) and, if `traffic_morph.enabled == true`, starts `WinTrafficMorpher`. Watchlist rules match case-insensitive executable names or window-title substrings (pre-seeded with `keepassxc.exe`, `1Password.exe`, and `Bitwarden.exe`).

### Framed IPC Protocol (`crates/daemon/src/ipc_server.rs`)
- Transport: Windows Named Pipe `\\.\pipe\noisy-crap-daemon` (`ServerOptions::first_pipe_instance` + per-client tasks).
- Wire format: `4-byte little-endian payload length` (max `1 MiB`) + UTF-8 JSON `IpcEnvelope { version: 1, id, payload }`.
- Bidirectional Multiplexing: Clients issue `IpcRequest` (`Ping`, `GetSnapshot`, `SetSecurityMode`, `UpdateWifiConfig`, `UpdateEmConfig`, `UpdateTrafficConfig`, `ImportVpsWireGuardConfig`, `UpdateBluetoothConfig`, `TriggerBluetoothPairing`, `UpdateWatchlist`, `SubscribeEvents`) and asynchronously receive `IpcEvent` push notifications (`TelemetryTick`, `SecurityStateChanged`, `SecurityAlert`, `ConfigUpdated`).

### Offline Config Store & Private Key Vault (`crates/daemon/src/config_store.rs`)
- Config path resolves to `C:\ProgramData\NoisyCrap\config.json` when writable (privileged mode), falling back to `%LOCALAPPDATA%\NoisyCrap\config.json` when unprivileged, saved via write-then-rename atomic persistence.
- Importing a WireGuard `.conf` extracts `[Interface].PrivateKey` and saves it strictly daemon-side to `<config>.wg.key` (configurable via `NOISY_CRAP_WG_KEY_PATH`), stripping the private key from `VpsPeerConfig` so **no private key is ever echoed over IPC or held in the React UI**.

---

## 4. Pillar 1: Windows EM Shielding Engine (Anti-Van Eck)

Implemented across `em_shield.rs`, `d3d11_overlay.rs`, `shaders/soft_tempest.hlsl`, and `bus_masking.rs`:

```mermaid
flowchart LR
    SEED["ChaCha20Rng Frame Seed<br/>+ Frame Index"] --> D3D["Direct3D 11 HLSL Pipeline<br/>Full-Screen Triangle (SV_VertexID)"]
    CFG["EmShieldConfig<br/>1-2 LSB bits, intensity,<br/>edge softening, target rect"] --> D3D
    D3D --> PS["soft_tempest.hlsl<br/>PCG Temporal LSB Dither +<br/>Bounded <= 0.035 LPF Alpha"]
    PS --> WIN["Topmost Click-Through Overlay<br/>WS_EX_LAYERED | WS_EX_TRANSPARENT<br/>WS_EX_NOACTIVATE (SWP_NOZORDER)"]
    MEM["Condvar-Parked Worker<br/>16 MiB Arena (> L3 Cache)"] --> BURST["ChaCha20 64-Byte Cache-Line<br/>Read/Write Bursts + Jitter"]
```

- **Soft TEMPEST GPU Overlay (`d3d11_overlay.rs` + `soft_tempest.hlsl`):**
  - Dedicated overlay thread creates an invisible-to-input topmost Win32 window (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`) synchronized to monitor swaps (`Present(1, 0)`).
  - Shader `VSMain` draws a full-screen clip-space triangle with zero vertex buffers; `PSMain` evaluates per-pixel, per-channel PCG hashes seeded by a fresh `ChaCha20Rng` `uint4 frame_seed` each frame:
    - **Temporal LSB Dithering:** Scales noise amplitude by `(lsb_bits / 255.0) * lsb_intensity` (1–2 LSBs), defeating frame-averaging EM reconstruction invisibly.
    - **Edge Softening Filter:** Applies a subtle checkerboard phase-damped low-pass blend clamped strictly at `alpha <= 0.035`, attenuating steep VHF/UHF transition harmonics while keeping text sharp.
  - Dynamically tracks focused sensitive window bounds (`OverlayTarget::Window { native_handle, rect }`) or covers the primary desktop (`OverlayTarget::FullDisplay`).
- **Reverse-AirHopper Bus Masking (`bus_masking.rs`):**
  - Allocates a **16 MiB** `Vec<u64>` arena (larger than typical per-slice L3 caches to force real DRAM controller traffic) and aligns stepping to **64-byte cache lines** (`8 x u64`).
  - Completely parked on a `std::sync::Condvar` (**0.00% CPU**) in Level 0/1; when armed in Level 2, runs lowered-priority (`THREAD_PRIORITY_BELOW_NORMAL`) randomized burst read-modify-writes with randomized inter-burst sleep duty cycles, measuring its own worker CPU% (measured **0.27%** at default `0.25` intensity).

---

## 5. Pillar 2: Windows RF Footprint Manager & Bluetooth Guard

### Wi-Fi RF Controller (`crates/platform-win/src/rf_controller.rs`)
- **Live Telemetry (`wlanapi.dll`):** Dynamically loads `wlanapi.dll` (`WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`) to read current interface GUID, SSID, BSSID, PHY/band (`2.4 GHz` / `5 GHz` / `6 GHz`), link quality (converted to estimated dBm), live TX PHY rate (`ulTxRate` in Mbps), encryption cipher (`WPA3` / `WPA2-AES` / `WPA-TKIP` / `WEP` / `Open`), background-scan status, and NDIS TX/retry/failure deltas for `tx_retry_percent` and packet loss %.
- **Driver Power, RTS/CTS & Band Mutation:** Maps `PowerStep` (`Lowest` 15% .. `Highest` 100%), RTS/CTS threshold (`256 B` when trimmed vs `2347 B`), and `WifiBandPreference` (`2.4 GHz Only`, `5 GHz Only`, `Dual Band`) to Windows NIC registry parameters (`TxPowerLevel`/`TransmitPower`, `RTSThreshold`/`RtsThreshold`, `PreferredBand`/`BandPreference`) under `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}` plus `WlanSetInterface(..., wlan_intf_opcode_background_scan_enabled, ...)` for background probe suppression and `WlanSvc` `RandomMacState` controls.
- **Capability Honesty:** Returns `PlatformError::UnsupportedCapability` if a caller requests `TxPowerTarget::ExactDbm` on Windows (reserved for Release 2 Linux `nl80211`).

### Bluetooth Zero-Leakage Guard (`crates/platform-win/src/bluetooth_guard.rs`)
- **Auto-Cloak & Pairing Window:** Enumerates local adapters (`BluetoothFindFirstRadio`) and connected devices (`BluetoothFindFirstDevice` with `fConnected`); calls `BluetoothEnableDiscovery` / `BluetoothEnableIncomingConnections` to lock adapters non-discoverable & non-connectable unless `allow_temporary_pairing(5..600s)` opens a time-bounded window that auto-recloaks asynchronously on expiry.
- **Radio Sleep Control:** Soft-toggles the Bluetooth radio via WinRT `Windows.Devices.Radios.Radio` COM/WinRT bindings when idle with zero active connections (`auto_sleep_idle`).
- **KNOB Downgrade Mitigation:** Reads/updates `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters` key-entropy enforcement policies (`MinimumKeyLength`) when running privileged.

---

## 6. Pillar 3: Windows Dual-Mode Traffic Morphing Engine & VPS Stripper

Implemented in `crates/shared-ipc/src/chaff.rs`, `crates/platform-win/src/traffic/`, and `crates/vps-chaff-stripper/src/main.rs`:

```mermaid
flowchart TB
    subgraph MODE_A["Mode A: VPS Peer Mode (Full Synchronized Chaffing)"]
        TUN["Local Wintun Adapter<br/>wintun.dll"] --> PAD_A["Frame Codec 0x5A<br/>Pad Real (0x01) -> [512, 1360] B +<br/>Adaptive Chaff (0x02) Bursts"]
        PAD_A --> WG_C["boringtun Userspace WireGuard<br/>Encrypted UDP Transport"]
        WG_C -->|"Uniform Fixed-Size UDP"| WG_S["VPS: boringtun Decrypt"]
        WG_S --> STRIP["noisy-crap-vps-stripper<br/>Drops 0x02 Chaff, Forwards 0x01 Real"]
    end

    subgraph MODE_B["Mode B: Serverless Fallback (No VPS Required)"]
        WD["WinDivert Network Hook<br/>WinDivert.dll (Outbound TCP/443)"] --> TLS["Uniform TLS Record Segmentation<br/>(Payload-Preserving TCP Split)"]
        DECOY["DecoyNoiseEngine (Tokio UDP)<br/>Activity-Aware Token Bucket (kbps cap)"] --> SINK["LAN TTL=1 / Documentation Sink"]
    end
```

### Mode A — Synchronized WireGuard Chaffing (`vps_tunnel.rs` + `wintun_ffi.rs` + `vps-chaff-stripper`)
- **Chaff Frame Wire Format (`chaff.rs`):** `[Magic: 0x5A (1B) | Flags: 0x01 Real / 0x02 Chaff (1B) | RealLen: u16 BE (2B) | Payload | CSPRNG Tail Padding]` wrapped inside an inner IPv4/UDP packet (`CHAFF_INNER_UDP_PORT = 51821`) routed through `boringtun` (`0.7.1`).
- **Sender (`vps_tunnel.rs`):** Loads `wintun.dll` strictly from application/driver directories (no CWD fallback), reads `.wg.key` + `VpsPeerConfig`, pads outgoing IP packets to configured MTU-safe fixed buckets (default `[512, 1360]` B), auto-rehandshakes on `ConnectionExpired`, and runs an adaptive weighted `tokio` chaff loop capped by `bandwidth_cap_kbps`.
- **VPS Stripper (`crates/vps-chaff-stripper/src/main.rs`):** Standalone Linux-compatible Rust binary (`--generate-keys <ENDPOINT>`, `--self-test`, systemd unit under `scripts/vps/`) that runs a matching `boringtun` UDP peer, latches `peer_addr` strictly after Noise authentication succeeds, drops `FLAG_CHAFF (0x02)` frames silently, and extracts & unpads `FLAG_REAL (0x01)` payloads.

### Mode B — Serverless Fallback (`tls_padding.rs` + `decoy_noise.rs` + `windivert_ffi.rs`)
- **TLS Record Segmentation (`tls_padding.rs`):** Loads `WinDivert.dll` on outbound TCP/443 (`outbound and ip and tcp.DstPort == 443 and tcp.PayloadLength > 0`), applies payload-preserving uniform TCP segmentation (`segment_tls_app_data_packet`) on oversized Application Data records without mutating `ClientHello` bytes in-flight (preserving TCP SEQ/ACK & TLS transcript hashes; the standalone `pad_tls_client_hello_packet` RFC 7685 helper remains unit-tested separately), and cleanly unblocks via `WinDivertShutdown` on teardown.
- **Local Decoy Noise (`decoy_noise.rs`):** Async UDP burst engine constrained by a byte-token bucket (`bandwidth_cap_kbps`, clamped `16..4096`, `TTL=1` enforced on `LanDummyBursts`), emitting randomized 512 B / 1400 B bursts faster (`40–180 ms`) around active user bursts (`notify_activity_hint()`) and slower (`300–900 ms`) during idle periods.

---

## 7. Desktop User Interface (Tauri v2 + React + TypeScript)

`apps/desktop` builds an offline-first dark-mode dashboard connected via Tauri IPC commands to `src-tauri/src/ipc_client.rs` (streaming live background `TelemetryTick` and `SecurityStateChanged` events over the Named Pipe and managing system tray quick-switching for Auto / Level 0 / Level 1 / Level 2):

1. `TelemetryHeader.tsx` — Active level badge, RSSI, TX power %, band, daemon CPU% / RAM MB, and focused window indicator.
2. `SecurityStatePanel.tsx` — Auto-Context toggle + Manual Override locks (`Level 0`, `Level 1`, `Level 2`) and security alerts.
3. `WifiControlPanel.tsx` — Band lock (`2.4 GHz Only` / `5 GHz Only` / `Dual Band`), Dynamic TX Power, Probe Suppression, MAC Randomization, RSSI Floor slider, and Trusted SSIDs editor.
4. `EmShieldPanel.tsx` — Overlay target mode (`Active Sensitive Window` vs `Full Display`), LSB dithering (1–2 bits + intensity), Edge Softening strength, and Reverse-AirHopper DRAM/L3 masking toggle + duty cycle.
5. `TrafficMorphPanel.tsx` — Master enable toggle, Mode selector (`Mode A VPS WireGuard` with `.conf` importer vs `Mode B Serverless`), TLS Padding & Local Decoy Noise toggles, decoy scope, and bandwidth cap slider.
6. `BluetoothGuardPanel.tsx` — Auto-cloak, LE Secure Connections enforcement, idle sleep timeout (`idle_timeout_secs`), and `Open Temporary Pairing Window`.
7. `WatchlistPanel.tsx` — Add/remove/toggle sensitive `.exe` process names and window-title rules that auto-trigger Level 2.

---

## 8. Verification, Measured Overhead & Release Packaging

### End-to-End & Unit Verification (31 Passed, 0 Failed)
- **Workspace test suite (`cargo test --workspace -- --skip loopback`):** 29/29 tests passing with 0 compiler warnings (`core`: 1, `daemon` unit: 7, `daemon` E2E Named Pipe & BT auto-sleep `e2e_levels.rs`: 2, `ipc`: 6, `linux` stub: 1, `vps-stripper`: 1, `win`: 11).
- **Live UDP loopback tests:** `mode_a_boringtun_end_to_end_padded_and_chaff_loopback` (`noisy-crap-win`) and `loopback_wireguard_stripper_drops_chaff_and_recovers_real` (`noisy-crap-vps-stripper`) both pass over real encrypted WireGuard tunnels.

### Measured Windows Benchmarks (`noisy-crap-bench --release`)
- **Level 0 (Dormant):** `0.000%` CPU, `12.87 MB` RAM (`< 0.5%` budget PASS)
- **Level 1 (Public Shield):** `0.103%` CPU, `13.03 MB` RAM (`~1%` budget PASS)
- **Level 2 (Phantom Mode):** `1.593%` CPU (`107.9 FPS` D3D11 overlay + `0.25%` bus masking + 85 Mode B decoy bursts), `76.34 MB` RAM (`< 10%` budget PASS)
- **10k Micro-benchmarks:** Mode A Chaff Codec (`512B/1360B`) `0.45 us/op`, Mode B RFC 7685 ClientHello Padding `0.21 us/op`, Named Pipe IPC Roundtrip `0.72 us/op`.

### Packaging & Deployment Scripts
- **Installers built via `scripts/windows/build-release.ps1`:**
  - `Noisy Crap_0.1.0_x64-setup.exe` (NSIS, `3.44 MiB` / `3,606,905` bytes)
  - `Noisy Crap_0.1.0_x64_en-US.msi` (WiX MSI, `5.29 MiB` / `5,545,984` bytes)
  - Bundles `noisy-crap-daemon` sidecar (`5,052,416` bytes) alongside `noisy-crap-desktop.exe` (`12,843,520` bytes); `noisy-crap-vps-stripper.exe` (`2,733,568` bytes) is packaged separately for peer deployment.
- **Privileged Windows Task Installer (`scripts/windows/install-service.ps1`):** Registers an elevated `AtLogOn` task (`NoisyCrapZeroSilhouetteDaemon`) with automatic restart on failure so NDIS, WlanSvc, `BTHPORT`, `wintun`, and `WinDivert` driver hooks run seamlessly.

---

## 9. Honest Physical & Driver Limits (Windows vs. Release 2 Linux)

- When physically distant from a router—or if MAC TX retries exceed `5%` or PHY bitrate drops due to MCS downshifting—dynamic TX control intentionally snaps back to `Highest` (`100%`) so connectivity never stalls and low-order `1/2`-FEC encodings do not widen decode range.
- **High-Gain Directional Antennas:** Software TX trimming weakens casual/omnidirectional spillover, not interception by an attacker with a `+14` to `+24 dBi` directional antenna.
- **Uplink vs. Downlink Asymmetry:** Client software only controls **uplink** (laptop → AP) TX power; third-party APs still transmit **downlink** traffic at full `20–23 dBm`. Current Mode A morphs uplink traffic to the VPS, with bidirectional VPS→client downlink chaffing/padding planned next.
- Motherboard trace shielding and DDR signaling differ across laptops; bus masking elevates localized EM floor opportunistically rather than acting as hardware TEMPEST certification.
- Without a Mode A VPS peer, Mode B Serverless padding protects individual handshake/record sizes and local burst timing, not destination IPs or bulk transfer sizes.
- Consumer Windows Wi-Fi miniport drivers restrict transmit control to coarse percentage steps (`PowerStep`), whereas **Release 2 (Linux)** unlocks exact mW/dBm scaling (`8..=20 dBm` guarded floor) + hardware `NL80211_ATTR_WIPHY_RTS_THRESHOLD` (`256 B`) via `nl80211`, strict channel/band locking, raw BlueZ HCI policies, Wayland/X11 GLSL shaders, and kernel `tun`/`NFQUEUE` pipelines.
