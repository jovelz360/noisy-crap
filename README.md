# Noisy Crap — Zero-Silhouette

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)

**Zero-Silhouette Camouflage: Software Framework for EM Masking, RF Footprint Reduction, and Traffic Morphing**

> *Release 1 (Windows `v0.1.0`) and Release 2 (Linux) implemented behind a shared Rust core. Zero external hardware, zero cloud dependencies, `< 0.5%` CPU at Level 0, `< 1%` at Level 1, and `< 0.5%` measured (`< 10%` budget) in Level 2.*

<table width="100%">
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/dashboard-overview.jpg" alt="Noisy Crap — Live Telemetry, Security State, EM Shielding &amp; Wi-Fi RF Footprint" width="100%" />
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/dashboard-controls.png" alt="Noisy Crap — Traffic Morphing, Bluetooth Guard &amp; Sensitive App Watchlist" width="100%" />
    </td>
  </tr>
</table>

---

## 1. Abstract

Cheap Software-Defined Radios (SDRs) and portable Wi-Fi capture tools have made passive electromagnetic (EM) eavesdropping and wireless traffic analysis practical against commodity laptops. While a common instinct is to run background software that emits short-range RF noise to blind nearby sniffers, **that approach fails due to basic physics, locked Wi-Fi firmware, and telecommunications law.**

**Noisy Crap** implements the **Zero-Silhouette** software-only defensive framework. Instead of illegal or physically impossible RF jamming, it uses **Zero-Silhouette Camouflage**: shrinking how far intentional wireless waves travel, breaking unintentional display/bus electromagnetic coherence in software, gating idle radios, and flattening encrypted network traffic patterns — orchestrated by a lightweight, context-aware Rust background daemon.

Full Windows & Linux engineering documentation, audit, and multi-page diagrams:
- [Detailed Windows Release 1 Technical Guide](docs/release-1-windows-detailed-guide.md)
- [Cross-Platform Parity & Overhead Audit (R1 Windows vs. R2 Linux)](docs/cross-platform-audit-r2.md)
- [Multi-Page Architecture & Dataflow Diagrams (Draw.io)](docs/diagrams/zero-silhouette-r1-architecture.drawio)
- [Windows Release 1 Benchmark Report](docs/benchmarks-windows-r1.md)

---

## 2. Threat Model & Vulnerabilities

We assume a passive attacker within **1 to 50 meters** of a commodity laptop or desktop, equipped with directional antennas, an SDR receiver (**30 MHz–6 GHz**), and a monitor-mode Wi-Fi/Bluetooth adapter. Even when modern encryption (WPA3 / WPA2-AES and TLS 1.3) protects payloads, three physical and metadata vulnerabilities remain:

1. **Van Eck Phreaking (TEMPEST):** Display cables (HDMI, DisplayPort, eDP) carry fast, repeating pixel clocks. High-contrast text produces strong VHF/UHF harmonics (**30 MHz–1 GHz**) [1]. Even when a single frame is buried in noise, an attacker synchronized to the monitor refresh rate can average hundreds of frames together until on-screen text becomes readable.
2. **Wi-Fi Footprint & Traffic Analysis:** Laptops commonly transmit at full power (**15–20 dBm**) even beside an Access Point, enabling capture through walls or across the street. Background SSID probe requests leak saved networks, while encrypted packet sizes and burst timings expose browsing habits and keystroke cadence.
3. **Bluetooth Leakage & Downgrades:** Idle Bluetooth radios continuously advertise device presence, and weak OS policies leave links vulnerable to key-entropy downgrade attacks such as **KNOB** [6].

---

## 3. Why Software RF Jamming Fails

Attempting to emit synchronized 2.4 GHz or 5 GHz interference from a commodity wireless NIC fails against four hard constraints:

1. **Self-Interference:** Laptop antennas radiate omnidirectionally; noise on the operating channel jams your own router just as much as an eavesdropper. Academic *Artificial Noise* projects noise into the receiver null space ($\mathbf{x} = \mathbf{W}\mathbf{s} + \mathbf{V}\mathbf{r}$, where $\mathbf{H}\mathbf{V} = \mathbf{0}$) [3], requiring multi-antenna MIMO arrays and real-time CSI unavailable on consumer hardware.
2. **Locked Hardware Firmware:** Commodity Wi-Fi and Bluetooth chips run closed, cryptographically signed firmware that does not allow user-space drivers to emit raw waveforms or broadband noise.
3. **Wrong Frequency Band:** 2.4 GHz / 5 GHz emissions cannot mask Van Eck video-cable emanations operating down in the **30 MHz–1 GHz** VHF/UHF spectrum.
4. **Illegality:** Intentional RF jamming—even at low power in unlicensed ISM bands—is illegal in almost every jurisdiction and disrupts neighboring CSMA/CA devices.

---

## 4. Zero-Silhouette 4-Layer Architecture

Zero-Silhouette replaces jamming with four purely software-defined defensive layers coordinated over local IPC (`\\.\pipe\noisy-crap-daemon` on Windows, Unix Domain Sockets on Linux):

### 4.1 Dual-Layer EM Shielding (Anti-Van Eck)
- **Soft TEMPEST GPU Shader [2]:** A hardware-accelerated, click-through overlay targeting the sensitive window (or full display) applies:
  - **Temporal LSB Dithering:** CSPRNG-seeded (`ChaCha20Rng` → GPU PCG hash) fluctuation of the least significant 1–2 RGB bits at refresh rate, invisible to the human eye while breaking multi-frame averaging coherence.
  - **Edge Softening Filter:** Bounded micro-low-pass spatial softening (`<= 0.035` premultiplied alpha) on sharp high-contrast text transitions to attenuate VHF/UHF display-cable harmonics.
- **Reverse-AirHopper Bus Masking [4] (Optional Toggle):** A parked (`Condvar` 0% CPU when idle) background thread executes cryptographically randomized 64-byte cache-line DRAM/L3 bursts during Level 2 to elevate the localized 1–3 m VHF/UHF motherboard noise floor legally using standard CPU/memory operations.

### 4.2 Dynamic RF Bubble and Band Control
- **MCS-Locked, Retry-Guarded Uplink Trimming:** Continuously polls AP RSSI, link quality, live TX PHY bitrate (MCS proxy via `wlanapi.dll` `ulTxRate` / `nl80211` `TX_BITRATE`), packet-loss delta, and MAC TX retry ratio (`TX_RETRIES`), trimming **uplink** Wi-Fi transmit power with a conservative **`8 dBm` minimum floor** (`8–20 dBm` on Linux `nl80211`, coarse NDIS steps on Windows) **only** while high-order QAM throughput stays intact (`>= 54 Mbps`, `< 25%` drop below baseline) and retries remain `<= 5.0%`. This avoids downshifting to low-MCS `1/2`-FEC rates (`BPSK`/`QPSK`), which consume far more shared airtime and remain decodable from longer distances.
- **Hidden-Node RTS/CTS Protection:** Whenever dynamic TX trimming is active, the daemon automatically arms a **`256`-byte RTS/CTS threshold** (`NL80211_ATTR_WIPHY_RTS_THRESHOLD` on Linux, best-effort NDIS `RTSThreshold` on Windows) so the Access Point broadcasts full-power `CTS` clearance to neighboring stations before uplink frames, then restores default RTS/CTS on return to Level 0 or full power.
- **Band Locking & Identity Hardening:** Supports user locking to **2.4 GHz Only**, **5 GHz Only** (which naturally attenuates faster through walls without forcing low MCS nearby), or **Dual Band**, suppresses background SSID probe scanning, and enables per-session MAC randomization.

### 4.3 Optional Dual-Mode Traffic Morphing
- **Mode A — VPS Peer Mode (Full Synchronized Chaffing):** Routes traffic through a local TUN interface (`wintun` on Windows, `/dev/net/tun` MTU `1350` on Linux) and userspace WireGuard (`boringtun`) to a user-owned VPS running `noisy-crap-vps-stripper`. Real uplink packets are framed with a `0x5A` header and padded into MTU-safe fixed size buckets (default `[512, 1360]` B), with adaptive CSPRNG chaff injected in idle gaps [5] and silently stripped after Noise authentication by the VPS peer. *(Bidirectional downlink chaffing from VPS → client daemon is the planned extension for AP→client traffic-analysis defense; see Section 7.)*
- **Mode B — Serverless Mode (No VPS Required):** Provides two selectable local defenses: **payload-preserving TCP/TLS segmentation** via `WinDivert` on Windows (and non-mutating `nftables`/`NFQUEUE` packet-cadence monitoring on Linux, leaving TLS handshake bytes untouched at L3 so TCP SEQ/ACK and TLS 1.2/1.3 `Finished` transcripts remain intact; the standalone RFC 7685 `ClientHello` codec helper is retained and unit-tested separately), and bandwidth-capped **Local Decoy Noise** (`TTL=1` LAN-scoped bursts or cover traffic) timed asynchronously around user activity.

### 4.4 Bluetooth Zero-Leakage Gating
- Enforces **non-discoverable / non-connectable** mode by default (unless a user-initiated temporary pairing window is opened), auto-sleeps idle adapters after a configurable timeout with zero active connections, and enforces **LE Secure Connections Only** / strong link-key length (`BTHPORT` KNOB mitigation [6]).

---

## 5. Context-Aware State Machine & Windows Release 1 Benchmarks

| Security State | Auto-Context Trigger | Active Defenses | Target CPU | Measured R1 CPU (12-core, `--release`) | Measured RAM |
| --- | --- | --- | --- | --- | --- |
| **Level 0: Dormant** | Trusted SSID / startup default | Probe suppression, BT auto-cloak, strict encryption alerts | `< 0.5%` | **0.000%** | **12.87 MB** |
| **Level 1: Public Shield** | Untrusted / public Wi-Fi | Level 0 + Dynamic RSSI-guided TX power shrinking, band lock, MAC randomization | `~1%` | **0.103%** | **13.03 MB** |
| **Level 2: Phantom Mode** | Watchlisted sensitive app in focus | Level 1 + D3D11 Soft TEMPEST overlay, optional DRAM/L3 EMI masking, Traffic Morphing | `< 10%` | **1.593%** | **76.34 MB** |

*(Micro-benchmarks across 10,000 iterations: Mode A Chaff Encode+Decode `0.45 us/op`, Mode B RFC 7685 TLS ClientHello Padding `0.21 us/op`, Named Pipe IPC Frame Roundtrip `0.72 us/op`. See [docs/benchmarks-windows-r1.md](docs/benchmarks-windows-r1.md).)*

Users can toggle **Auto-Context Mode** or manually lock **Level 0**, **Level 1**, or **Level 2** directly from the dark-mode desktop UI or system tray.

---

## 6. Cross-Platform Strategy (Windows vs. Linux)

All OS-specific logic is isolated behind shared Rust traits (`EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, `WindowWatcher`) in `crates/core`:

| Module | Release 1: Windows (`v0.1.0` — Implemented) | Release 2: Linux (Implemented) |
| --- | --- | --- |
| **EM Display Overlay** | Direct3D 11 HLSL click-through overlay (`WS_EX_LAYERED \| WS_EX_TRANSPARENT \| WS_EX_TOPMOST`) | GLSL `#version 300 es` via X11+XFixes/EGL & Wayland `zwlr_layer_shell_v1` |
| **Wi-Fi TX & Band** | Coarse driver steps, `ulTxRate`/retry telemetry, & band/RTS pref via `wlanapi.dll` + NDIS registry | Exact dBm (`8..=20 dBm` policy floor), `256 B` RTS/CTS hidden-node guard, `TX_BITRATE`/`TX_RETRIES`, `STOP_SCHED_SCAN`, & `wpa_cli` via `nl80211` |
| **Traffic Morphing** | `wintun` + `boringtun` (VPS Mode); `WinDivert` (Serverless Mode) | Native `/dev/net/tun` (`TUNSETIFF`) + `boringtun` (VPS Mode); `nftables` + `NFQUEUE` + decoy noise (Serverless Mode) |
| **Bluetooth Guard** | Win32 Bluetooth + WinRT `Radio` APIs + `BTHPORT` KNOB hardening | BlueZ D-Bus + raw `AF_BLUETOOTH` HCI `Write_Scan_Enable` + KNOB `btmgmt sc only` & idle `rfkill` |

---

## 7. Evaluation & Honest Physical Limits

- **Empirical Verification:** Display harmonic attenuation under Level 2 can be inspected with a budget RTL-SDR at 1–3 m; uplink RF power stepping, MCS stability, and retry ratios can be verified against a second laptop in monitor mode; traffic flattening can be tested against website-fingerprinting classifiers.
- **Physical Boundaries:**
  - **MCS Downshifting & Airtime Guardrail:** Reducing TX power too aggressively forces rate-control algorithms into lower MCS indices (`BPSK`/`QPSK` with `1/2` FEC), inflating shared channel airtime and allowing weak frames to be decoded at *greater* range. Zero-Silhouette counters this by locking TX trim against live PHY bitrate drops and MAC TX retry spikes (`> 5%`) and enforcing an `8 dBm` conservative floor, preferring `5 GHz Only` wall attenuation over ultra-low mW settings.
  - **High-Gain Directional Antennas:** Software TX trimming (`6–12 dB`) reduces casual/omnidirectional room spillover and battery draw, **not** interception by a targeted attacker aiming a `+14` to `+24 dBi` Yagi or parabolic dish. Against high-gain capture, real protection comes from strong link encryption, MAC/probe hardening, Pillar 1 EM shielding, and Pillar 3 Traffic Morphing.
  - **Uplink-Only TX vs. AP Downlink Asymmetry:** Any client-side tool controls only **uplink** (laptop → AP) transmit power; third-party Access Points continue broadcasting **downlink** traffic (typically the majority of web bytes) at `20–23 dBm`. Current Mode A (`noisy-crap-vps-stripper`) morphs client→VPS **uplink** traffic; extending Mode A to **bidirectional** VPS→client chaffing/padding is the next architectural upgrade for full downlink metadata defense.
  - **Distance & Hardware Bounds:** Far from an Access Point, the closed-loop controller intentionally snaps TX power back to maximum so connectivity never stalls. Motherboard EMI coupling also varies across laptop PCBs, making DRAM/L3 bus masking an opportunistic short-range noise-floor booster rather than a hardware Faraday cage, while Mode B Serverless padding cannot conceal destination IP addresses without a VPS peer.

---

## 8. Workspace Layout

- `crates/shared-ipc` (`noisy-crap-ipc`) — Length-prefixed JSON IPC protocol, config/telemetry schemas, and Mode A 4-byte `0x5A` chaff codec.
- `crates/core` (`noisy-crap-core`) — OS abstraction traits (`EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, `WindowWatcher`) and `PlatformBackend`.
- `crates/platform-win` (`noisy-crap-win`) — Complete Release 1 Windows backend (D3D11/HLSL, Bus Masking, `wlanapi.dll`/NDIS, WinRT/Win32 BT, `boringtun`/`wintun`, `WinDivert`).
- `crates/platform-linux` (`noisy-crap-linux`) — Complete Release 2 Linux backend (X11/Wayland GLSL, `sched_setaffinity` bus masking, direct `nl80211`, BlueZ/HCI guard, `/dev/net/tun` + `nftables`/`NFQUEUE`, Hyprland/Sway/X11 watcher).
- `crates/daemon` (`noisy-crap-daemon`, `noisy-crap-bench`) — Privileged policy engine, local `.wg.key` vault, Named Pipe / Unix Domain Socket IPC server, E2E suite, and Level 0–2 profiler.
- `crates/vps-chaff-stripper` (`noisy-crap-vps-stripper`) — Companion VPS `boringtun` UDP endpoint stripping Mode A dummy chaff.
- `apps/desktop` — Tauri v2 + React + TypeScript + Tailwind CSS desktop control panel and system tray.
- `scripts/windows/`, `scripts/linux/` & `scripts/vps/` — Windows NSIS/MSI + Task Scheduler scripts, Linux `.deb`/AppImage + systemd installer, and VPS systemd setup.

---

## 9. Installation & Development Build (Windows Release 1)

### End-User Installation (Windows x64)
1. Download `Noisy Crap_0.1.0_x64-setup.exe` (NSIS) or `Noisy Crap_0.1.0_x64_en-US.msi` (MSI) from GitHub Releases.
2. *(Optional for driver-level NDIS/WinDivert/Wintun hardening at logon)* Run `scripts/windows/install-service.ps1` from an elevated PowerShell prompt to register the privileged `NoisyCrapZeroSilhouetteDaemon` logon task.
3. *(Optional for Mode A VPS Traffic Morphing)* Deploy `noisy-crap-vps-stripper` on your Linux VPS using `scripts/vps/install-stripper.sh` and import the generated WireGuard `.conf` via the UI.

### Building from Source
```powershell
# 1. Build frontend bundle
cd "apps/desktop"
npm install
npm run build

# 2. Run workspace tests (non-loopback sandboxed + live UDP loopback)
cd "../.."
cargo test --workspace -- --skip loopback
cargo test -p noisy-crap-win -- mode_a_boringtun_end_to_end_padded_and_chaff_loopback
cargo test -p noisy-crap-vps-stripper -- loopback_wireguard_stripper_drops_chaff_and_recovers_real

# 3. Build Windows NSIS/MSI release installers
.\scripts\windows\build-release.ps1
```

### Linux Release 2 Packaging & Service Setup
```bash
# 1. Run workspace suite & overhead profiler
cargo test --workspace
cargo build --release -p noisy-crap-daemon --bin noisy-crap-bench
./target/release/noisy-crap-bench

# 2. Build .deb and .AppImage packages + bundled daemon sidecar
./scripts/linux/build-release.sh

# 3. Install hardened systemd service (enables CAP_NET_ADMIN/CAP_NET_RAW & noisy-crap group)
sudo ./scripts/linux/install-service.sh
```

---

## 10. References

1. Van Eck, W. (1985). *Electromagnetic Radiation from Video Display Units: An Eavesdropping Risk?* Computers & Security, 4(4), 269–286.
2. Kuhn, M. G., & Anderson, R. J. (1998). *Soft Tempest: Hidden Data Transmission Using Electromagnetic Emanations.* Information Hiding Workshop (IHW), Springer LNCS.
3. Goel, S., & Negi, R. (2008). *Guaranteeing Secrecy using Artificial Noise.* IEEE Transactions on Wireless Communications, 7(6), 2180–2189.
4. Guri, M., Kedma, G., Kachlon, A., & Elovici, Y. (2014). *AirHopper: Bridging the Air-Gap between Isolated Networks and Mobile Phones using Radio Frequencies.* IEEE MALWARE.
5. Juarez, M., Imani, M., Perry, M., Diaz, C., & Wright, M. (2016). *Toward an Efficient Website Fingerprinting Defense (WTF-PAD).* ESORICS.
6. Antonioli, D., Tippenhauer, N. O., & Rasmussen, K. B. (2019). *The KNOB is Broken: Exploiting Low Entropy in the Encryption Key Negotiation of Bluetooth BR/EDR.* USENIX Security Symposium.

---

## 11. License

Licensed under the [MIT License](LICENSE).
