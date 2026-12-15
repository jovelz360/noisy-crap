# Zero-Silhouette: Software Framework for EM Masking, RF Footprint Reduction, and Traffic Morphing

**Systems Security & Physical-Layer Defense — Revised Edition (with Windows `v0.1.0` & Linux `v0.2.0` Implementation & Measured Overhead)**

---

## Abstract

Inexpensive Software-Defined Radios (SDRs) and pocket-sized Wi-Fi capture adapters have moved passive electromagnetic eavesdropping and traffic analysis out of classified labs and within reach of anyone sitting a few meters away. When engineers try to defend against passive sniffing in software, their first instinct is often to transmit short-range radio noise from the laptop's own wireless card to blind nearby receivers. In practice, that idea runs straight into fundamental physics, closed NIC firmware, and telecommunications law.

This paper presents **Zero-Silhouette** (implemented in open-source Rust and Tauri as **Noisy Crap**), a software-only defensive framework requiring **zero external hardware** and **zero cloud services**. Rather than jamming the airwaves, Zero-Silhouette uses *Zero-Silhouette Camouflage*: combining (1) a two-part electromagnetic masking engine (a GPU pixel shader for Soft TEMPEST display dithering plus a low-priority DRAM/L3 cache noise thread), (2) closed-loop, RSSI-guided Wi-Fi transmit power shrinking and probe hardening, (3) optional dual-mode network traffic morphing (full WireGuard fixed-bucket chaffing or serverless TLS padding and decoy bursts), and (4) Bluetooth zero-leakage gating. An isolated background Rust daemon coordinates all four layers behind a context-aware three-level state machine so heavy defenses spin up only when needed—measuring **0.000% CPU** at idle Level 0 and **0.461% CPU** under full Level 2 shielding on a 12-core Windows system.

---

## 1. Introduction

Every laptop you carry into a café, airport lounge, or hotel room speaks in two voices at once. The first voice is intentional: Wi-Fi frames on 2.4 GHz, 5 GHz, or 6 GHz, plus Bluetooth advertisements and connections. The second voice is accidental: faint electromagnetic ripples leaking from HDMI, DisplayPort, or internal eDP display ribbons, memory buses, and motherboard power rails.

For decades, silencing those signals meant buying custom TEMPEST-hardened enclosures or working inside copper-lined rooms—solutions built for embassies, not ordinary developers, journalists, or travelers.

What makes passive sniffing tricky is silence. Unlike a rogue hotspot or deauthentication flood, a passive antenna does not transmit a single bit back over the air. Because you cannot detect a listener, it is tempting to try fighting back with software: imagine a background utility that blasts localized 2.4 GHz static around your desk while letting your real packets slip through. As Section 3 explains, commodity laptops cannot physically or legally do that.

**Zero-Silhouette** takes the opposite path: instead of shouting louder to drown out an invisible listener, make your laptop whisper, blur its unintentional hardware patterns, keep its Bluetooth mouth shut until asked, and make its network traffic look flat.

---

## 2. Threat Model and Residual Vulnerabilities

We consider a passive adversary positioned **1 to 50 meters** away from a standard laptop or desktop, carrying a directional antenna, a wideband SDR receiver (**30 MHz–6 GHz**), and a monitor-mode Wi-Fi or Bluetooth capture card. We assume the victim already enables modern cryptography (**WPA3 / WPA2-AES** on Wi-Fi and **TLS 1.3** on the wire). Even when every payload byte stays encrypted, three side channels remain exposed:

1. **Van Eck Phreaking (TEMPEST Display Leakage):** Display cables carry high-speed, repeating pixel clocks. Sharp, high-contrast text (like a terminal or password vault) radiates clear VHF/UHF harmonics between **30 MHz and 1 GHz** [1]. A single captured frame may look buried in room noise, yet an attacker locked onto your monitor's refresh rate can average hundreds of consecutive frames together until readable characters emerge.
2. **Oversized Wi-Fi RF Bubble & Traffic Fingerprinting:** Most laptops transmit at maximum power (**15–20 dBm**, up to 100 mW) even when sitting three feet from a router. That excess range lets sniffers pull frames through walls or from across the street. Worse, background SSID probes leak saved network names, and encrypted packet lengths and burst rhythms still reveal which websites you open or when you type a passphrase.
3. **Bluetooth Discovery & KNOB Key-Entropy Downgrades:** Idle Bluetooth chips frequently advertise their MAC address continuously, and permissive OS defaults can expose connections to key-entropy negotiation downgrades such as **KNOB** [6], weakening link encryption down to brute-forceable key sizes.

---

## 3. Why Software RF Jamming Fails

Trying to use a built-in Wi-Fi or Bluetooth radio as a miniature software jammer runs into four hard walls:

1. **Omnidirectional Self-Interference:** Laptop antennas radiate in all directions. Noise pushed onto your active Wi-Fi channel steps on your own router's signal just as hard as it hits an eavesdropper. In wireless information theory, *Artificial Noise* avoids self-jamming by sending $\mathbf{x} = \mathbf{W}\mathbf{s} + \mathbf{V}\mathbf{r}$ so noise falls inside the receiver's null space ($\mathbf{H}\mathbf{V} = \mathbf{0}$) [3]. That requires phased multi-antenna MIMO arrays and real-time Channel State Information (CSI)—hardware capabilities ordinary laptops do not expose.
2. **Closed, Signed Firmware:** Commodity wireless chipsets run locked microcontroller firmware. The host OS cannot ask a Wi-Fi or Bluetooth driver to emit raw unmodulated carriers or broadband Gaussian noise.
3. **Wrong Part of the Spectrum:** Even if a Wi-Fi radio *could* emit arbitrary noise at **2.4 GHz or 5 GHz**, Van Eck video harmonics leak hundreds of megahertz lower (**30 MHz–1 GHz**), leaving display emanations untouched.
4. **Legal & Shared-Spectrum Harm:** Deliberate RF jamming—even at low transmit power in unlicensed ISM bands—is illegal in nearly every jurisdiction and breaks neighboring CSMA/CA networks sharing the channel.

---

## 4. The Zero-Silhouette Architecture

Zero-Silhouette replaces impossible jamming with four coordinated software layers controlled by a privileged background Rust daemon (`noisy-crap-daemon`) and an unprivileged **Tauri v2 + React** desktop control panel (`Noisy Crap`).

### Clean Privilege Separation & Shared Rust Core

To keep security boundaries clear without duplicating policy logic across operating systems, all OS-specific work lives behind five Rust async traits in `noisy-crap-core`: `EmShield`, `RfController`, `TrafficMorpher`, `BluetoothGuard`, and `WindowWatcher`.

- **Local Framed IPC:** The desktop UI talks to the daemon strictly over local IPC—Windows Named Pipes (`\\.\pipe\noisy-crap-daemon`) or a permission-restricted Linux Unix Domain Socket (`/run/noisy-crap/daemon.sock`, mode `0660`, owned by the `noisy-crap` group). Every message carries a 4-byte length prefix and a versioned JSON envelope (capped at `1 MiB`).
- **Daemon-Side Private Key Isolation:** When a user imports a WireGuard configuration for Mode A traffic morphing, the daemon strips `[Interface].PrivateKey` and locks it into a separate `.wg.key` file on disk (`NOISY_CRAP_WG_KEY_PATH`). Private keys are never echoed back over IPC or touched by the WebView UI.

### 4.1 Dual-Layer EM Shielding (Anti-Van Eck)

Instead of physically shielding a screen, this layer destroys the frame-to-frame coherence SDR averaging depends on and lifts local VHF/UHF noise around the chassis:

- **Soft TEMPEST GPU Shader [2]:** Whenever a sensitive window is focused (or full-display mode is active), Zero-Silhouette places a transparent, non-activating click-through overlay over the target region (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST` on Direct3D 11 / HLSL for Windows; X11 + XFixes empty input shapes over EGL/GLES3 or Wayland `zwlr_layer_shell_v1` layout margins with GLSL `#version 300 es` for Linux). On every monitor refresh frame, the CPU seeds a fresh `ChaCha20Rng` `uint4` nonce into a pixel shader running two simple effects:
  1. **Temporal LSB Dithering:** A per-pixel, per-channel PCG hash fluctuates the lowest **1–2 RGB bits** every frame. Human eyes cannot see a 1-to-2 LSB shift moving at 60–144 Hz, yet frame-to-frame SDR coherent averaging collapses.
  2. **Edge Softening Filter:** A gentle checkerboard spatial low-pass capped strictly at `<= 0.035` premultiplied alpha trims the razor-sharp pixel transitions responsible for high-frequency display-cable harmonics without making text blurry.
- **Reverse-AirHopper Bus Masking (Optional) [4]:** Inspired by AirHopper's finding that normal CPU/memory bus traffic radiates across short distances, a background thread allocates a **16 MiB** heap buffer (larger than typical per-slice L3 caches) and reads/writes randomized **64-byte cache-line strides** using `ChaCha20`. At Levels 0 and 1, the thread sits completely asleep on a `Condvar` consuming **0% CPU**. When enabled in Level 2, it wakes in short 1–6 ms randomized bursts with 10–45 ms idle jitter (`THREAD_PRIORITY_BELOW_NORMAL` on Windows; pinned to the last CPU core via `sched_setaffinity`, `SCHED_BATCH`, nice +15, and `madvise(MADV_RANDOM | MADV_NOHUGEPAGE)` on Linux). Because it is ordinary memory work, it is completely legal, requires no special hardware, naturally fades beyond **1–3 meters**, and stays safely under the CPU budget.

### 4.2 Dynamic RF Bubble and Band Control

Instead of blinding receivers across the street, Zero-Silhouette trims client **uplink** transmit power conservatively while protecting Wi-Fi modulation efficiency and shared channel fairness:

- **MCS-Locked, Retry-Guarded TX Scaling:** The daemon continuously polls Access Point RSSI, live TX PHY bitrate (`ulTxRate` on Windows; `NL80211_STA_INFO_TX_BITRATE` on Linux), MAC TX retry deltas (`ullRetryCount` / `TX_RETRIES`), and packet loss (`<= 2.0%`). Because naive power cuts force rate-control algorithms to downshift into low-order `1/2`-FEC encodings (`BPSK`/`QPSK`) that consume excessive airtime and are decodable at *lower* SNR, Zero-Silhouette enforces an **`8 dBm` conservative floor** (`8–20 dBm` on Linux `nl80211`) and immediately snaps power back to maximum if PHY bitrate drops `>= 25%` below link baseline, falls below `54 Mbps`, or TX retries exceed `5.0%`.
- **Automatic Hidden-Node RTS/CTS Protection:** While dynamic uplink trimming is active below full power, the controller arms a **`256`-byte RTS/CTS threshold** (`NL80211_ATTR_WIPHY_RTS_THRESHOLD` on Linux; NDIS `RTSThreshold` on Windows) so the Access Point broadcasts full-power `CTS` frame reservations to all nearby clients, mitigating hidden-node collisions before restoring default RTS/CTS when idle.
- **Band Locking, Probe Suppression & MAC Privacy:** Users can restrict Wi-Fi to **2.4 GHz Only**, **5 GHz Only** (gaining higher natural wall attenuation without harming MCS near the router), or **Dual Band**, suppress noisy background SSID scans (`WlanSetInterface` / `NL80211_CMD_STOP_SCHED_SCAN`), randomize session MAC addresses, and receive alerts if they join Open, WEP, or WPA-TKIP networks.

### 4.3 Optional Dual-Mode Traffic Morphing

Wireless frame sizes and burst timing stay visible even under WPA3. Zero-Silhouette provides an opt-in traffic morphing engine with two modes:

- **Mode A — VPS Peer Mode (Full Synchronized Chaffing):** Outbound packets enter a local virtual TUN adapter (`wintun.dll` on Windows; `/dev/net/tun` via `TUNSETIFF` on Linux) and pass through userspace WireGuard (`boringtun`). Inside the tunnel, every payload gets wrapped in a 4-byte `0x5A` framing header (`[Magic 0x5A | Flag 0x01=Real / 0x02=Chaff | RealLen u16 BE]`) and padded with `ChaCha20` bytes into fixed size buckets (default **[512 B, 1400 B]**). During idle gaps, adaptive dummy `0x02` chaff packets fill the line under a user-defined kbps cap [5]. On the user's VPS, the lightweight companion daemon (`noisy-crap-vps-stripper`) decrypts the WireGuard stream, silently drops every `0x02` chaff frame, and forwards clean `0x01` payloads—giving local sniffers uniform fixed-size UDP packets (572 B or 1460 B on the wire).
- **Mode B — Serverless Fallback Mode (No VPS Required):** Users without a remote server can still harden local flows using two selectable tools:
  1. **RFC 7685 TLS Padding & Uniform Segmentation:** On outbound TCP/443 (`WinDivert` on Windows; `nftables` `queue num 518 bypass` + `NETLINK_NETFILTER` `NFQUEUE` on Linux), TLS ClientHello records are padded to **512 bytes** via the standard RFC 7685 `0x0015` padding extension [7] with full IPv4/TCP checksum recalculation (and oversized Application Data segments split uniformly on Windows).
  2. **Local Decoy Noise:** An async UDP engine governed by a strict token bucket (`16–4096 kbps`) injects randomized 512 B and 1400 B bursts faster (40–180 ms) around active user traffic and slower (300–900 ms) while idle to blur burst timing.

### 4.4 Bluetooth Zero-Leakage Gating

Bluetooth remains non-discoverable and non-connectable by default (`auto_cloak`). Clicking *"Pair"* opens a bounded 5–600 second pairing window that automatically re-cloaks when the timer expires. If no devices remain connected past a configurable idle timeout (default 300 s), the daemon puts the adapter to sleep (`WinRT Radio` / BlueZ `Powered=false` + `rfkill`). Both platforms also enforce **LE Secure Connections** and a 128-bit (16-byte) minimum key-entropy floor (`BTHPORT` policy on Windows; `btmgmt sc only` + raw HCI `Write_Scan_Enable 0x0C1A` & debugfs `min_key_size` on Linux) to neutralize KNOB downgrade attacks [6].

### 4.5 Context-Aware 3-Level State Machine

| Security Level | Auto-Context Trigger | Active Defenses | CPU Budget | Measured R1 (Windows) |
| --- | --- | --- | --- | --- |
| **Level 0: Dormant** | Startup / Trusted home SSID | Probe suppression, BT auto-cloak + idle sleep, weak Wi-Fi encryption alerts | `< 0.5%` | **0.000%** (`14.95 MB` RAM) |
| **Level 1: Public Shield** | Untrusted / public Wi-Fi | Level 0 + Dynamic RSSI-guided TX shrinking, band lock, MAC randomization | `~1%` | **0.000%** (`15.07 MB` RAM) |
| **Level 2: Phantom Mode** | Watchlisted app focused (e.g., KeePassXC, 1Password, Bitwarden) or manual lock | Level 1 + Soft TEMPEST GPU overlay, optional DRAM/L3 bus masking, Traffic Morphing | `< 10%` | **0.461%** (`78.39 MB` RAM, `136.5 FPS`) |

Users can switch between **Auto-Context Mode** and manual locks (**Level 0 / 1 / 2**) anytime via the desktop dashboard or system tray.

---

## 5. Cross-Platform Implementation: Windows vs. Linux

Splitting hardware drivers cleanly across **Release 1 (`v0.1.0` Windows)** and **Release 2 (`v0.2.0` Linux)** lets each OS expose its deepest safe controls while keeping policy, UI, and cryptographic code identical:

| Subsystem | Release 1: Windows (`v0.1.0`) | Release 2: Linux (`v0.2.0`) |
| --- | --- | --- |
| **IPC & Privilege** | Named Pipe `\\.\pipe\noisy-crap-daemon` + elevated Task Scheduler script | Unix Domain Socket `/run/noisy-crap/daemon.sock` (`0660`) + hardened `systemd` unit (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_NICE`) |
| **Window Watcher** | Win32 `GetForegroundWindow` + `GetWindowRect` (250 ms watch) | Hyprland IPC (`j/activewindow`), Sway/i3 binary `i3-ipc` (`GET_TREE`), KDE `kdotool`/XWayland, X11 (`xprop`/`xwininfo`) + `/proc/<pid>` |
| **EM Display Overlay** | Direct3D 11 + HLSL (`soft_tempest.hlsl`) click-through swapchain | GLSL `#version 300 es` (`soft_tempest.{vert,frag}.glsl`), X11+XFixes/EGL & Wayland `zwlr_layer_shell_v1` margins |
| **Bus Masking** | 16 MiB `ChaCha20` bursts (`THREAD_PRIORITY_BELOW_NORMAL`) | Same 16 MiB arena + `sched_setaffinity`, `SCHED_BATCH`, nice +15, `madvise` |
| **Wi-Fi Control** | Coarse `PowerStep`, `ulTxRate`/retry polling, & RTS/band pref via `wlanapi.dll` + NDIS/WlanSvc | Direct `AF_NETLINK` `nl80211` MCS-guarded `8..=20 dBm`, `256 B` RTS/CTS, `TX_BITRATE`/`TX_RETRIES`, `STOP_SCHED_SCAN`, `wpa_cli` |
| **Bluetooth Guard** | Win32 BT + WinRT `Radio` sleep + `BTHPORT` KNOB registry | BlueZ D-Bus + raw `AF_BLUETOOTH` HCI `Write_Scan_Enable` (`0x0C1A`) + `btmgmt sc only` |
| **Traffic Morphing** | `wintun` + `boringtun` (Mode A); `WinDivert` TLS/decoy (Mode B) | `/dev/net/tun` + `boringtun` (Mode A); `nftables` `bypass` + `NFQUEUE` TLS/decoy (Mode B) |
| **Installers** | NSIS (`3.38 MiB`) & WiX MSI (`5.22 MiB`) with bundled daemon sidecar | Debian `.deb` (embedding `systemd` unit) & `.AppImage` + `build-release.sh` |

---

## 6. Implementation Verification & Measured Overhead

All Rust workspace crates, protocols, and end-to-end flows were verified under automated tests (`44 passed, 0 failed` on the Windows host, including 3 live encrypted `boringtun` UDP loopback tests checking exact 572 B / 1460 B fixed-bucket wire sizes, plus zero-warning `x86_64-unknown-linux-gnu` cross-compilation checks across `noisy-crap-ipc`, `noisy-crap-core`, `noisy-crap-linux`, and `noisy-crap-daemon`).

Steady-state profiling on a 12-logical-CPU Windows machine (`noisy-crap-bench --release`, 2,500 ms sampling windows via Win32 `GetProcessTimes` and `GetProcessMemoryInfo` with live D3D11 + test-safe RF/BT/Mode-B loopback) produced the following results:

- **Level 0 / Level 1:** `0.000%` CPU (`14.95 MB` and `15.07 MB` working set).
- **Level 2 (Full Display D3D11 Shader + `0.25` Bus Masking + Decoy Bursts):** `0.461%` total daemon CPU (`136.5 FPS` shader presentation, `0.27%` bus-masking worker CPU, `86` loopback decoy bursts, `78.39 MB` RAM).
- **10,000-Iteration Hot-Path Micro-Benchmarks:** Mode A `0x5A` Chaff Encode+Decode took **3.14 ms total (`0.31 µs/op`)**, Mode B RFC 7685 ClientHello Padding took **2.74 ms total (`0.27 µs/op`)**, and JSON IPC Frame Roundtrip took **9.68 ms total (`0.97 µs/op`)**.

*(On Linux, `noisy-crap-bench` measures `/proc/self/stat` and `/proc/self/status` `VmRSS` directly; live Linux runtime benchmarks and `.deb`/`.AppImage` bundles execute natively on Linux targets or Ubuntu CI.)*

---

## 7. Empirical Testing & Honest Physical Limits

Zero-Silhouette can be tested hands-on with inexpensive gear: an RTL-SDR 1–3 meters away to compare display-harmonic SNR before and after activating Level 2; a second laptop in monitor mode walking outward to chart Wi-Fi RSSI shrinkage as TX power drops; and a packet-capture website-fingerprinting classifier comparing raw vs. Mode A/B streams.

At the same time, software-only defense has honest RF, physical, and platform boundaries:
- **MCS Downshifting & Airtime Guardrails:** Aggressive TX power cuts force 802.11 rate control into slower, lower-order encodings (`BPSK`/`QPSK` `1/2` FEC) that hog shared channel airtime and decode cleanly at much lower SNR. Zero-Silhouette mitigates this via MCS-bitrate locking, MAC TX-retry guardrails (`<= 5%`), `256 B` RTS/CTS collision protection, and an `8 dBm` floor—and recommends **5 GHz Only** in public venues for cleaner room isolation.
- **High-Gain Directional Antennas Defeat TX Trimming:** A `6–12 dB` TX power reduction targets casual omnidirectional spillover, **not** an attacker using a `+14` to `+24 dBi` directional Yagi or parabolic dish. When targeted by high-gain antennas, defense relies on encryption, MAC/probe hardening, Pillar 1 EM shielding, and Pillar 3 Traffic Morphing rather than link-budget shrinkage.
- **Uplink vs. Downlink Asymmetry:** Client software only controls **uplink** (laptop → AP) TX power; public Access Points continue transmitting **downlink** responses (which account for most web bytes) at full `20–23 dBm`. Current Mode A (`noisy-crap-vps-stripper`) flattens **uplink** traffic; extending Mode A to **bidirectional** VPS→client chaffing and bucket padding is the planned architectural evolution to cover downlink bursts.
- **Distance & Hardware Variance:** Far from an Access Point, the controller restores full TX power so packets do not stall. DRAM trace routing also varies across laptop models, making bus masking an opportunistic noise-floor booster rather than a certified Faraday cage, and Mode B serverless padding leaves destination IP addresses visible without a VPS peer.

---

## 8. Conclusion

Software-defined RF jamming on a commodity laptop hits four unyielding walls: self-interference, closed firmware, wrong spectrum, and the law. Zero-Silhouette shows that everyday laptops can still meaningfully shrink their electromagnetic and wireless silhouette with zero external hardware—by breaking display coherence in a GPU shader, adding short-range memory noise legally on CPU, pulling the Wi-Fi transmit bubble back inside the room, locking down idle Bluetooth radios, and flattening encrypted network traffic when needed.

---

## References

1. Van Eck, W. (1985). *Electromagnetic Radiation from Video Display Units: An Eavesdropping Risk?* Computers & Security, 4(4), 269–286.
2. Kuhn, M. G., & Anderson, R. J. (1998). *Soft Tempest: Hidden Data Transmission Using Electromagnetic Emanations.* Information Hiding Workshop (IHW), Springer LNCS.
3. Goel, S., & Negi, R. (2008). *Guaranteeing Secrecy using Artificial Noise.* IEEE Transactions on Wireless Communications, 7(6), 2180–2189.
4. Guri, M., Kedma, G., Kachlon, A., & Elovici, Y. (2014). *AirHopper: Bridging the Air-Gap between Isolated Networks and Mobile Phones using Radio Frequencies.* IEEE MALWARE.
5. Juarez, M., Imani, M., Perry, M., Diaz, C., & Wright, M. (2016). *Toward an Efficient Website Fingerprinting Defense (WTF-PAD).* ESORICS.
6. Antonioli, D., Tippenhauer, N. O., & Rasmussen, K. B. (2019). *The KNOB is Broken: Exploiting Low Entropy in the Encryption Key Negotiation of Bluetooth BR/EDR.* USENIX Security Symposium.
7. Langley, A. (2015). *A Transport Layer Security (TLS) ClientHello Padding Extension.* IETF RFC 7685.
