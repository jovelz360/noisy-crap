# Welcome to Noisy Crap (Zero-Silhouette): Your Complete Everyday User Guide

Imagine sitting in a busy coffee shop, airport lounge, or coworking space with your laptop. Even when you use a good password and a standard encrypted connection, your laptop naturally gives off tiny invisible clues—like footprints in the snow:

1. **Screen & cable radio echoes (Van Eck / TEMPEST):** Sharp text on your monitor can radiate faint, ultra-short-range electromagnetic patterns.
2. **Loud Wi-Fi & Bluetooth signals:** Your laptop's Wi-Fi card often shouts across the whole building when a whisper would reach the router 10 feet away, and Bluetooth radios frequently stay open or discoverable to nearby scanners.
3. **Network rhythm & packet-size clues:** Even encrypted traffic has recognizable "shapes"—tiny bursts when you type a message versus big chunks when a page loads.

**Noisy Crap — Zero-Silhouette Camouflage** quietly wraps your computer in smart, software-only privacy protection with **no extra hardware** and **no cloud account**. It runs offline right on your PC, keeps CPU use ultra-light (`< 0.5%` when resting at home), and automatically turns protection up or down based on where you are and what app is on your screen.

---

## How the App Works in Two Simple Pieces

When you run Noisy Crap, two tiny local programs work together on your computer:

- **The Quiet Background Daemon:** Does the real work behind the scenes (watching Wi-Fi signal strength, shielding sensitive windows, cloaking Bluetooth, and saving your settings safely on your own PC).
- **The Control Panel & System Tray Icon:** The dark-mode window you see on your screen, giving you an easy dashboard to check what is happening and customize every setting with a click.

In the **top-right corner** of the window, look for the connection pill:
- **Green dot — `Daemon Live`:** Everything is connected and actively protecting your computer.
- **Amber dot — `Daemon Offline — Local Preview`:** The background service isn't running yet. Start the daemon and click the **Refresh** button right next to it (or wait a moment—it connects automatically).

---

## Complete Tour of the Control Panel (Top to Bottom)

### 1. Top Header & The 5 Live Telemetry Cards

At the very top of the window, you get a quick health check at a glance:

- **Title & Status Badges:**
  - **Noisy Crap** and the **Zero-Silhouette Camouflage** badge.
  - A color-coded **Security Level Badge** showing what mode you are in right now:
    - **Level 0 · Dormant** (slate gray): Quiet home/office mode.
    - **Level 1 · Public Shield** (amber/gold): Protected mode for public Wi-Fi.
    - **Level 2 · Phantom Mode** (emerald green): Maximum stealth mode when a sensitive app is open.
  - Right underneath the title, a short status line explains **why** you are in that mode—for example, `Trusted Wi-Fi (HomeNet)`, `Untrusted Wi-Fi (Airport_Free)`, `Focused: keepassxc.exe`, or `Manual lock override`.
- **Alert Banners (if something needs your attention):** If you connect to an unencrypted open Wi-Fi network or an insecure connection, a color-coded banner appears right below the header warning you clearly, with a **Dismiss** button once you have seen it.
- **The 5 Live Telemetry Cards (Left to Right):**
  1. **AP RSSI / SSID:** Shows your Wi-Fi network name and signal strength in `dBm` (closer to `-40 dBm` is very strong; around `-75 dBm` is weak).
  2. **TX Power State:** Shows how loudly your Wi-Fi radio is transmitting—either a percentage (`25%`, `50%`, `100%`) or an exact `dBm` value on Linux, plus the current power step (`lowest` through `highest`). Think of this as your Wi-Fi's "voice volume."
  3. **Active Band:** Shows whether you are on **2.4 GHz**, **5 GHz**, **6 GHz**, or **Disconnected**, along with the Wi-Fi **Cipher** (such as `WPA3`, `WPA2_AES`, or `OPEN`).
  4. **EM / Traffic:** Tells you if the screen privacy shield is **Shader ON** or **Shader OFF**, and whether optional traffic camouflage (**Chaff**) is **Idle** or actively sending cover bytes (`kbps`).
  5. **Daemon Overhead:** Shows exactly how little computer power Noisy Crap is using right now—typically `0.0%` to `< 1.0% CPU` and a tiny amount of RAM (`~15–80 MB`).

---

### 2. Context-Aware Security State (Your Automatic Gearshift)

Right below the telemetry cards is the brain of the app: **Context-Aware Security State**.

- **Foreground Window:** Shows the exact app currently at the front of your screen (for example, `chrome.exe — My Bank` or `keepassxc.exe — Passwords`). This lets you verify in real time that Noisy Crap knows when you open something private.
- **`Auto-Context: ON` / `MANUAL LOCK` Button:**
  - **Recommended for everyday users: keep `Auto-Context: ON`!** That makes Noisy Crap act like an automatic transmission in a car—shifting gears smoothly for you without you having to remember.
  - Clicking **Auto-Context** switches to **MANUAL LOCK**, or clicking any of the 3 level cards below locks that level manually until you click **Auto-Context** again.
- **The 3 Security Level Cards (each shows an `Active` tag when selected):**
  1. **Level 0: Dormant (`< 0.5% CPU`):** Used when you are on a trusted home or office Wi-Fi network. Suppresses background Wi-Fi scanning, keeps Bluetooth cloaked, and checks Wi-Fi encryption while using virtually zero battery or CPU.
  2. **Level 1: Public Shield (`~1% CPU`):** Automatically turns on whenever you join an unfamiliar or public Wi-Fi network. Shrinks your Wi-Fi transmit power to match how close the router actually is, locks preferred bands, and randomizes your Wi-Fi hardware address (MAC).
  3. **Level 2: Phantom Mode (`< 10% CPU`, typically `< 1%`):** Automatically turns on whenever you focus a sensitive app from your Watchlist (even if you just click onto your password manager for 10 seconds!). Activates the Soft TEMPEST screen shield, optional motherboard noise masking, and optional Traffic Morphing.

---

### 3. Pillar 1 · EM Shielding Engine (Anti-Van Eck) — Middle Left

This panel controls screen and hardware camouflage during **Level 2: Phantom Mode**. Its top-right badge shows **Standby** when dormant/public, or **Active (e.g. 60–140 FPS)** when shielding is live.

- **Overlay Scope:**
  - **Sensitive Window Only (Recommended):** Draws the invisible privacy filter *only* over the exact window you want to protect (like your password manager or banking browser), leaving the rest of your desktop completely untouched.
  - **Full Display:** Shields your entire monitor at once—great if you are editing multiple sensitive documents side by side.
- **Temporal LSB Dithering (with `1-bit` / `2-bit` & `Intensity %` slider):**
  - *What it does in plain English:* Adds an ultra-tiny, cryptographically random visual "shimmer" to the least-significant 1 or 2 color bits of each pixel every single frame. To human eyes your screen looks completely sharp and normal, but to radio receivers trying to average frames from afar, coherent text patterns break apart.
  - `1-bit` is practically invisible; `2-bit` adds extra randomness; drag **Intensity** (`0%–100%`) to adjust strength.
- **Edge Softening Low-Pass Filter (with `Strength %` slider):**
  - *What it does:* Gently softens razor-sharp black-and-white pixel transitions so monitor cables emit far less high-frequency radio energy (VHF/UHF harmonics).
- **Reverse-AirHopper DRAM / L3 Cache EMI Masking (Optional, with `Duty %` slider):**
  - *What it does:* Creates tiny, randomized bursts inside memory and CPU cache to raise the local electromagnetic background floor right next to your laptop (within ~1–3 meters).
  - *Tip for normal users:* Leave this **off** when running on battery at a café unless you specifically need maximum close-range protection, because higher **Duty %** uses a bit more power.

---

### 4. Pillar 2 · Wi-Fi RF Footprint Manager — Middle Right

This panel shrinks how far your Wi-Fi signal travels and protects your identity when you connect to networks.

- **Frequency Band Lock (`2.4 GHz Only` / `5 GHz Only` / `2.4 + 5 GHz`):**
  - **2.4 + 5 GHz:** Best all-around choice for home and travel compatibility.
  - **5 GHz Only:** Great for public spaces! High-frequency 5 GHz waves fade much faster through walls and across rooms, naturally keeping your laptop's radio bubble small—as long as the venue's router supports 5 GHz.
  - **2.4 GHz Only:** Useful only if an older router only offers 2.4 GHz.
- **Three One-Click Privacy Switches:**
  - **Dynamic TX Shrink:** Automatically turns your Wi-Fi transmit volume down when you have a strong signal, so nearby sniffers across the street or two rooms away can't easily hear your laptop.
  - **Probe Suppression:** Stops your laptop from constantly shouting out the list of every Wi-Fi name you have ever connected to (like `"Home"`, `"Hotel"`, `"Office"`) while searching in the background.
  - **MAC Randomization:** Gives your Wi-Fi card a fresh virtual hardware ID per session so public Wi-Fi trackers can't follow your laptop from coffee shop to coffee shop.
- **RSSI Stability Floor Slider (`-85 dBm` to `-50 dBm`, default `-72 dBm`):**
  - Think of this as your **"never drop my call" safety net**. Noisy Crap only lowers your Wi-Fi transmit power while your connection remains comfortably stronger than this floor. If you move farther from a router and signal approaches `-72 dBm`, it immediately steps power back up so your connection stays rock-solid.
- **Trusted SSIDs (Stay in Level 0 Dormant):**
  - **Do this first!** Type the exact name of your home or trusted office Wi-Fi in the box (for example, `MyHomeWiFi`) and click **Add**.
  - Added networks appear as removable pills (`×`). On these networks, Noisy Crap relaxes in quiet **Level 0** unless you open a sensitive app. Every Wi-Fi network *not* on this list automatically triggers **Level 1 Public Shield**!

---

### 5. Pillar 3 · Optional Traffic Morphing & Chaffing — Bottom Left

Even on encrypted HTTPS or VPN websites, someone sniffing Wi-Fi packets can sometimes guess *what* you are doing by counting packet sizes and timing bursts. This panel lets you disguise those traffic shapes during **Level 2: Phantom Mode**.

- **Master Toggle (`Off (Optional)` vs `Enabled`):** Off by default so you don't spend extra data unless you turn it on. Flip it on when you want network pattern camouflage.
- **Choose Your Mode:**
  - **Mode B · No-VPS Fallback (Best for most everyday users — no server needed!):**
    - **TLS Record Padding:** Pads outgoing encrypted web handshakes/records so website requests don't leak exact sizes.
    - **Local Decoy Noise:** Sends tiny, harmless, random background bursts timed around your real clicks so an observer can't tell when you actually hit "Send" or load a sensitive page.
    - **Decoy Scope Buttons:** Choose **LAN Dummy Bursts** (stays strictly inside the local network—uses zero internet data!), **Cover HTTPS / DNS**, or **Both**.
  - **Mode A · VPS WireGuard (Advanced — requires your own Linux VPS):**
    - Routes traffic through an encrypted tunnel to your own server, padding packets into uniform fixed buckets (**512 B / 1400 B**) and filling quiet gaps with dummy chaff that your server strips away cleanly before forwarding to the internet.
    - To set it up, paste your WireGuard `.conf` text or click **Choose File** and press **Import WireGuard .conf**. Your private key stays locked safely inside the background daemon (never kept in the UI).
- **Chaff / Decoy Bandwidth Cap Slider (`64` to `2048 kbps`):**
  - Sets a strict speed ceiling on decoy traffic so it never slows down your real browsing or burns through a mobile hotspot plan.

---

### 6. Pillar 2 · Bluetooth Zero-Leakage Guard — Bottom Right (Top)

Most laptops leave Bluetooth constantly discoverable or silently listening even when you aren't using headphones. This card locks Bluetooth down automatically:

- **Live Status Badge:** Shows `Cloaked non discoverable`, `Pairing window open`, `Off or asleep`, or `Unavailable`.
- **Three Protection Toggles (Recommended: keep all 3 checked):**
  - **Auto-Cloak (Non-Discoverable / Non-Connectable):** Hides your laptop from nearby Bluetooth scanners and refuses unsolicited connections.
  - **Enforce LE Secure Connections (KNOB Mitigation):** Blocks Bluetooth downgrade tricks where an attacker tries to weaken encryption keys during pairing.
  - **Auto-Sleep Idle Bluetooth Radio:** Automatically puts the Bluetooth radio to sleep when nothing is connected.
- **Idle Timeout Dropdown (`60s (1m)`, `180s (3m)`, `300s (5m)`, `600s (10m)`):** How long Bluetooth waits with zero active devices before going to sleep.
- **`Allow Pairing (60s)` Button:**
  - Need to connect a new pair of earbuds or a mouse? Just click **Allow Pairing (60s)**. The button counts down (`Pairing Open (59s)` ...), temporarily lets you pair cleanly, and then **automatically re-cloaks** when the timer finishes!

---

### 7. Sensitive App Watchlist (Auto-Level 2 Triggers) — Bottom Right (Bottom)

This list tells **Auto-Context Mode** which apps deserve instant **Level 2: Phantom Mode** whenever you bring them to the front of your screen:

- **Built-In Defaults:** Ready out of the box for `keepassxc.exe`, `1Password.exe`, and `Bitwarden.exe`.
- **Adding Your Own Apps or Browser Tabs:**
  - Type an executable name in **Process** (e.g., `Signal.exe`, `electrum.exe`, or `chrome.exe`) AND/OR part of a window title in **Title contains (optional)** (e.g., `Bank`, `Tax`, `Private`, `Vault`).
  - Click **Add Rule**.
- **Managing Rules:** Every rule has an on/off checkbox so you can temporarily pause one without deleting it, plus a **Remove** button if you no longer need it.

---

### 8. System Tray Menu & Bottom Status Footer

You don't have to keep the big window open! Close or minimize it anytime—Noisy Crap stays right in your **Windows System Tray** (the small icons near the clock; hover says **Noisy Crap — Zero-Silhouette**).

Right-click the tray icon for instant one-click controls:
- **Show Noisy Crap** — brings the dashboard back up.
- **Auto-Context Mode** — returns to automatic smart switching.
- **Lock Level 0: Dormant** — manually lock Dormant mode.
- **Lock Level 1: Public Shield** — manually lock Public Shield.
- **Lock Level 2: Phantom Mode** — manually lock Phantom Mode.
- **Quit UI** — closes the interface cleanly.

At the very bottom of the main window, the **Platform Footer** quietly displays which OS and protection engines are active (`Platform`, `EM`, `RF`, `Traffic`, and `BT` backends) so you always know exactly what drivers are running.

---

## Three Everyday Real-World Scenarios

### Scenario 1: Working Safely at Home
You sit down at home and connect to your home Wi-Fi (which you added to **Trusted SSIDs**).
- **What happens:** **Auto-Context** sees your trusted network and stays in **Level 0 · Dormant**. Your screen has no filter, Wi-Fi runs normally without background probe broadcasts, Bluetooth stays cloaked so neighbors can't scan it, and CPU overhead is practically `0%`.

### Scenario 2: Connecting at a Coffee Shop or Airport
You open your laptop at a café and join `Cafe_Guest_WiFi` (which is *not* in **Trusted SSIDs**).
- **What happens:** Within seconds, the top badge switches automatically to amber **Level 1 · Public Shield**. **Dynamic TX Shrink** quietly turns your Wi-Fi transmit volume down because the café router is right overhead, **Probe Suppression** stops your laptop from leaking past Wi-Fi names, and **MAC Randomization** gives you a fresh Wi-Fi identity.

### Scenario 3: Checking Your Password Manager or Bank in Public
Still at that café, you click open **Bitwarden**, **KeePassXC**, or a browser tab with `Bank` in its title (matching your **Sensitive App Watchlist**).
- **What happens:** Immediately, the badge flashes emerald **Level 2 · Phantom Mode**. The **Soft TEMPEST** screen shader activates right over that sensitive window (almost invisible to you, scrambling faint electromagnetic emissions), and if you turned on **Traffic Morphing**, local cover bursts mask when you click and type. The instant you switch back to reading the news or writing an email, Noisy Crap drops smoothly back down to **Level 1** to save battery.

---

## Quick 5-Step Beginner Setup Checklist

1. **Open the app** and confirm the top-right dot is green (**Daemon Live**).
2. **Add your home/office Wi-Fi** under **Trusted SSIDs** and click **Add**.
3. **Keep `Auto-Context: ON`** in the Security State bar so protection shifts automatically.
4. **Add 1–2 personal apps or website title keywords** (like your password manager, wallet, or `Bank`) in the **Sensitive App Watchlist**.
5. **Leave Bluetooth Guard checked** and only click **Allow Pairing (60s)** when pairing a new headset or mouse.
