use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use noisy_crap_core::{BluetoothGuard, PlatformError, PlatformResult};
use noisy_crap_ipc::{
    BluetoothCapabilities, BluetoothConfig, BluetoothRadioState, BluetoothStatus,
};
use tracing::{debug, info};

/// Minimum link key entropy required to defeat KNOB downgrade attacks (16 bytes = 128-bit).
pub const MIN_KNOB_SAFE_KEY_BYTES: u8 = 16;

/// Encode a raw HCI H4 `HCI_Write_Scan_Enable` (`OGF=0x03`, `OCF=0x001A` -> `0x0C1A`) packet.
///
/// `scan_enable`:
/// - `0x00`: Inquiry scan OFF, Page scan OFF (cloaked non-discoverable & non-connectable)
/// - `0x02`: Page scan ON (connectable only)
/// - `0x03`: Inquiry + Page scan ON (temporary pairing window open)
pub fn hci_write_scan_enable_cmd(scan_enable: u8) -> [u8; 5] {
    let opcode: u16 = 0x0C1A;
    let le = opcode.to_le_bytes();
    [0x01, le[0], le[1], 0x01, scan_enable]
}

/// Reject weak negotiated link keys (< 16 bytes / 128 bits) to prevent KNOB downgrade attacks.
pub fn validate_link_key_entropy_bytes(
    key_size_bytes: u8,
    enforce_le_sc: bool,
) -> PlatformResult<()> {
    if enforce_le_sc && key_size_bytes < MIN_KNOB_SAFE_KEY_BYTES {
        return Err(PlatformError::DriverRejected(format!(
            "blocked KNOB low-entropy Bluetooth link key ({key_size_bytes} bytes < {MIN_KNOB_SAFE_KEY_BYTES} bytes required)"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BluezAdapterSnapshot {
    pub radio_present: bool,
    pub powered: bool,
    pub discoverable: bool,
    pub pairable: bool,
    pub active_connections: u32,
}

/// Parse `bluetoothctl show` and `bluetoothctl devices Connected` text into adapter telemetry.
pub fn parse_bluez_controller_state(
    show_output: &str,
    connected_devices_output: &str,
) -> BluezAdapterSnapshot {
    let mut snap = BluezAdapterSnapshot::default();
    for line in show_output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Controller ") {
            snap.radio_present = true;
        } else if let Some(val) = trimmed.strip_prefix("Powered:") {
            snap.powered = val.trim().eq_ignore_ascii_case("yes");
        } else if let Some(val) = trimmed.strip_prefix("Discoverable:") {
            snap.discoverable = val.trim().eq_ignore_ascii_case("yes");
        } else if let Some(val) = trimmed.strip_prefix("Pairable:") {
            snap.pairable = val.trim().eq_ignore_ascii_case("yes");
        }
    }

    snap.active_connections = connected_devices_output
        .lines()
        .filter(|l| l.trim_start().starts_with("Device "))
        .count() as u32;
    snap
}

#[derive(Debug)]
struct State {
    config: BluetoothConfig,
    asleep: bool,
    pairing_expires_at: Option<Instant>,
    pairing_gen: u64,
    last_activity: Instant,
    hardware_mutations_enabled: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            config: BluetoothConfig::default(),
            asleep: false,
            pairing_expires_at: None,
            pairing_gen: 0,
            last_activity: Instant::now(),
            hardware_mutations_enabled: true,
        }
    }
}

/// Linux Release 2 Bluetooth Guard using BlueZ D-Bus (`org.bluez.Adapter1`), raw HCI
/// `AF_BLUETOOTH` scan-enable gating, `btmgmt sc only` LE Secure Connections enforcement,
/// and idle adapter power-off (`Powered=false` / `rfkill`).
pub struct LinuxBluetoothGuard {
    state: Arc<Mutex<State>>,
    hw_lock: Arc<tokio::sync::Mutex<()>>,
}

impl LinuxBluetoothGuard {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            hw_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Construct a guard safe for automated tests (skips live D-Bus / HCI / rfkill mutations).
    pub fn new_test_safe() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                hardware_mutations_enabled: false,
                ..State::default()
            })),
            hw_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

impl Default for LinuxBluetoothGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl BluetoothGuard for LinuxBluetoothGuard {
    async fn apply_policy(&self, config: BluetoothConfig) -> PlatformResult<()> {
        let _hw_guard = self.hw_lock.lock().await;
        let (should_cloak, enforce_le, hardware_mutations) = {
            let mut guard = self.state.lock().unwrap();
            debug!(?config, "LinuxBluetoothGuard::apply_policy");
            let pairing_open = guard
                .pairing_expires_at
                .is_some_and(|exp| exp > Instant::now());
            guard.config = config.clone();
            (
                config.auto_cloak && !pairing_open && !guard.asleep,
                config.enforce_le_secure_connections,
                guard.hardware_mutations_enabled,
            )
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                if should_cloak {
                    live::set_bluez_discoverable_pairable(false, false);
                    let _ = live::send_hci_scan_enable(0x00);
                }
                live::enforce_le_secure_connections_knob(enforce_le);
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("BT policy join error: {e}")))?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (should_cloak, enforce_le, hardware_mutations);

        Ok(())
    }

    async fn allow_temporary_pairing(&self, duration_secs: u64) -> PlatformResult<()> {
        let clamped = duration_secs.clamp(5, 600);
        let hardware_mutations = self.state.lock().unwrap().hardware_mutations_enabled;
        let _hw_guard = self.hw_lock.lock().await;

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                live::set_bluez_radio_power(true)?;
                live::set_bluez_discoverable_pairable(true, true);
                let _ = live::send_hci_scan_enable(0x03);
                Ok::<(), PlatformError>(())
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("BT pairing join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = hardware_mutations;

        let expires_at = Instant::now() + Duration::from_secs(clamped);
        let my_gen = {
            let mut guard = self.state.lock().unwrap();
            debug!(duration_secs = clamped, "LinuxBluetoothGuard::allow_temporary_pairing");
            guard.asleep = false;
            guard.pairing_gen = guard.pairing_gen.wrapping_add(1);
            guard.pairing_expires_at = Some(expires_at);
            guard.last_activity = Instant::now();
            guard.pairing_gen
        };

        let state_bg = Arc::clone(&self.state);
        let hw_bg = Arc::clone(&self.hw_lock);
        tokio::spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(expires_at)).await;
            let _hw_guard = hw_bg.lock().await;
            let (recloak, hw) = {
                let mut guard = state_bg.lock().unwrap();
                if guard.pairing_gen != my_gen {
                    (false, false)
                } else {
                    guard.pairing_expires_at = None;
                    (
                        guard.config.auto_cloak && !guard.asleep,
                        guard.hardware_mutations_enabled,
                    )
                }
            };
            #[cfg(target_os = "linux")]
            if recloak && hw {
                let _ = tokio::task::spawn_blocking(|| {
                    live::set_bluez_discoverable_pairable(false, false);
                    let _ = live::send_hci_scan_enable(0x00);
                })
                .await;
                info!("temporary Linux Bluetooth pairing window expired; adapter re-cloaked");
            }
            #[cfg(not(target_os = "linux"))]
            let _ = (recloak, hw);
        });

        info!(duration_secs = clamped, "opened temporary Linux Bluetooth pairing window");
        Ok(())
    }

    async fn set_radio_sleep(&self, asleep: bool) -> PlatformResult<()> {
        let _hw_guard = self.hw_lock.lock().await;
        let (hardware_mutations, recloak_on_wake) = {
            let guard = self.state.lock().unwrap();
            debug!(asleep, "LinuxBluetoothGuard::set_radio_sleep");
            (
                guard.hardware_mutations_enabled,
                !asleep && guard.config.auto_cloak,
            )
        };

        #[cfg(target_os = "linux")]
        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                live::set_bluez_radio_power(!asleep)?;
                if recloak_on_wake {
                    live::set_bluez_discoverable_pairable(false, false);
                    let _ = live::send_hci_scan_enable(0x00);
                }
                Ok::<(), PlatformError>(())
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("BT sleep join error: {e}")))??;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (hardware_mutations, recloak_on_wake);

        let mut guard = self.state.lock().unwrap();
        guard.asleep = asleep;
        if asleep {
            guard.pairing_gen = guard.pairing_gen.wrapping_add(1);
            guard.pairing_expires_at = None;
        } else {
            guard.last_activity = Instant::now();
        }
        Ok(())
    }

    async fn status(&self) -> PlatformResult<BluetoothStatus> {
        #[cfg(target_os = "linux")]
        let hw = tokio::task::spawn_blocking(live::query_bluez_hardware_snapshot)
            .await
            .unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let hw = BluezAdapterSnapshot::default();

        let mut guard = self.state.lock().unwrap();
        let now = Instant::now();
        let pairing_remaining = guard
            .pairing_expires_at
            .filter(|&exp| exp > now)
            .map(|exp| exp.saturating_duration_since(now).as_secs().max(1));

        if hw.active_connections > 0 || pairing_remaining.is_some() {
            guard.last_activity = now;
        }

        if hw.radio_present && guard.hardware_mutations_enabled {
            guard.asleep = !hw.powered;
        }
        let is_asleep = guard.asleep;
        let radio_state = if !hw.radio_present && guard.hardware_mutations_enabled {
            BluetoothRadioState::Unavailable
        } else if is_asleep {
            BluetoothRadioState::OffOrAsleep
        } else if pairing_remaining.is_some() {
            BluetoothRadioState::PairingWindowOpen
        } else {
            BluetoothRadioState::CloakedNonDiscoverable
        };

        let pairing_open = pairing_remaining.is_some();
        let discoverable = if hw.radio_present && guard.hardware_mutations_enabled {
            hw.discoverable
        } else {
            pairing_open || !guard.config.auto_cloak
        };
        let connectable = if hw.radio_present && guard.hardware_mutations_enabled {
            hw.pairable
        } else {
            pairing_open || !guard.config.auto_cloak
        };

        Ok(BluetoothStatus {
            radio_state,
            discoverable,
            connectable,
            le_secure_connections_enforced: guard.config.enforce_le_secure_connections,
            active_connections: hw.active_connections,
            idle_seconds: now.saturating_duration_since(guard.last_activity).as_secs(),
            pairing_window_remaining_secs: pairing_remaining,
        })
    }

    fn capabilities(&self) -> BluetoothCapabilities {
        BluetoothCapabilities {
            cloak_supported: true,
            radio_sleep_supported: true,
            le_secure_connections_enforcement: true,
            backend_name: "linux-bluez-hci".to_string(),
        }
    }
}

#[cfg(target_os = "linux")]
mod live {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::process::Command;
    use std::time::Duration;

    use noisy_crap_core::{PlatformError, PlatformResult};
    use tracing::debug;

    use super::{hci_write_scan_enable_cmd, parse_bluez_controller_state, BluezAdapterSnapshot};

    const AF_BLUETOOTH: i32 = 31;
    const BTPROTO_HCI: i32 = 1;
    const HCI_CHANNEL_RAW: u16 = 0;

    #[repr(C)]
    struct SockAddrHci {
        hci_family: u16,
        hci_dev: u16,
        hci_channel: u16,
    }

    fn find_primary_hci() -> (u16, String) {
        if let Ok(entries) = std::fs::read_dir("/sys/class/bluetooth") {
            let mut devs: Vec<(u16, String)> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    let idx = name.strip_prefix("hci")?.parse::<u16>().ok()?;
                    Some((idx, name))
                })
                .collect();
            devs.sort_by_key(|(idx, _)| *idx);
            if let Some(first) = devs.into_iter().next() {
                return first;
            }
        }
        (0, "hci0".to_string())
    }

    pub fn send_hci_scan_enable(scan_enable: u8) -> Result<(), String> {
        let (hci_idx, hci_name) = find_primary_hci();
        let pkt = hci_write_scan_enable_cmd(scan_enable);
        unsafe {
            let fd = libc::socket(AF_BLUETOOTH, libc::SOCK_RAW, BTPROTO_HCI);
            if fd < 0 {
                return Err(format!("HCI socket failed: errno {}", *libc::__errno_location()));
            }
            let mut addr: SockAddrHci = zeroed();
            addr.hci_family = AF_BLUETOOTH as u16;
            addr.hci_dev = hci_idx;
            addr.hci_channel = HCI_CHANNEL_RAW;

            if libc::bind(
                fd,
                &addr as *const SockAddrHci as *const libc::sockaddr,
                size_of::<SockAddrHci>() as libc::socklen_t,
            ) < 0
            {
                let err = *libc::__errno_location();
                libc::close(fd);
                return Err(format!("HCI bind({hci_name}) failed: errno {err}"));
            }

            let written = libc::write(fd, pkt.as_ptr() as *const c_void, pkt.len());
            let err = *libc::__errno_location();
            libc::close(fd);
            if written < 0 {
                return Err(format!("HCI write_scan_enable failed: errno {err}"));
            }
        }
        Ok(())
    }

    pub fn set_bluez_discoverable_pairable(discoverable: bool, pairable: bool) {
        let (_, hci_name) = find_primary_hci();
        let obj_path = format!("/org/bluez/{hci_name}");
        let d_val = if discoverable { "true" } else { "false" };
        let p_val = if pairable { "true" } else { "false" };
        let _ = Command::new("busctl")
            .args([
                "set-property",
                "org.bluez",
                &obj_path,
                "org.bluez.Adapter1",
                "Discoverable",
                "b",
                d_val,
            ])
            .output();
        let _ = Command::new("busctl")
            .args([
                "set-property",
                "org.bluez",
                &obj_path,
                "org.bluez.Adapter1",
                "Pairable",
                "b",
                p_val,
            ])
            .output();
    }

    pub fn set_bluez_radio_power(powered: bool) -> PlatformResult<()> {
        let (_, hci_name) = find_primary_hci();
        let obj_path = format!("/org/bluez/{hci_name}");
        let p_val = if powered { "true" } else { "false" };
        let dbus_res = Command::new("busctl")
            .args([
                "set-property",
                "org.bluez",
                &obj_path,
                "org.bluez.Adapter1",
                "Powered",
                "b",
                p_val,
            ])
            .output();
        if matches!(dbus_res, Ok(ref o) if o.status.success()) {
            return Ok(());
        }

        let rfkill_arg = if powered { "unblock" } else { "block" };
        let rf_res = Command::new("rfkill")
            .args([rfkill_arg, "bluetooth"])
            .output();
        match rf_res {
            Ok(o) if o.status.success() => {
                if powered {
                    std::thread::sleep(Duration::from_millis(120));
                    let _ = Command::new("busctl")
                        .args([
                            "set-property",
                            "org.bluez",
                            &obj_path,
                            "org.bluez.Adapter1",
                            "Powered",
                            "b",
                            "true",
                        ])
                        .output();
                }
                Ok(())
            }
            Ok(o) => Err(PlatformError::PermissionDenied(format!(
                "Bluetooth radio power toggle failed (D-Bus & rfkill): {}",
                String::from_utf8_lossy(&o.stderr)
            ))),
            Err(err) => Err(PlatformError::DriverRejected(format!(
                "failed to invoke busctl/rfkill for Bluetooth power: {err}"
            ))),
        }
    }

    pub fn enforce_le_secure_connections_knob(enforce: bool) {
        let (hci_idx, hci_name) = find_primary_hci();
        let idx_str = hci_idx.to_string();
        let debugfs_path = format!("/sys/kernel/debug/bluetooth/{hci_name}/min_key_size");
        if enforce {
            // SSP must be enabled before `sc only` is accepted by BlueZ mgmt
            let _ = Command::new("btmgmt").args(["--index", &idx_str, "ssp", "on"]).output();
            let out = Command::new("btmgmt").args(["--index", &idx_str, "sc", "only"]).output();
            let _ = std::fs::write(&debugfs_path, "16\n");
            debug!(?out, %hci_name, "enforced Linux BlueZ LE Secure Connections / KNOB protection");
        } else {
            let out = Command::new("btmgmt").args(["--index", &idx_str, "sc", "on"]).output();
            let _ = std::fs::write(&debugfs_path, "7\n");
            debug!(?out, %hci_name, "relaxed Linux BlueZ LE Secure Connections policy");
        }
    }

    pub fn query_bluez_hardware_snapshot() -> BluezAdapterSnapshot {
        let show = Command::new("bluetoothctl")
            .arg("show")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        let connected = Command::new("bluetoothctl")
            .args(["devices", "Connected"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        parse_bluez_controller_state(&show, &connected)
    }
}
