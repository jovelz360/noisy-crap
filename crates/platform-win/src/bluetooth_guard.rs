use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use noisy_crap_core::{BluetoothGuard, PlatformError, PlatformResult};
use noisy_crap_ipc::{
    BluetoothCapabilities, BluetoothConfig, BluetoothRadioState, BluetoothStatus,
};
use tracing::{debug, info, warn};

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

/// Windows Release 1 Bluetooth Guard using Win32 Bluetooth APIs, WinRT Radio control,
/// and `BTHPORT` registry KNOB key-entropy hardening.
pub struct WinBluetoothGuard {
    state: Arc<Mutex<State>>,
    hw_lock: Arc<tokio::sync::Mutex<()>>,
}

impl WinBluetoothGuard {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            hw_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Construct a guard safe for automated tests (allows live read-only radio/device
    /// enumeration, while skipping host radio power-off and HKLM registry writes).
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

impl Default for WinBluetoothGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Default)]
pub struct BtHardwareSnapshot {
    pub radio_present: bool,
    pub radio_on: bool,
    pub discoverable: bool,
    pub connectable: bool,
    pub active_connections: u32,
}

#[async_trait]
impl BluetoothGuard for WinBluetoothGuard {
    async fn apply_policy(&self, config: BluetoothConfig) -> PlatformResult<()> {
        let _hw_guard = self.hw_lock.lock().await;
        let (should_cloak, enforce_le, hardware_mutations) = {
            let mut guard = self.state.lock().unwrap();
            debug!(?config, "WinBluetoothGuard::apply_policy");
            let pairing_active = guard
                .pairing_expires_at
                .is_some_and(|exp| exp > Instant::now());
            guard.config = config.clone();
            (
                config.auto_cloak && !pairing_active && !guard.asleep,
                config.enforce_le_secure_connections,
                guard.hardware_mutations_enabled,
            )
        };

        if hardware_mutations {
            let _ = tokio::task::spawn_blocking(move || {
                if should_cloak {
                    set_bt_discoverable_connectable(false, false);
                }
                apply_bt_knob_registry_policy(enforce_le);
            })
            .await;
        }
        Ok(())
    }

    async fn allow_temporary_pairing(&self, duration_secs: u64) -> PlatformResult<()> {
        let clamped = duration_secs.clamp(5, 600);
        let hardware_mutations = self.state.lock().unwrap().hardware_mutations_enabled;
        let _hw_guard = self.hw_lock.lock().await;

        if hardware_mutations {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = set_bt_radio_power(true);
                set_bt_discoverable_connectable(true, true);
            })
            .await;
        }

        let expires_at = Instant::now() + Duration::from_secs(clamped);
        let my_gen = {
            let mut guard = self.state.lock().unwrap();
            debug!(duration_secs = clamped, "WinBluetoothGuard::allow_temporary_pairing");
            guard.asleep = false;
            guard.pairing_gen = guard.pairing_gen.wrapping_add(1);
            guard.pairing_expires_at = Some(expires_at);
            guard.last_activity = Instant::now();
            guard.pairing_gen
        };

        // Automatically re-cloak when the pairing window expires (serialized & generation-guarded).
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
            if recloak && hw {
                let _ = tokio::task::spawn_blocking(|| {
                    set_bt_discoverable_connectable(false, false);
                })
                .await;
                info!("temporary Bluetooth pairing window expired; radio re-cloaked");
            }
        });

        Ok(())
    }

    async fn set_radio_sleep(&self, asleep: bool) -> PlatformResult<()> {
        let _hw_guard = self.hw_lock.lock().await;
        let (hardware_mutations, recloak_on_wake) = {
            let guard = self.state.lock().unwrap();
            debug!(asleep, "WinBluetoothGuard::set_radio_sleep");
            (
                guard.hardware_mutations_enabled,
                !asleep && guard.config.auto_cloak,
            )
        };

        if hardware_mutations {
            tokio::task::spawn_blocking(move || {
                set_bt_radio_power(!asleep)?;
                if recloak_on_wake {
                    set_bt_discoverable_connectable(false, false);
                }
                Ok::<(), PlatformError>(())
            })
            .await
            .map_err(|e| PlatformError::Internal(format!("BT radio sleep join error: {e}")))??;
        }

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
        let hw = tokio::task::spawn_blocking(query_bt_hardware_snapshot)
            .await
            .unwrap_or_default();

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
            guard.asleep = !hw.radio_on;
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
            hw.connectable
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
            backend_name: "windows-winrt-bth".to_string(),
        }
    }
}

#[cfg(target_os = "windows")]
struct OwnedHandle(windows::Win32::Foundation::HANDLE);

#[cfg(target_os = "windows")]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        if !self.0.is_invalid() {
            // SAFETY: Handle was returned by Bluetooth radio enumeration.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn enumerate_bt_radios() -> Vec<OwnedHandle> {
    use std::mem::size_of;
    use windows::Win32::Devices::Bluetooth::{
        BluetoothFindFirstRadio, BluetoothFindNextRadio, BluetoothFindRadioClose,
        BLUETOOTH_FIND_RADIO_PARAMS,
    };
    use windows::Win32::Foundation::HANDLE;

    let mut radios = Vec::new();
    let params = BLUETOOTH_FIND_RADIO_PARAMS {
        dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32,
    };
    let mut radio_handle = HANDLE::default();

    // SAFETY: `params` has exact `dwSize`; `find_handle` and each radio `HANDLE` are closed on drop.
    unsafe {
        let Ok(find_handle) = BluetoothFindFirstRadio(&params, &mut radio_handle) else {
            return radios;
        };
        if !radio_handle.is_invalid() {
            radios.push(OwnedHandle(radio_handle));
        }
        loop {
            let mut next_handle = HANDLE::default();
            if BluetoothFindNextRadio(find_handle, &mut next_handle).is_err() {
                break;
            }
            if !next_handle.is_invalid() {
                radios.push(OwnedHandle(next_handle));
            }
        }
        let _ = BluetoothFindRadioClose(find_handle);
    }
    radios
}

#[cfg(target_os = "windows")]
fn count_connected_bt_devices() -> u32 {
    use std::mem::size_of;
    use windows::Win32::Devices::Bluetooth::{
        BluetoothFindDeviceClose, BluetoothFindFirstDevice, BluetoothFindNextDevice,
        BLUETOOTH_DEVICE_INFO, BLUETOOTH_DEVICE_SEARCH_PARAMS,
    };
    use windows::Win32::Foundation::HANDLE;

    let search = BLUETOOTH_DEVICE_SEARCH_PARAMS {
        dwSize: size_of::<BLUETOOTH_DEVICE_SEARCH_PARAMS>() as u32,
        fReturnAuthenticated: false.into(),
        fReturnRemembered: true.into(),
        fReturnUnknown: false.into(),
        fReturnConnected: true.into(),
        fIssueInquiry: false.into(),
        cTimeoutMultiplier: 0,
        hRadio: HANDLE::default(),
    };
    let mut info = BLUETOOTH_DEVICE_INFO {
        dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32,
        ..Default::default()
    };

    let mut connected: u32 = 0;
    // SAFETY: Struct `dwSize` fields match Win32 ABI; `find_handle` is closed before return.
    unsafe {
        let Ok(find_handle) = BluetoothFindFirstDevice(&search, &mut info) else {
            return 0;
        };
        loop {
            if info.fConnected.as_bool() {
                connected += 1;
            }
            info = BLUETOOTH_DEVICE_INFO {
                dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32,
                ..Default::default()
            };
            if BluetoothFindNextDevice(find_handle, &mut info).is_err() {
                break;
            }
        }
        let _ = BluetoothFindDeviceClose(find_handle);
    }
    connected
}

#[cfg(target_os = "windows")]
pub fn query_bt_hardware_snapshot() -> BtHardwareSnapshot {
    use windows::Devices::Radios::{Radio, RadioKind, RadioState};
    use windows::Win32::Devices::Bluetooth::{BluetoothIsConnectable, BluetoothIsDiscoverable};

    let radios = enumerate_bt_radios();
    let mut discoverable = false;
    let mut connectable = false;
    for r in &radios {
        // SAFETY: `r.0` is an open Bluetooth radio handle.
        unsafe {
            discoverable |= BluetoothIsDiscoverable(Some(r.0)).as_bool();
            connectable |= BluetoothIsConnectable(Some(r.0)).as_bool();
        }
    }

    let mut winrt_present = false;
    let mut winrt_on = false;
    if let Ok(op) = Radio::GetRadiosAsync() {
        if let Ok(list) = op.join() {
            for radio in list {
                if radio.Kind() == Ok(RadioKind::Bluetooth) {
                    winrt_present = true;
                    if radio.State() == Ok(RadioState::On) {
                        winrt_on = true;
                    }
                }
            }
        }
    }

    let radio_present = !radios.is_empty() || winrt_present;
    let radio_on = if winrt_present { winrt_on } else { !radios.is_empty() };
    let active_connections = if radio_on {
        count_connected_bt_devices()
    } else {
        0
    };

    BtHardwareSnapshot {
        radio_present,
        radio_on,
        discoverable,
        connectable,
        active_connections,
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_bt_hardware_snapshot() -> BtHardwareSnapshot {
    BtHardwareSnapshot::default()
}

#[cfg(target_os = "windows")]
fn set_bt_discoverable_connectable(discoverable: bool, connectable: bool) {
    use windows::Win32::Devices::Bluetooth::{
        BluetoothEnableDiscovery, BluetoothEnableIncomingConnections,
    };

    let radios = enumerate_bt_radios();
    for r in &radios {
        // SAFETY: `r.0` is a valid Bluetooth radio handle.
        // Win32 requires connectable=TRUE before discoverable=TRUE, and discoverable=FALSE before connectable=FALSE.
        unsafe {
            if connectable {
                if !BluetoothEnableIncomingConnections(Some(r.0), true).as_bool() {
                    warn!("BluetoothEnableIncomingConnections(true) returned FALSE");
                }
                if discoverable && !BluetoothEnableDiscovery(Some(r.0), true).as_bool() {
                    warn!("BluetoothEnableDiscovery(true) returned FALSE");
                }
            } else {
                if !BluetoothEnableDiscovery(Some(r.0), false).as_bool() {
                    warn!("BluetoothEnableDiscovery(false) returned FALSE");
                }
                if !BluetoothEnableIncomingConnections(Some(r.0), false).as_bool() {
                    warn!("BluetoothEnableIncomingConnections(false) returned FALSE");
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn set_bt_discoverable_connectable(_discoverable: bool, _connectable: bool) {}

#[cfg(target_os = "windows")]
fn set_bt_radio_power(on: bool) -> PlatformResult<()> {
    use windows::Devices::Radios::{Radio, RadioAccessStatus, RadioKind, RadioState};

    let op = Radio::GetRadiosAsync()
        .map_err(|e| PlatformError::DriverRejected(format!("Radio::GetRadiosAsync failed: {e}")))?;
    let list = op
        .join()
        .map_err(|e| PlatformError::DriverRejected(format!("GetRadiosAsync join failed: {e}")))?;

    let target_state = if on { RadioState::On } else { RadioState::Off };
    let mut found = false;
    for radio in list {
        if radio.Kind() == Ok(RadioKind::Bluetooth) {
            found = true;
            let set_op = radio.SetStateAsync(target_state).map_err(|e| {
                PlatformError::DriverRejected(format!("Radio::SetStateAsync failed: {e}"))
            })?;
            let status = set_op.join().map_err(|e| {
                PlatformError::DriverRejected(format!("SetStateAsync join failed: {e}"))
            })?;
            if status == RadioAccessStatus::DeniedByUser
                || status == RadioAccessStatus::DeniedBySystem
            {
                return Err(PlatformError::PermissionDenied(format!(
                    "Windows denied Bluetooth radio state change ({status:?})"
                )));
            }
        }
    }

    if !found {
        debug!("no Bluetooth radio reported by WinRT Radio::GetRadiosAsync");
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn set_bt_radio_power(_on: bool) -> PlatformResult<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn apply_bt_knob_registry_policy(enforce: bool) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let path_w = to_wide(r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters");
    let mut hkey = HKEY::default();
    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path_w.as_ptr()),
            Some(0),
            KEY_WRITE,
            &mut hkey,
        )
    };
    if open_res != ERROR_SUCCESS {
        warn!(
            ?open_res,
            "insufficient privilege to write BTHPORT KNOB/LE Secure Connections registry policy"
        );
        return;
    }

    let min_key_bits: u32 = if enforce { 16 } else { 7 }; // 16 octets = 128-bit floor
    let le_sc_only: u32 = if enforce { 1 } else { 0 };

    for (name, val) in [
        ("EnableMinimumEncryptionKeySize", le_sc_only),
        ("MinimumEncryptionKeySize", min_key_bits),
        ("LESecureConnectionsOnly", le_sc_only),
    ] {
        let name_w = to_wide(name);
        let res = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                Some(0),
                REG_DWORD,
                Some(&val.to_le_bytes()),
            )
        };
        if res != ERROR_SUCCESS {
            warn!(?res, name, "RegSetValueExW failed for BTHPORT parameter");
        }
    }

    unsafe {
        let _ = RegCloseKey(hkey);
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_bt_knob_registry_policy(_enforce: bool) {}
