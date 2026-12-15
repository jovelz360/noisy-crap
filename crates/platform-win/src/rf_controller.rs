use std::sync::Mutex;

use async_trait::async_trait;
use noisy_crap_core::{PlatformError, PlatformResult, RfController};
use noisy_crap_ipc::{
    PowerStep, RfCapabilities, TxPowerGranularity, TxPowerState, TxPowerTarget, WifiBand,
    WifiBandPreference, WifiEncryption, WifiMetrics,
};
use tracing::{debug, warn};

#[derive(Debug, Default)]
struct PrevCounters {
    tx: u64,
    fail: u64,
    retry: u64,
    initialized: bool,
}

#[derive(Debug)]
struct State {
    metrics: WifiMetrics,
    prev_counters: PrevCounters,
    hardware_mutations_enabled: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            metrics: WifiMetrics {
                interface_name: "Wi-Fi".to_string(),
                ..WifiMetrics::default()
            },
            prev_counters: PrevCounters::default(),
            hardware_mutations_enabled: true,
        }
    }
}

/// Windows Release 1 RF Controller backed by `wlanapi.dll` + NDIS/WlanSvc Registry profiles.
#[derive(Debug, Default)]
pub struct WinRfController {
    state: Mutex<State>,
}

impl WinRfController {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a controller safe for automated tests (runs live read-only `wlanapi.dll`
    /// polling, while skipping destructive registry/adapter writes).
    pub fn new_test_safe() -> Self {
        Self {
            state: Mutex::new(State {
                hardware_mutations_enabled: false,
                ..State::default()
            }),
        }
    }
}

pub fn power_step_to_ndis_level(step: PowerStep) -> (&'static str, u8) {
    match step {
        PowerStep::Lowest => ("1", 15),
        PowerStep::MediumLow => ("2", 35),
        PowerStep::Medium => ("3", 55),
        PowerStep::MediumHigh => ("4", 75),
        PowerStep::Highest => ("5", 100),
    }
}

pub fn band_pref_to_ndis_preferred_band(pref: WifiBandPreference) -> &'static str {
    match pref {
        WifiBandPreference::DualBand => "1",
        WifiBandPreference::Band2_4GhzOnly => "2",
        WifiBandPreference::Band5GhzOnly => "3",
    }
}

pub fn channel_to_wifi_band(channel: u32) -> WifiBand {
    match channel {
        1..=14 => WifiBand::Band2_4Ghz,
        32..=177 => WifiBand::Band5Ghz,
        178..=233 => WifiBand::Band6Ghz,
        _ => WifiBand::Unknown,
    }
}

pub fn signal_quality_to_rssi_dbm(quality: u32) -> i32 {
    let q = quality.min(100) as i32;
    (q / 2) - 100
}

pub fn map_auth_cipher_to_encryption(auth: i32, cipher: i32) -> WifiEncryption {
    // DOT11_AUTH_ALGORITHM constants from windot11.h:
    // 1 = Open, 2 = SharedKey, 3 = WPA, 4 = WPA_PSK, 5 = WPA_NONE,
    // 6 = RSNA (WPA2), 7 = RSNA_PSK (WPA2-PSK), 8 = WPA3_ENT_192,
    // 9 = WPA3_SAE, 10 = OWE, 11 = WPA3_ENT
    // DOT11_CIPHER_ALGORITHM constants:
    // 0 = NONE, 1 = WEP40, 2 = TKIP, 4 = CCMP (AES), 5 = WEP104, 8 = GCMP, 9 = GCMP_256
    match (auth, cipher) {
        (8 | 9 | 10 | 11, _) | (_, 8 | 9) => WifiEncryption::Wpa3,
        (_, 1 | 5) => WifiEncryption::Wep,
        (_, 2) => WifiEncryption::WpaTkip,
        (6 | 7, 4) | (3 | 4, 4) => WifiEncryption::Wpa2Aes,
        (1, 0) | (_, 0) => WifiEncryption::Open,
        (6 | 7, _) => WifiEncryption::Wpa2Aes,
        _ => WifiEncryption::Unknown,
    }
}

pub fn compute_packet_loss_percent(
    prev_tx: u64,
    prev_fail: u64,
    curr_tx: u64,
    curr_fail: u64,
) -> f32 {
    let delta_tx = curr_tx.saturating_sub(prev_tx);
    let delta_fail = curr_fail.saturating_sub(prev_fail);
    let total = delta_tx.saturating_add(delta_fail);
    if total == 0 {
        0.0
    } else {
        ((delta_fail as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
}

#[cfg(target_os = "windows")]
pub fn format_guid_braced(guid: &windows::core::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7],
    )
}

#[async_trait]
impl RfController for WinRfController {
    async fn poll_metrics(&self) -> PlatformResult<WifiMetrics> {
        let live = tokio::task::spawn_blocking(query_live_wlan_snapshot)
            .await
            .map_err(|e| PlatformError::Internal(format!("WLAN poll join error: {e}")))?;

        let mut guard = self.state.lock().unwrap();
        if let Some(snap) = live {
            guard.metrics.interface_name = snap.interface_name;
            guard.metrics.connected = snap.connected;
            guard.metrics.ssid = snap.ssid;
            guard.metrics.bssid = snap.bssid;
            guard.metrics.rssi_dbm = snap.rssi_dbm;
            guard.metrics.link_quality_percent = snap.link_quality_percent;
            guard.metrics.active_band = snap.active_band;
            guard.metrics.encryption = snap.encryption;
            if let Some(bg_scan_enabled) = snap.bg_scan_enabled {
                guard.metrics.probe_suppression_active = !bg_scan_enabled;
            }
            if let (Some(tx), Some(fail)) = (snap.tx_frames, snap.failed_frames) {
                if guard.prev_counters.initialized && tx >= guard.prev_counters.tx {
                    guard.metrics.packet_loss_percent = compute_packet_loss_percent(
                        guard.prev_counters.tx,
                        guard.prev_counters.fail,
                        tx,
                        fail,
                    );
                    if let Some(retry) = snap.tx_retries {
                        guard.metrics.tx_retry_percent = compute_tx_retry_percent(
                            guard.prev_counters.tx,
                            guard.prev_counters.retry,
                            tx,
                            retry,
                        );
                    }
                }
                guard.prev_counters = PrevCounters {
                    tx,
                    fail,
                    retry: snap.tx_retries.unwrap_or(guard.prev_counters.retry),
                    initialized: true,
                };
            }
            if snap.tx_bitrate_mbps.is_some() {
                guard.metrics.tx_bitrate_mbps = snap.tx_bitrate_mbps;
            } else if !snap.connected {
                guard.metrics.tx_bitrate_mbps = None;
            }
        }
        Ok(guard.metrics.clone())
    }

    async fn set_band_preference(&self, pref: WifiBandPreference) -> PlatformResult<()> {
        let hardware_mutations = {
            let mut guard = self.state.lock().unwrap();
            debug!(?pref, "WinRfController::set_band_preference");
            guard.metrics.band_preference = pref;
            guard.hardware_mutations_enabled
        };

        if hardware_mutations {
            let level = band_pref_to_ndis_preferred_band(pref);
            let _ = tokio::task::spawn_blocking(move || apply_ndis_band_preference(level)).await;
        }
        Ok(())
    }

    async fn set_tx_power(&self, target: TxPowerTarget) -> PlatformResult<TxPowerState> {
        let step = match target {
            TxPowerTarget::Step(step) => step,
            TxPowerTarget::ExactDbm(_) => {
                return Err(PlatformError::UnsupportedCapability(
                    "Windows drivers support coarse PowerStep only; exact dBm is Release 2 Linux"
                        .to_string(),
                ));
            }
        };
        let (ndis_val, percent_estimate) = power_step_to_ndis_level(step);
        let next = TxPowerState {
            step,
            exact_dbm: None,
            percent_estimate,
        };

        let hardware_mutations = {
            let mut guard = self.state.lock().unwrap();
            debug!(?next, "WinRfController::set_tx_power");
            guard.metrics.tx_power = next.clone();
            guard.hardware_mutations_enabled
        };

        if hardware_mutations {
            let _ = tokio::task::spawn_blocking(move || apply_ndis_tx_power(ndis_val)).await;
        }
        Ok(next)
    }

    async fn set_probe_suppression(&self, enabled: bool) -> PlatformResult<()> {
        let hardware_mutations = {
            let mut guard = self.state.lock().unwrap();
            debug!(enabled, "WinRfController::set_probe_suppression");
            guard.metrics.probe_suppression_active = enabled;
            guard.hardware_mutations_enabled
        };

        if hardware_mutations {
            let _ = tokio::task::spawn_blocking(move || apply_wlan_probe_suppression(enabled)).await;
        }
        Ok(())
    }

    async fn set_mac_randomization(&self, enabled: bool) -> PlatformResult<()> {
        let hardware_mutations = {
            let mut guard = self.state.lock().unwrap();
            debug!(enabled, "WinRfController::set_mac_randomization");
            guard.metrics.mac_randomization_active = enabled;
            guard.hardware_mutations_enabled
        };

        if hardware_mutations {
            let _ = tokio::task::spawn_blocking(move || apply_wlan_mac_randomization(enabled)).await;
        }
        Ok(())
    }

    async fn set_rts_threshold(&self, threshold_bytes: Option<u32>) -> PlatformResult<()> {
        let hardware_mutations = {
            let mut guard = self.state.lock().unwrap();
            debug!(?threshold_bytes, "WinRfController::set_rts_threshold");
            guard.metrics.rts_cts_active = threshold_bytes.is_some();
            guard.hardware_mutations_enabled
        };

        if hardware_mutations {
            let _ = tokio::task::spawn_blocking(move || apply_ndis_rts_threshold(threshold_bytes))
                .await;
        }
        Ok(())
    }

    fn capabilities(&self) -> RfCapabilities {
        RfCapabilities {
            tx_power_granularity: TxPowerGranularity::CoarseSteps,
            min_dbm: None,
            max_dbm: None,
            band_locking_supported: true,
            probe_suppression_supported: true,
            mac_randomization_supported: true,
            backend_name: "windows-wlanapi-ndis".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LiveWlanSnapshot {
    pub interface_guid: Option<String>,
    pub interface_name: String,
    pub connected: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub link_quality_percent: Option<u8>,
    pub active_band: WifiBand,
    pub encryption: WifiEncryption,
    pub bg_scan_enabled: Option<bool>,
    pub tx_frames: Option<u64>,
    pub failed_frames: Option<u64>,
    pub tx_retries: Option<u64>,
    pub tx_bitrate_mbps: Option<f32>,
}

#[cfg(target_os = "windows")]
struct WlanClient {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(target_os = "windows")]
impl WlanClient {
    fn open() -> Option<Self> {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::NetworkManagement::WiFi::WlanOpenHandle;

        let mut negotiated: u32 = 0;
        let mut handle = HANDLE::default();
        // SAFETY: Output pointers are valid stack references; returns 0 on ERROR_SUCCESS.
        let status = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut handle) };
        if status == 0 && !handle.is_invalid() {
            Some(Self { handle })
        } else {
            None
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WlanClient {
    fn drop(&mut self) {
        use windows::Win32::NetworkManagement::WiFi::WlanCloseHandle;
        // SAFETY: `self.handle` was obtained from `WlanOpenHandle`.
        unsafe {
            let _ = WlanCloseHandle(self.handle, None);
        }
    }
}

#[cfg(target_os = "windows")]
struct WlanMem<T>(*mut T);

#[cfg(target_os = "windows")]
impl<T> Drop for WlanMem<T> {
    fn drop(&mut self) {
        use std::ffi::c_void;
        use windows::Win32::NetworkManagement::WiFi::WlanFreeMemory;
        if !self.0.is_null() {
            // SAFETY: Pointer was allocated by `wlanapi.dll`.
            unsafe {
                WlanFreeMemory(self.0 as *mut c_void);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn decode_utf16_z(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

#[cfg(target_os = "windows")]
pub fn query_live_wlan_snapshot() -> Option<LiveWlanSnapshot> {
    use std::ffi::c_void;
    use windows::core::BOOL;
    use windows::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, wlan_intf_opcode_background_scan_enabled,
        wlan_intf_opcode_channel_number, wlan_intf_opcode_current_connection,
        wlan_intf_opcode_rssi, wlan_intf_opcode_statistics, WlanEnumInterfaces,
        WlanQueryInterface, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
        WLAN_STATISTICS,
    };

    let client = WlanClient::open()?;
    let mut raw_list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: `client.handle` is valid; list pointer is freed via RAII `WlanMem`.
    let status = unsafe { WlanEnumInterfaces(client.handle, None, &mut raw_list) };
    if status != 0 || raw_list.is_null() {
        return None;
    }
    let _list_guard = WlanMem(raw_list);

    // SAFETY: `raw_list` is non-null and initialized by `WlanEnumInterfaces`.
    let interfaces = unsafe {
        let count = (*raw_list).dwNumberOfItems as usize;
        std::slice::from_raw_parts((*raw_list).InterfaceInfo.as_ptr(), count)
    };
    if interfaces.is_empty() {
        return None;
    }

    let iface = interfaces
        .iter()
        .find(|i| i.isState == wlan_interface_state_connected)
        .unwrap_or(&interfaces[0]);

    let guid = iface.InterfaceGuid;
    let interface_guid = Some(format_guid_braced(&guid));
    let interface_name = {
        let s = decode_utf16_z(&iface.strInterfaceDescription);
        if s.is_empty() {
            "Wi-Fi".to_string()
        } else {
            s
        }
    };

    let mut connected = iface.isState == wlan_interface_state_connected;
    let mut ssid = None;
    let mut bssid = None;
    let mut link_quality_percent = None;
    let mut encryption = WifiEncryption::Unknown;
    let mut tx_bitrate_mbps = None;

    unsafe {
        let mut size: u32 = 0;
        let mut data: *mut c_void = std::ptr::null_mut();
        let status = WlanQueryInterface(
            client.handle,
            &guid,
            wlan_intf_opcode_current_connection,
            None,
            &mut size,
            &mut data,
            None,
        );
        let _conn_mem = if status == 0 && !data.is_null() {
            Some(WlanMem(data))
        } else {
            None
        };
        let mut phy_index: usize = 0;
        if _conn_mem.is_some()
            && size as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>()
        {
            let conn = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
            connected = conn.isState == wlan_interface_state_connected;
            let assoc = &conn.wlanAssociationAttributes;
            phy_index = assoc.uDot11PhyIndex as usize;
            let raw_ssid_len = (assoc.dot11Ssid.uSSIDLength as usize).min(32);
            if raw_ssid_len > 0 {
                ssid = Some(
                    String::from_utf8_lossy(&assoc.dot11Ssid.ucSSID[..raw_ssid_len]).to_string(),
                );
            }
            let mac = assoc.dot11Bssid;
            if mac.iter().any(|&b| b != 0) {
                bssid = Some(format!(
                    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                ));
            }
            link_quality_percent = Some(assoc.wlanSignalQuality.min(100) as u8);
            if assoc.ulTxRate > 0 {
                tx_bitrate_mbps = Some(assoc.ulTxRate as f32 / 1000.0);
            }
            encryption = map_auth_cipher_to_encryption(
                conn.wlanSecurityAttributes.dot11AuthAlgorithm.0,
                conn.wlanSecurityAttributes.dot11CipherAlgorithm.0,
            );
        }

        let mut rssi_dbm = None;
        let mut rssi_size: u32 = 0;
        let mut rssi_ptr: *mut c_void = std::ptr::null_mut();
        let rssi_status = WlanQueryInterface(
            client.handle,
            &guid,
            wlan_intf_opcode_rssi,
            None,
            &mut rssi_size,
            &mut rssi_ptr,
            None,
        );
        let _rssi_mem = if rssi_status == 0 && !rssi_ptr.is_null() {
            Some(WlanMem(rssi_ptr))
        } else {
            None
        };
        if _rssi_mem.is_some() && rssi_size as usize >= std::mem::size_of::<i32>() {
            rssi_dbm = Some(*(rssi_ptr as *const i32));
        } else if let Some(q) = link_quality_percent {
            rssi_dbm = Some(signal_quality_to_rssi_dbm(u32::from(q)));
        }

        let mut active_band = WifiBand::Unknown;
        let mut ch_size: u32 = 0;
        let mut ch_ptr: *mut c_void = std::ptr::null_mut();
        let ch_status = WlanQueryInterface(
            client.handle,
            &guid,
            wlan_intf_opcode_channel_number,
            None,
            &mut ch_size,
            &mut ch_ptr,
            None,
        );
        let _ch_mem = if ch_status == 0 && !ch_ptr.is_null() {
            Some(WlanMem(ch_ptr))
        } else {
            None
        };
        if _ch_mem.is_some() && ch_size as usize >= std::mem::size_of::<u32>() {
            active_band = channel_to_wifi_band(*(ch_ptr as *const u32));
        }

        let mut bg_scan_enabled = None;
        let mut bg_size: u32 = 0;
        let mut bg_ptr: *mut c_void = std::ptr::null_mut();
        let bg_status = WlanQueryInterface(
            client.handle,
            &guid,
            wlan_intf_opcode_background_scan_enabled,
            None,
            &mut bg_size,
            &mut bg_ptr,
            None,
        );
        let _bg_mem = if bg_status == 0 && !bg_ptr.is_null() {
            Some(WlanMem(bg_ptr))
        } else {
            None
        };
        if _bg_mem.is_some() && bg_size as usize >= std::mem::size_of::<BOOL>() {
            bg_scan_enabled = Some((*(bg_ptr as *const BOOL)).as_bool());
        }

        let mut tx_frames = None;
        let mut failed_frames = None;
        let mut tx_retries = None;
        let mut stat_size: u32 = 0;
        let mut stat_ptr: *mut c_void = std::ptr::null_mut();
        let stat_status = WlanQueryInterface(
            client.handle,
            &guid,
            wlan_intf_opcode_statistics,
            None,
            &mut stat_size,
            &mut stat_ptr,
            None,
        );
        let _stat_mem = if stat_status == 0 && !stat_ptr.is_null() {
            Some(WlanMem(stat_ptr))
        } else {
            None
        };
        if _stat_mem.is_some() && stat_size as usize >= std::mem::size_of::<WLAN_STATISTICS>() {
            let stats = &*(stat_ptr as *const WLAN_STATISTICS);
            let num_phys = stats.dwNumberOfPhys as usize;
            if num_phys > 0 {
                let phy_offset = std::mem::offset_of!(WLAN_STATISTICS, PhyCounters);
                let phy_stride = std::mem::size_of::<
                    windows::Win32::NetworkManagement::WiFi::WLAN_PHY_FRAME_STATISTICS,
                >();
                let idx = if phy_index < num_phys { phy_index } else { 0 };
                let needed = phy_offset.saturating_add((idx + 1).saturating_mul(phy_stride));
                if stat_size as usize >= needed {
                    let phys = std::slice::from_raw_parts(stats.PhyCounters.as_ptr(), idx + 1);
                    let phy = &phys[idx];
                    tx_frames = Some(phy.ullTransmittedFrameCount);
                    failed_frames = Some(phy.ullFailedCount);
                    tx_retries = Some(phy.ullRetryCount.saturating_add(phy.ullMultipleRetryCount));
                }
            } else {
                tx_frames = Some(stats.MacUcastCounters.ullTransmittedFrameCount);
            }
        }

        Some(LiveWlanSnapshot {
            interface_guid,
            interface_name,
            connected,
            ssid,
            bssid,
            rssi_dbm,
            link_quality_percent,
            active_band,
            encryption,
            bg_scan_enabled,
            tx_frames,
            failed_frames,
            tx_retries,
            tx_bitrate_mbps,
        })
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_live_wlan_snapshot() -> Option<LiveWlanSnapshot> {
    None
}

#[cfg(target_os = "windows")]
fn active_wlan_guid() -> Option<windows::core::GUID> {
    use windows::Win32::NetworkManagement::WiFi::{
        wlan_interface_state_connected, WlanEnumInterfaces, WLAN_INTERFACE_INFO_LIST,
    };
    let client = WlanClient::open()?;
    let mut raw_list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: List freed on drop via `WlanMem`.
    if unsafe { WlanEnumInterfaces(client.handle, None, &mut raw_list) } != 0 || raw_list.is_null() {
        return None;
    }
    let _guard = WlanMem(raw_list);
    // SAFETY: `raw_list` is valid.
    let interfaces = unsafe {
        let count = (*raw_list).dwNumberOfItems as usize;
        std::slice::from_raw_parts((*raw_list).InterfaceInfo.as_ptr(), count)
    };
    interfaces
        .iter()
        .find(|i| i.isState == wlan_interface_state_connected)
        .or_else(|| interfaces.first())
        .map(|i| i.InterfaceGuid)
}

#[cfg(target_os = "windows")]
fn apply_wlan_probe_suppression(suppress: bool) {
    use std::ffi::c_void;
    use windows::core::BOOL;
    use windows::Win32::NetworkManagement::WiFi::{
        wlan_intf_opcode_background_scan_enabled, WlanSetInterface,
    };
    let Some(client) = WlanClient::open() else {
        return;
    };
    let Some(guid) = active_wlan_guid() else {
        return;
    };
    let bg_scan = BOOL::from(!suppress);
    // SAFETY: `bg_scan` is a valid `BOOL` passed by pointer with exact size.
    let status = unsafe {
        WlanSetInterface(
            client.handle,
            &guid,
            wlan_intf_opcode_background_scan_enabled,
            std::mem::size_of::<BOOL>() as u32,
            &bg_scan as *const BOOL as *const c_void,
            None,
        )
    };
    if status != 0 {
        warn!(status, suppress, "WlanSetInterface background scan update rejected (requires admin or driver support)");
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_wlan_probe_suppression(_suppress: bool) {}

#[cfg(target_os = "windows")]
fn find_ndis_adapter_subkey(guid_braced: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_SZ,
    };

    const CLASS_BASE: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let base_w = to_wide(CLASS_BASE);
    let mut base_key = HKEY::default();
    // SAFETY: Registry key handle closed before return.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(base_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut base_key,
        )
    } != ERROR_SUCCESS
    {
        return None;
    }

    let val_name = to_wide("NetCfgInstanceId");
    let mut found = None;
    let mut index: u32 = 0;

    loop {
        let mut name_buf = [0u16; 64];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: Buffers sized accurately for `RegEnumKeyExW`.
        let res = unsafe {
            RegEnumKeyExW(
                base_key,
                index,
                Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if res != ERROR_SUCCESS {
            break;
        }
        index += 1;
        let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let full_sub = format!("{CLASS_BASE}\\{sub_name}");
        let full_w = to_wide(&full_sub);
        let mut sub_key = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(full_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut sub_key,
            )
        } == ERROR_SUCCESS
        {
            let mut val_type = Default::default();
            let mut data_buf = [0u16; 128];
            let mut data_bytes = (data_buf.len() * 2) as u32;
            let q = unsafe {
                RegQueryValueExW(
                    sub_key,
                    PCWSTR(val_name.as_ptr()),
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr() as *mut u8),
                    Some(&mut data_bytes),
                )
            };
            unsafe {
                let _ = RegCloseKey(sub_key);
            }
            if q == ERROR_SUCCESS && val_type == REG_SZ {
                let cfg_id = decode_utf16_z(&data_buf[..(data_bytes as usize / 2)]);
                if cfg_id.eq_ignore_ascii_case(guid_braced) {
                    found = Some(full_sub);
                    break;
                }
            }
        }
    }

    unsafe {
        let _ = RegCloseKey(base_key);
    }
    found
}

#[cfg(target_os = "windows")]
fn write_reg_sz_if_param_exists(subkey: &str, candidates: &[&str], value: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE,
        REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let mut target_param = None;
    for &cand in candidates {
        let param_path = format!("{subkey}\\Ndi\\params\\{cand}");
        let param_w = to_wide(&param_path);
        let mut h = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(param_w.as_ptr()),
                Some(0),
                KEY_READ,
                &mut h,
            )
        } == ERROR_SUCCESS
        {
            unsafe {
                let _ = RegCloseKey(h);
            }
            target_param = Some(cand);
            break;
        }
    }
    let Some(param_name) = target_param else {
        debug!(?candidates, "adapter driver exposes none of the candidate NDIS registry params");
        return;
    };

    let sub_w = to_wide(subkey);
    let mut hkey = HKEY::default();
    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_WRITE,
            &mut hkey,
        )
    };
    if open_res != ERROR_SUCCESS {
        warn!(?open_res, param_name, "insufficient privilege to update NDIS registry parameter");
        return;
    }

    let name_w = to_wide(param_name);
    let val_w = to_wide(value);
    let byte_slice = unsafe {
        std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2)
    };
    let set_res = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            Some(0),
            REG_SZ,
            Some(byte_slice),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_res != ERROR_SUCCESS {
        warn!(?set_res, param_name, "RegSetValueExW failed on NDIS parameter");
    }
}

#[cfg(target_os = "windows")]
fn apply_ndis_tx_power(level_value: &str) {
    let Some(guid) = active_wlan_guid() else {
        return;
    };
    let guid_str = format_guid_braced(&guid);
    if let Some(subkey) = find_ndis_adapter_subkey(&guid_str) {
        write_reg_sz_if_param_exists(&subkey, &["TxPowerLevel", "TransmitPower"], level_value);
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_ndis_tx_power(_level_value: &str) {}

#[cfg(target_os = "windows")]
fn apply_ndis_band_preference(pref_value: &str) {
    let Some(guid) = active_wlan_guid() else {
        return;
    };
    let guid_str = format_guid_braced(&guid);
    if let Some(subkey) = find_ndis_adapter_subkey(&guid_str) {
        write_reg_sz_if_param_exists(&subkey, &["PreferredBand", "BandPreference"], pref_value);
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_ndis_band_preference(_pref_value: &str) {}

#[cfg(target_os = "windows")]
fn apply_wlan_mac_randomization(enabled: bool) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_BINARY,
    };

    let Some(guid) = active_wlan_guid() else {
        return;
    };
    let path = format!(
        r"SOFTWARE\Microsoft\WlanSvc\Interfaces\{}",
        format_guid_braced(&guid)
    );
    let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let val_name: Vec<u16> = "RandomMacState"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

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
        warn!(?open_res, "unable to open WlanSvc interface key for MAC randomization");
        return;
    }

    let val: u32 = if enabled { 1 } else { 0 };
    let set_res = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            Some(0),
            REG_BINARY,
            Some(&val.to_le_bytes()),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_res != ERROR_SUCCESS {
        warn!(?set_res, "failed to update RandomMacState in WlanSvc");
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_wlan_mac_randomization(_enabled: bool) {}

pub fn compute_tx_retry_percent(
    prev_tx: u64,
    prev_retry: u64,
    curr_tx: u64,
    curr_retry: u64,
) -> f32 {
    let delta_tx = curr_tx.saturating_sub(prev_tx);
    let delta_retry = curr_retry.saturating_sub(prev_retry);
    if delta_tx == 0 {
        if delta_retry > 0 {
            100.0
        } else {
            0.0
        }
    } else {
        ((delta_retry as f64 / delta_tx as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
}

#[cfg(target_os = "windows")]
fn apply_ndis_rts_threshold(threshold_bytes: Option<u32>) {
    let Some(guid) = active_wlan_guid() else {
        return;
    };
    let guid_str = format_guid_braced(&guid);
    if let Some(subkey) = find_ndis_adapter_subkey(&guid_str) {
        let val = threshold_bytes.unwrap_or(2347).to_string();
        write_reg_sz_if_param_exists(&subkey, &["RTSThreshold", "RtsThreshold"], &val);
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_ndis_rts_threshold(_threshold_bytes: Option<u32>) {}
