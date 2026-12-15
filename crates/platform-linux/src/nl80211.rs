use noisy_crap_ipc::{PowerStep, WifiBand, WifiEncryption};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

pub const NLMSG_HDRLEN: usize = 16;
pub const GENL_HDRLEN: usize = 4;
pub const NLA_HDRLEN: usize = 4;

pub const NLMSG_ERROR: u16 = 0x02;
pub const NLMSG_DONE: u16 = 0x03;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_DUMP: u16 = 0x300;

pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;

// Linux <linux/nl80211.h> command & attribute identifiers
pub const NL80211_CMD_SET_WIPHY: u8 = 2;
pub const NL80211_CMD_GET_STATION: u8 = 17;
pub const NL80211_CMD_STOP_SCHED_SCAN: u8 = 76;

pub const NL80211_ATTR_WIPHY: u16 = 1;
pub const NL80211_ATTR_IFINDEX: u16 = 3;
pub const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
pub const NL80211_ATTR_STA_INFO: u16 = 21;
// Linux UAPI <linux/nl80211.h> exact attribute identifiers
pub const NL80211_ATTR_WIPHY_RTS_THRESHOLD: u16 = 64;
pub const NL80211_ATTR_WIPHY_TX_POWER_SETTING: u16 = 97;
pub const NL80211_ATTR_WIPHY_TX_POWER_LEVEL: u16 = 98;

pub const NL80211_TX_POWER_LIMITED: u32 = 1;
pub const NL80211_RTS_THRESHOLD_DISABLE: u32 = u32::MAX;

pub const NL80211_STA_INFO_SIGNAL: u16 = 7;
pub const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
pub const NL80211_STA_INFO_TX_PACKETS: u16 = 10;
pub const NL80211_STA_INFO_TX_RETRIES: u16 = 11;
pub const NL80211_STA_INFO_TX_FAILED: u16 = 12;

pub const NL80211_RATE_INFO_BITRATE: u16 = 1;
pub const NL80211_RATE_INFO_BITRATE32: u16 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkAttr<'a> {
    pub attr_type: u16,
    pub payload: &'a [u8],
}

fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Append a 4-byte-aligned Netlink attribute (`nlattr`, host native byte order) to `dst`.
pub fn push_nla(dst: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let total_len = NLA_HDRLEN + payload.len();
    dst.extend_from_slice(&(total_len as u16).to_ne_bytes());
    dst.extend_from_slice(&attr_type.to_ne_bytes());
    dst.extend_from_slice(payload);
    let pad = nla_align(total_len) - total_len;
    dst.resize(dst.len() + pad, 0);
}

/// Build a Generic Netlink (`nlmsghdr` + `genlmsghdr` + NLA payload) packet in host native endianness.
pub fn build_genl_message(
    family_id: u16,
    flags: u16,
    seq: u32,
    cmd: u8,
    attrs: &[u8],
) -> Vec<u8> {
    let total_len = (NLMSG_HDRLEN + GENL_HDRLEN + attrs.len()) as u32;
    let mut msg = Vec::with_capacity(total_len as usize);
    // nlmsghdr (16 bytes, host byte order)
    msg.extend_from_slice(&total_len.to_ne_bytes());
    msg.extend_from_slice(&family_id.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)
    // genlmsghdr (4 bytes): cmd, version=1, reserved=0
    msg.push(cmd);
    msg.push(1);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(attrs);
    msg
}

/// Parse 4-byte-aligned `nlattr` TLVs from a Netlink payload slice.
pub fn parse_nla_attributes(mut data: &[u8]) -> Vec<NetlinkAttr<'_>> {
    let mut out = Vec::new();
    while data.len() >= NLA_HDRLEN {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        let attr_type = u16::from_ne_bytes([data[2], data[3]]) & 0x3FFF;
        if len < NLA_HDRLEN || len > data.len() {
            break;
        }
        out.push(NetlinkAttr {
            attr_type,
            payload: &data[NLA_HDRLEN..len],
        });
        let step = nla_align(len).min(data.len());
        data = &data[step..];
    }
    out
}

/// Construct `CTRL_CMD_GETFAMILY` request resolving `"nl80211"` Generic Netlink family ID.
pub fn build_resolve_nl80211_family_msg(seq: u32) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_nla(&mut attrs, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
    build_genl_message(
        GENL_ID_CTRL,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        CTRL_CMD_GETFAMILY,
        &attrs,
    )
}

/// Parse `CTRL_ATTR_FAMILY_ID` (`u16`) from a `CTRL_CMD_NEWFAMILY` Generic Netlink response body.
pub fn parse_nl80211_family_id_response(genl_body: &[u8]) -> Option<u16> {
    if genl_body.len() < GENL_HDRLEN {
        return None;
    }
    for attr in parse_nla_attributes(&genl_body[GENL_HDRLEN..]) {
        if attr.attr_type == CTRL_ATTR_FAMILY_ID && attr.payload.len() >= 2 {
            return Some(u16::from_ne_bytes([attr.payload[0], attr.payload[1]]));
        }
    }
    None
}

/// Construct `NL80211_CMD_SET_WIPHY` setting exact TX power limit in millibel-milliwatts (`dbm * 100`).
pub fn build_set_tx_power_mbm_msg(family_id: u16, ifindex: u32, dbm: i32, seq: u32) -> Vec<u8> {
    let clamped_dbm = dbm.clamp(1, 30);
    let mbm = (clamped_dbm as u32) * 100;
    let mut attrs = Vec::new();
    push_nla(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_nla(
        &mut attrs,
        NL80211_ATTR_WIPHY_TX_POWER_SETTING,
        &NL80211_TX_POWER_LIMITED.to_ne_bytes(),
    );
    push_nla(&mut attrs, NL80211_ATTR_WIPHY_TX_POWER_LEVEL, &mbm.to_ne_bytes());
    build_genl_message(
        family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        NL80211_CMD_SET_WIPHY,
        &attrs,
    )
}

/// Construct `NL80211_CMD_SET_WIPHY` configuring the hardware RTS/CTS threshold in bytes
/// (`None` restores `NL80211_RTS_THRESHOLD_DISABLE`).
pub fn build_set_rts_threshold_msg(
    family_id: u16,
    ifindex: u32,
    threshold_bytes: Option<u32>,
    seq: u32,
) -> Vec<u8> {
    let raw_threshold = threshold_bytes.unwrap_or(NL80211_RTS_THRESHOLD_DISABLE);
    let mut attrs = Vec::new();
    push_nla(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    push_nla(
        &mut attrs,
        NL80211_ATTR_WIPHY_RTS_THRESHOLD,
        &raw_threshold.to_ne_bytes(),
    );
    build_genl_message(
        family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        NL80211_CMD_SET_WIPHY,
        &attrs,
    )
}

/// Construct `NL80211_CMD_STOP_SCHED_SCAN` to cancel background scheduled SSID probing on `ifindex`.
pub fn build_stop_sched_scan_msg(family_id: u16, ifindex: u32, seq: u32) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_nla(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
    build_genl_message(
        family_id,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        NL80211_CMD_STOP_SCHED_SCAN,
        &attrs,
    )
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct StationSignalStats {
    pub signal_dbm: Option<i32>,
    pub tx_packets: Option<u32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub tx_bitrate_mbps: Option<f32>,
    pub freq_mhz: Option<u32>,
}

fn parse_nl80211_rate_info_mbps(rate_attrs: &[u8]) -> Option<f32> {
    let mut rate_100kbps_u32: Option<u32> = None;
    let mut rate_100kbps_u16: Option<u16> = None;
    for r in parse_nla_attributes(rate_attrs) {
        match r.attr_type {
            NL80211_RATE_INFO_BITRATE32 if r.payload.len() >= 4 => {
                rate_100kbps_u32 = Some(u32::from_ne_bytes(r.payload[..4].try_into().unwrap()));
            }
            NL80211_RATE_INFO_BITRATE if r.payload.len() >= 2 => {
                rate_100kbps_u16 = Some(u16::from_ne_bytes(r.payload[..2].try_into().unwrap()));
            }
            _ => {}
        }
    }
    rate_100kbps_u32
        .or_else(|| rate_100kbps_u16.map(u32::from))
        .filter(|&v| v > 0)
        .map(|v| v as f32 / 10.0)
}

/// Extract signal RSSI, TX counters/retries, TX PHY bitrate, and frequency from `NL80211_CMD_NEW_STATION`.
pub fn parse_nl80211_station_metrics(genl_attrs: &[u8]) -> StationSignalStats {
    let mut stats = StationSignalStats::default();
    for attr in parse_nla_attributes(genl_attrs) {
        if attr.attr_type == NL80211_ATTR_WIPHY_FREQ && attr.payload.len() >= 4 {
            stats.freq_mhz = Some(u32::from_ne_bytes(attr.payload[..4].try_into().unwrap()));
        } else if attr.attr_type == NL80211_ATTR_STA_INFO {
            for sta_attr in parse_nla_attributes(attr.payload) {
                match sta_attr.attr_type {
                    NL80211_STA_INFO_SIGNAL if !sta_attr.payload.is_empty() => {
                        stats.signal_dbm = Some((sta_attr.payload[0] as i8) as i32);
                    }
                    NL80211_STA_INFO_TX_BITRATE => {
                        stats.tx_bitrate_mbps = parse_nl80211_rate_info_mbps(sta_attr.payload);
                    }
                    NL80211_STA_INFO_TX_PACKETS if sta_attr.payload.len() >= 4 => {
                        stats.tx_packets =
                            Some(u32::from_ne_bytes(sta_attr.payload[..4].try_into().unwrap()));
                    }
                    NL80211_STA_INFO_TX_RETRIES if sta_attr.payload.len() >= 4 => {
                        stats.tx_retries =
                            Some(u32::from_ne_bytes(sta_attr.payload[..4].try_into().unwrap()));
                    }
                    NL80211_STA_INFO_TX_FAILED if sta_attr.payload.len() >= 4 => {
                        stats.tx_failed =
                            Some(u32::from_ne_bytes(sta_attr.payload[..4].try_into().unwrap()));
                    }
                    _ => {}
                }
            }
        }
    }
    stats
}

pub fn freq_mhz_to_wifi_band(freq_mhz: u32) -> WifiBand {
    match freq_mhz {
        2400..=2500 => WifiBand::Band2_4Ghz,
        5150..=5900 => WifiBand::Band5Ghz,
        5925..=7125 => WifiBand::Band6Ghz,
        _ => WifiBand::Unknown,
    }
}

pub fn dbm_to_power_step(dbm: i32) -> (PowerStep, u8) {
    let clamped = dbm.clamp(1, 20);
    let pct = ((clamped as f32 / 20.0) * 100.0).round().clamp(5.0, 100.0) as u8;
    let step = if clamped <= 4 {
        PowerStep::Lowest
    } else if clamped <= 8 {
        PowerStep::MediumLow
    } else if clamped <= 12 {
        PowerStep::Medium
    } else if clamped <= 16 {
        PowerStep::MediumHigh
    } else {
        PowerStep::Highest
    };
    (step, pct)
}

pub fn power_step_to_dbm(step: PowerStep) -> i32 {
    match step {
        PowerStep::Lowest => 3,
        PowerStep::MediumLow => 7,
        PowerStep::Medium => 11,
        PowerStep::MediumHigh => 16,
        PowerStep::Highest => 20,
    }
}

pub fn compute_packet_loss_percent(
    prev_tx: u32,
    prev_failed: u32,
    curr_tx: u32,
    curr_failed: u32,
) -> f32 {
    let d_tx = curr_tx.saturating_sub(prev_tx);
    let d_fail = curr_failed.saturating_sub(prev_failed);
    let total = d_tx.saturating_add(d_fail);
    if total == 0 {
        0.0
    } else {
        ((d_fail as f32 / total as f32) * 100.0).clamp(0.0, 100.0)
    }
}

/// Generate a valid locally-administered unicast MAC address string (bit 1 set, bit 0 clear).
pub fn generate_locally_administered_mac() -> String {
    let mut rng = ChaCha20Rng::from_entropy();
    let mut bytes = [0u8; 6];
    rng.fill_bytes(&mut bytes);
    bytes[0] = (bytes[0] & 0xFC) | 0x02;
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

#[derive(Debug, Clone)]
pub struct WpaStatusSnapshot {
    pub connected: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub freq_mhz: Option<u32>,
    pub encryption: WifiEncryption,
}

impl Default for WpaStatusSnapshot {
    fn default() -> Self {
        Self {
            connected: false,
            ssid: None,
            bssid: None,
            freq_mhz: None,
            encryption: WifiEncryption::Unknown,
        }
    }
}

/// Parse `wpa_cli status` key-value lines into link metadata.
pub fn parse_wpa_status_snapshot(raw: &str) -> WpaStatusSnapshot {
    let mut out = WpaStatusSnapshot {
        encryption: WifiEncryption::Unknown,
        ..Default::default()
    };
    let mut state_completed = false;
    let mut key_mgmt = String::new();
    let mut pairwise = String::new();

    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "wpa_state" => state_completed = v.eq_ignore_ascii_case("COMPLETED"),
                "ssid" if !v.is_empty() => out.ssid = Some(v.to_string()),
                "bssid" if !v.is_empty() => out.bssid = Some(v.to_string()),
                "freq" => out.freq_mhz = v.parse::<u32>().ok(),
                "key_mgmt" => key_mgmt = v.to_ascii_uppercase(),
                "pairwise_cipher" => pairwise = v.to_ascii_uppercase(),
                _ => {}
            }
        }
    }

    out.connected = state_completed && (out.ssid.is_some() || out.bssid.is_some());
    out.encryption = if key_mgmt.contains("SAE") || key_mgmt.contains("WPA3") {
        WifiEncryption::Wpa3
    } else if key_mgmt.contains("WPA2") || pairwise.contains("CCMP") || pairwise.contains("GCMP") {
        WifiEncryption::Wpa2Aes
    } else if pairwise.contains("TKIP") {
        WifiEncryption::WpaTkip
    } else if key_mgmt == "NONE" && pairwise == "NONE" {
        WifiEncryption::Open
    } else if pairwise.contains("WEP") {
        WifiEncryption::Wep
    } else {
        WifiEncryption::Unknown
    };
    out
}

#[derive(Debug, Clone)]
pub struct LiveLinuxWlanSnapshot {
    pub interface_name: String,
    pub ifindex: Option<u32>,
    pub connected: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub link_quality_percent: Option<u8>,
    pub active_band: WifiBand,
    pub encryption: WifiEncryption,
    pub tx_packets: Option<u32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub tx_bitrate_mbps: Option<f32>,
}

impl Default for LiveLinuxWlanSnapshot {
    fn default() -> Self {
        Self {
            interface_name: String::new(),
            ifindex: None,
            connected: false,
            ssid: None,
            bssid: None,
            rssi_dbm: None,
            link_quality_percent: None,
            active_band: WifiBand::Unknown,
            encryption: WifiEncryption::Unknown,
            tx_packets: None,
            tx_retries: None,
            tx_failed: None,
            tx_bitrate_mbps: None,
        }
    }
}

#[cfg(target_os = "linux")]
pub mod live {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::path::Path;
    use std::process::Command;

    use noisy_crap_core::{PlatformError, PlatformResult};
    use noisy_crap_ipc::WifiBandPreference;
    use tracing::{debug, info};

    use super::*;

    /// Discover the primary Linux wireless interface (`name`, `ifindex`) via sysfs.
    pub fn find_primary_wireless_iface() -> Option<(String, u32)> {
        let entries = std::fs::read_dir("/sys/class/net").ok()?;
        let mut candidates: Vec<(String, u32)> = Vec::new();
        for entry in entries.flatten() {
            let iface = entry.file_name().to_string_lossy().to_string();
            if Path::new("/sys/class/net").join(&iface).join("wireless").exists() {
                let ifindex = std::fs::read_to_string(
                    Path::new("/sys/class/net").join(&iface).join("ifindex"),
                )
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
                if ifindex > 0 {
                    candidates.push((iface, ifindex));
                }
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        candidates.into_iter().next()
    }

    fn send_recv_netlink(req: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_GENERIC);
            if fd < 0 {
                return Err(format!("AF_NETLINK socket failed: errno {}", *libc::__errno_location()));
            }
            let tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const c_void,
                size_of::<libc::timeval>() as libc::socklen_t,
            );

            let mut addr: libc::sockaddr_nl = zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                let err = *libc::__errno_location();
                libc::close(fd);
                return Err(format!("netlink bind failed: errno {err}"));
            }

            let sent = libc::send(fd, req.as_ptr() as *const c_void, req.len(), 0);
            if sent < 0 {
                let err = *libc::__errno_location();
                libc::close(fd);
                return Err(format!("netlink send failed: errno {err}"));
            }

            let mut frames = Vec::new();
            let mut buf = vec![0u8; 16384];
            let mut done = false;
            while !done {
                let n = libc::recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0);
                if n < 0 {
                    let err = *libc::__errno_location();
                    if err == libc::EINTR {
                        continue;
                    }
                    libc::close(fd);
                    return Err(format!("netlink recv failed: errno {err}"));
                }
                if n == 0 {
                    break;
                }
                let mut offset = 0usize;
                let received = n as usize;
                while offset + NLMSG_HDRLEN <= received {
                    let msg_len = u32::from_ne_bytes(
                        buf[offset..offset + 4].try_into().unwrap(),
                    ) as usize;
                    let msg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
                    if msg_len < NLMSG_HDRLEN || offset + msg_len > received {
                        break;
                    }
                    let payload = &buf[offset + NLMSG_HDRLEN..offset + msg_len];
                    if msg_type == NLMSG_ERROR {
                        if payload.len() >= 4 {
                            let errno_val =
                                i32::from_ne_bytes(payload[..4].try_into().unwrap());
                            if errno_val != 0 {
                                libc::close(fd);
                                return Err(format!("nl80211 kernel error: {}", -errno_val));
                            }
                        }
                        done = true;
                    } else if msg_type == NLMSG_DONE {
                        done = true;
                    } else {
                        frames.push(payload.to_vec());
                        // Non-dump replies may finish on the first message without ACK if NLM_F_ACK unset
                        if u16::from_ne_bytes([req[6], req[7]]) & NLM_F_DUMP == 0 {
                            done = true;
                        }
                    }
                    offset += nla_align(msg_len);
                }
            }

            libc::close(fd);
            if !done {
                return Err("unacknowledged/truncated netlink response".to_string());
            }
            Ok(frames)
        }
    }

    pub fn resolve_nl80211_family_id() -> Result<u16, String> {
        let req = build_resolve_nl80211_family_msg(1);
        let frames = send_recv_netlink(&req)?;
        for body in frames {
            if let Some(id) = parse_nl80211_family_id_response(&body) {
                return Ok(id);
            }
        }
        Err("nl80211 Generic Netlink family not registered by kernel".to_string())
    }

    pub fn apply_nl80211_tx_power_dbm(dbm: i32) -> PlatformResult<()> {
        let Some((iface, ifindex)) = find_primary_wireless_iface() else {
            return Ok(());
        };
        let family_id = resolve_nl80211_family_id()
            .map_err(|e| PlatformError::DriverRejected(format!("nl80211 resolve failed: {e}")))?;
        let msg = build_set_tx_power_mbm_msg(family_id, ifindex, dbm, 2);
        send_recv_netlink(&msg).map_err(|e| {
            PlatformError::PermissionDenied(format!(
                "nl80211 TX power ({dbm} dBm) on {iface} rejected (requires CAP_NET_ADMIN): {e}"
            ))
        })?;
        info!(%iface, dbm, "applied nl80211 exact dBm TX power");
        Ok(())
    }

    pub fn apply_nl80211_rts_threshold(threshold_bytes: Option<u32>) -> PlatformResult<()> {
        let Some((iface, ifindex)) = find_primary_wireless_iface() else {
            return Ok(());
        };
        let family_id = resolve_nl80211_family_id()
            .map_err(|e| PlatformError::DriverRejected(format!("nl80211 resolve failed: {e}")))?;
        let msg = build_set_rts_threshold_msg(family_id, ifindex, threshold_bytes, 5);
        send_recv_netlink(&msg).map_err(|e| {
            PlatformError::PermissionDenied(format!(
                "nl80211 RTS threshold ({threshold_bytes:?}) on {iface} rejected (requires CAP_NET_ADMIN): {e}"
            ))
        })?;
        info!(%iface, ?threshold_bytes, "updated nl80211 RTS/CTS threshold");
        Ok(())
    }

    pub fn apply_nl80211_probe_suppression(suppress: bool) -> PlatformResult<()> {
        let Some((iface, ifindex)) = find_primary_wireless_iface() else {
            return Ok(());
        };
        if suppress {
            if let Ok(family_id) = resolve_nl80211_family_id() {
                let msg = build_stop_sched_scan_msg(family_id, ifindex, 3);
                let _ = send_recv_netlink(&msg);
            }
            let _ = Command::new("wpa_cli")
                .args(["-i", &iface, "scan_interval", "120"])
                .output();
        } else {
            let _ = Command::new("wpa_cli")
                .args(["-i", &iface, "scan_interval", "10"])
                .output();
        }
        Ok(())
    }

    pub fn apply_linux_band_preference(pref: WifiBandPreference) -> PlatformResult<()> {
        let Some((iface, _ifindex)) = find_primary_wireless_iface() else {
            return Ok(());
        };
        let freq_list = match pref {
            WifiBandPreference::Band2_4GhzOnly => {
                "2412 2417 2422 2427 2432 2437 2442 2447 2452 2457 2462 2467 2472"
            }
            WifiBandPreference::Band5GhzOnly => {
                "5180 5200 5220 5240 5260 5280 5300 5320 5500 5520 5540 5560 5745 5765 5785 5805 5825"
            }
            WifiBandPreference::DualBand => "NULL",
        };
        let out = Command::new("wpa_cli")
            .args(["-i", &iface, "set", "freq_list", freq_list])
            .output();
        debug!(?pref, %iface, ?out, "applied wpa_cli freq_list band lock");
        Ok(())
    }

    pub fn apply_linux_mac_randomization(enabled: bool) -> PlatformResult<()> {
        let Some((iface, _ifindex)) = find_primary_wireless_iface() else {
            return Ok(());
        };
        if enabled {
            let mac = generate_locally_administered_mac();
            // Request wpa_supplicant pre-assoc & association randomization without tearing down active link
            let _ = Command::new("wpa_cli")
                .args(["-i", &iface, "set", "mac_addr", "1"])
                .output();
            let _ = Command::new("wpa_cli")
                .args(["-i", &iface, "set", "preassoc_mac_addr", "1"])
                .output();
            info!(%iface, synthetic_mac = %mac, "enabled Linux per-session MAC/IE randomization");
        } else {
            let _ = Command::new("wpa_cli")
                .args(["-i", &iface, "set", "mac_addr", "0"])
                .output();
            let _ = Command::new("wpa_cli")
                .args(["-i", &iface, "set", "preassoc_mac_addr", "0"])
                .output();
        }
        Ok(())
    }

    pub fn query_live_linux_wlan_snapshot() -> Option<LiveLinuxWlanSnapshot> {
        let (iface, ifindex) = find_primary_wireless_iface()?;
        let mut snap = LiveLinuxWlanSnapshot {
            interface_name: iface.clone(),
            ifindex: Some(ifindex),
            active_band: WifiBand::Unknown,
            encryption: WifiEncryption::Unknown,
            ..Default::default()
        };

        if let Ok(out) = Command::new("wpa_cli").args(["-i", &iface, "status"]).output() {
            if out.status.success() {
                let wpa = parse_wpa_status_snapshot(&String::from_utf8_lossy(&out.stdout));
                snap.connected = wpa.connected;
                snap.ssid = wpa.ssid;
                snap.bssid = wpa.bssid;
                snap.encryption = wpa.encryption;
                if let Some(freq) = wpa.freq_mhz {
                    snap.active_band = freq_mhz_to_wifi_band(freq);
                }
            }
        }

        // Also query live RSSI & TX counters via direct nl80211 NL80211_CMD_GET_STATION dump
        if let Ok(family_id) = resolve_nl80211_family_id() {
            let mut attrs = Vec::new();
            push_nla(&mut attrs, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
            let req = build_genl_message(
                family_id,
                NLM_F_REQUEST | NLM_F_DUMP,
                4,
                NL80211_CMD_GET_STATION,
                &attrs,
            );
            if let Ok(frames) = send_recv_netlink(&req) {
                for body in frames {
                    if body.len() > GENL_HDRLEN {
                        let sta = parse_nl80211_station_metrics(&body[GENL_HDRLEN..]);
                        if let Some(sig) = sta.signal_dbm {
                            snap.rssi_dbm = Some(sig);
                            let pct = ((sig + 100) * 2).clamp(0, 100) as u8;
                            snap.link_quality_percent = Some(pct);
                        }
                        if sta.tx_packets.is_some() {
                            snap.tx_packets = sta.tx_packets;
                            snap.tx_retries = sta.tx_retries;
                            snap.tx_failed = sta.tx_failed;
                        }
                        if sta.tx_bitrate_mbps.is_some() {
                            snap.tx_bitrate_mbps = sta.tx_bitrate_mbps;
                        }
                        if snap.active_band == WifiBand::Unknown {
                            if let Some(freq) = sta.freq_mhz {
                                snap.active_band = freq_mhz_to_wifi_band(freq);
                            }
                        }
                    }
                }
            }
        }

        Some(snap)
    }
}
