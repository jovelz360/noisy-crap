use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use tracing::{info, warn};

use crate::traffic::windivert_ffi::{WinDivertAddress, WinDivertDll, WinDivertHandle};

/// Compute RFC 791 IPv4 header checksum over an IPv4 header slice (`checksum` field treated as 0).
pub fn compute_ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        let word = if i == 10 {
            0
        } else {
            u16::from_be_bytes([header[i], header[i + 1]]) as u32
        };
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < header.len() {
        sum = sum.wrapping_add((header[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Compute RFC 793 TCP checksum over IPv4 pseudo-header + TCP segment (`tcp[16..18]` treated as 0).
pub fn compute_tcp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in [
        u16::from_be_bytes([src_ip[0], src_ip[1]]),
        u16::from_be_bytes([src_ip[2], src_ip[3]]),
        u16::from_be_bytes([dst_ip[0], dst_ip[1]]),
        u16::from_be_bytes([dst_ip[2], dst_ip[3]]),
        6u16, // Protocol TCP
        tcp_segment.len() as u16,
    ] {
        sum = sum.wrapping_add(chunk as u32);
    }

    let mut i = 0;
    while i + 1 < tcp_segment.len() {
        let word = if i == 16 {
            0
        } else {
            u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]]) as u32
        };
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < tcp_segment.len() {
        sum = sum.wrapping_add((tcp_segment[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse_ipv4_tcp(pkt: &[u8]) -> Option<(usize, usize)> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ip_hlen = ((pkt[0] & 0x0F) as usize) * 4;
    if ip_hlen < 20 || pkt.len() < ip_hlen + 20 {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len > pkt.len() || total_len < ip_hlen + 20 {
        return None;
    }
    let tcp_hlen = ((pkt[ip_hlen + 12] >> 4) as usize) * 4;
    if tcp_hlen < 20 || ip_hlen + tcp_hlen > total_len {
        return None;
    }
    Some((ip_hlen, ip_hlen + tcp_hlen))
}

fn finalize_ipv4_tcp_headers(pkt: &mut [u8], ip_hlen: usize) {
    let total_len = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    let ip_csum = compute_ipv4_checksum(&pkt[..ip_hlen]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let src_ip: [u8; 4] = pkt[12..16].try_into().unwrap();
    let dst_ip: [u8; 4] = pkt[16..20].try_into().unwrap();
    let tcp_csum = compute_tcp_checksum(src_ip, dst_ip, &pkt[ip_hlen..]);
    pkt[ip_hlen + 16..ip_hlen + 18].copy_from_slice(&tcp_csum.to_be_bytes());
}

/// Inject an RFC 7685 TLS Padding extension (`0x0015`) into an unfragmented IPv4/TCP
/// TLS ClientHello record so the record length expands to `target_record_len` (capped at MTU 1440).
pub fn pad_tls_client_hello_packet(
    ipv4_tcp_pkt: &[u8],
    target_record_len: usize,
) -> Option<Vec<u8>> {
    let (ip_hlen, payload_off) = parse_ipv4_tcp(ipv4_tcp_pkt)?;
    let total_len = u16::from_be_bytes([ipv4_tcp_pkt[2], ipv4_tcp_pkt[3]]) as usize;
    let tls = &ipv4_tcp_pkt[payload_off..total_len];

    // TLS Handshake (0x16), TLS 1.0..1.3 record version (0x0301..=0x0304), ClientHello (0x01)
    if tls.len() < 43 || tls[0] != 0x16 || tls[1] != 0x03 || tls[5] != 0x01 {
        return None;
    }

    let rec_len = u16::from_be_bytes([tls[3], tls[4]]) as usize;
    if 5 + rec_len != tls.len() || rec_len < 38 {
        return None;
    }

    let max_tls_len = 1440usize.saturating_sub(payload_off);
    let desired_rec_len = target_record_len.min(max_tls_len);
    if rec_len >= desired_rec_len {
        return None;
    }

    let hs_len = ((tls[6] as usize) << 16) | ((tls[7] as usize) << 8) | (tls[8] as usize);
    if hs_len + 4 != rec_len {
        return None;
    }

    // Walk ClientHello structure: 2B legacy_version + 32B random = 34B starting at offset 9
    let mut pos = 9 + 34;
    if pos >= tls.len() {
        return None;
    }
    let sid_len = tls[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > tls.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([tls[pos], tls[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > tls.len() {
        return None;
    }
    let comp_len = tls[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > tls.len() {
        return None;
    }
    let ext_len_off = pos;
    let ext_len = u16::from_be_bytes([tls[ext_len_off], tls[ext_len_off + 1]]) as usize;
    if ext_len_off + 2 + ext_len != tls.len() {
        return None;
    }

    let pad_bytes_needed = desired_rec_len - rec_len;
    if pad_bytes_needed < 4 {
        return None;
    }
    let pad_payload_len = pad_bytes_needed - 4;

    let mut out = Vec::with_capacity(total_len + pad_bytes_needed);
    out.extend_from_slice(&ipv4_tcp_pkt[..total_len]);
    // Extension type 0x0015 (RFC 7685 padding) + 2B length + N zero bytes
    out.extend_from_slice(&0x0015u16.to_be_bytes());
    out.extend_from_slice(&(pad_payload_len as u16).to_be_bytes());
    out.resize(out.len() + pad_payload_len, 0u8);

    let new_rec_len = (rec_len + pad_bytes_needed) as u16;
    let new_hs_len = (hs_len + pad_bytes_needed) as u32;
    let new_ext_len = (ext_len + pad_bytes_needed) as u16;

    out[payload_off + 3..payload_off + 5].copy_from_slice(&new_rec_len.to_be_bytes());
    out[payload_off + 6] = ((new_hs_len >> 16) & 0xFF) as u8;
    out[payload_off + 7] = ((new_hs_len >> 8) & 0xFF) as u8;
    out[payload_off + 8] = (new_hs_len & 0xFF) as u8;
    out[payload_off + ext_len_off..payload_off + ext_len_off + 2]
        .copy_from_slice(&new_ext_len.to_be_bytes());

    finalize_ipv4_tcp_headers(&mut out, ip_hlen);
    Some(out)
}

/// Split an oversized outgoing TLS Application Data (`0x17`) TCP segment into uniform
/// `max_segment_payload`-byte TCP segments without altering encrypted TLS ciphertext.
pub fn segment_tls_app_data_packet(
    ipv4_tcp_pkt: &[u8],
    max_segment_payload: usize,
) -> Option<Vec<Vec<u8>>> {
    let (ip_hlen, payload_off) = parse_ipv4_tcp(ipv4_tcp_pkt)?;
    let total_len = u16::from_be_bytes([ipv4_tcp_pkt[2], ipv4_tcp_pkt[3]]) as usize;
    let tcp_payload = &ipv4_tcp_pkt[payload_off..total_len];

    if max_segment_payload < 64
        || tcp_payload.len() <= max_segment_payload
        || tcp_payload.len() < 6
        || tcp_payload[0] != 0x17
        || tcp_payload[1] != 0x03
    {
        return None;
    }

    let base_seq = u32::from_be_bytes(ipv4_tcp_pkt[ip_hlen + 4..ip_hlen + 8].try_into().ok()?);
    let orig_flags = ipv4_tcp_pkt[ip_hlen + 13];
    let chunks: Vec<&[u8]> = tcp_payload.chunks(max_segment_payload).collect();
    let mut out = Vec::with_capacity(chunks.len());

    let mut seq_offset: u32 = 0;
    for (idx, chunk) in chunks.iter().enumerate() {
        let mut seg = Vec::with_capacity(payload_off + chunk.len());
        seg.extend_from_slice(&ipv4_tcp_pkt[..payload_off]);
        seg.extend_from_slice(chunk);

        let seq = base_seq.wrapping_add(seq_offset);
        seg[ip_hlen + 4..ip_hlen + 8].copy_from_slice(&seq.to_be_bytes());
        if idx + 1 < chunks.len() {
            // Clear PSH (0x08) and FIN (0x01) on intermediate segments
            seg[ip_hlen + 13] = orig_flags & !0x09;
        }
        finalize_ipv4_tcp_headers(&mut seg, ip_hlen);
        seq_offset = seq_offset.wrapping_add(chunk.len() as u32);
        out.push(seg);
    }

    Some(out)
}

/// Mode B.1 WinDivert interceptor for payload-preserving outbound TCP/TLS segmentation.
pub struct WinDivertTlsPadder {
    stop_flag: Arc<AtomicBool>,
    padded_packets_total: Arc<AtomicU64>,
    active_handle: Arc<Mutex<Option<Arc<WinDivertHandle>>>>,
    worker: Option<JoinHandle<()>>,
}

impl WinDivertTlsPadder {
    pub fn start(hardware_drivers_enabled: bool) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let padded_packets_total = Arc::new(AtomicU64::new(0));
        let active_handle = Arc::new(Mutex::new(None));

        let worker = if hardware_drivers_enabled {
            let stop_bg = Arc::clone(&stop_flag);
            let count_bg = Arc::clone(&padded_packets_total);
            let handle_bg = Arc::clone(&active_handle);
            std::thread::Builder::new()
                .name("windivert-tls-pad".to_string())
                .spawn(move || run_windivert_loop(stop_bg, count_bg, handle_bg))
                .ok()
        } else {
            None
        };

        Self {
            stop_flag,
            padded_packets_total,
            active_handle,
            worker,
        }
    }

    pub fn padded_packets_total(&self) -> u64 {
        self.padded_packets_total.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.active_handle.lock().unwrap().as_ref() {
            handle.shutdown();
        }
    }
}

impl Drop for WinDivertTlsPadder {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn run_windivert_loop(
    stop_flag: Arc<AtomicBool>,
    padded_count: Arc<AtomicU64>,
    active_handle: Arc<Mutex<Option<Arc<WinDivertHandle>>>>,
) {
    if stop_flag.load(Ordering::Acquire) {
        return;
    }

    let handle = match WinDivertDll::load().and_then(|dll| {
        dll.open_network_filter("outbound and ip and tcp.DstPort == 443 and tcp.PayloadLength > 0")
    }) {
        Ok(h) => {
            info!("WinDivert TLS record segmenter active on outbound TCP/443");
            Arc::new(h)
        }
        Err(err) => {
            warn!(error = %err, "WinDivert unavailable; Mode B TLS segmentation running in standby");
            return;
        }
    };

    *active_handle.lock().unwrap() = Some(Arc::clone(&handle));
    if stop_flag.load(Ordering::Acquire) {
        handle.shutdown();
    }

    let mut buf = vec![0u8; 65536];
    let mut addr = WinDivertAddress::default();

    while !stop_flag.load(Ordering::Acquire) {
        let Some(len) = handle.recv(&mut buf, &mut addr) else {
            if stop_flag.load(Ordering::Acquire) {
                break;
            }
            continue;
        };
        let pkt = &buf[..len];

        // Only apply payload-preserving TCP segmentation in-flight; mutating TLS
        // ClientHello bytes at L3 desyncs TCP SEQ/ACK without a bidirectional proxy
        // and breaks TLS 1.2/1.3 Finished transcript hashes.
        if let Some(segments) = segment_tls_app_data_packet(pkt, 512) {
            let mut sent_any = false;
            let mut all_sent = true;
            for mut seg in segments {
                handle.calc_checksums(&mut seg, &mut addr);
                if handle.send(&seg, &addr) {
                    sent_any = true;
                } else {
                    all_sent = false;
                    break;
                }
            }
            if all_sent {
                padded_count.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if sent_any {
                warn!("partial WinDivert TCP segment injection failed; dropping remainder to avoid SEQ duplication");
                continue;
            }
        }

        let _ = handle.send(pkt, &addr);
    }

    *active_handle.lock().unwrap() = None;
}
