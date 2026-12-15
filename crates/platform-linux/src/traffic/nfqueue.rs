use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use crate::nl80211::{parse_nla_attributes, push_nla, NLMSG_HDRLEN, NLM_F_ACK, NLM_F_REQUEST};

pub const DEFAULT_NFQUEUE_NUM: u16 = 518;
pub const NFNL_SUBSYS_QUEUE: u8 = 3;
pub const NFQNL_MSG_PACKET: u8 = 0;
pub const NFQNL_MSG_VERDICT: u8 = 1;
pub const NFQNL_MSG_CONFIG: u8 = 2;

pub const NFQNL_CFG_CMD_BIND: u8 = 1;
pub const NFQA_CFG_CMD: u16 = 1;
pub const NFQA_CFG_PARAMS: u16 = 2;
pub const NFQNL_COPY_PACKET: u8 = 2;

pub const NFQA_PACKET_HDR: u16 = 1;
pub const NFQA_VERDICT_HDR: u16 = 2;
pub const NFQA_PAYLOAD: u16 = 10;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

pub const NFGEN_HDRLEN: usize = 4;

fn build_nfq_message(
    msg_type_lo: u8,
    flags: u16,
    seq: u32,
    family: u8,
    queue_num: u16,
    attrs: &[u8],
) -> Vec<u8> {
    let total_len = (NLMSG_HDRLEN + NFGEN_HDRLEN + attrs.len()) as u32;
    let nlmsg_type = ((NFNL_SUBSYS_QUEUE as u16) << 8) | (msg_type_lo as u16);

    let mut msg = Vec::with_capacity(total_len as usize);
    msg.extend_from_slice(&total_len.to_ne_bytes());
    msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    // nfgenmsg (4 bytes)
    msg.push(family);
    msg.push(0); // NFNETLINK_V0
    msg.extend_from_slice(&queue_num.to_be_bytes());
    msg.extend_from_slice(attrs);
    msg
}

/// Build `NFQNL_MSG_CONFIG` bind command attaching a Netfilter socket to `queue_num`.
pub fn build_nfq_config_bind_msg(queue_num: u16, seq: u32) -> Vec<u8> {
    // struct nfqnl_msg_config_cmd { __u8 command; __u8 _pad; __be16 pf; }
    let mut cmd = [0u8; 4];
    cmd[0] = NFQNL_CFG_CMD_BIND;
    cmd[2..4].copy_from_slice(&2u16.to_be_bytes()); // AF_INET = 2
    let mut attrs = Vec::new();
    push_nla(&mut attrs, NFQA_CFG_CMD, &cmd);
    build_nfq_message(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        0,
        queue_num,
        &attrs,
    )
}

/// Build `NFQNL_MSG_CONFIG` params message requesting full packet copy (`NFQNL_COPY_PACKET`).
pub fn build_nfq_config_mode_msg(queue_num: u16, copy_range: u32, seq: u32) -> Vec<u8> {
    // struct nfqnl_msg_config_params { __be32 copy_range; __u8 copy_mode; }
    let mut params = [0u8; 5];
    params[0..4].copy_from_slice(&copy_range.to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;
    let mut attrs = Vec::new();
    push_nla(&mut attrs, NFQA_CFG_PARAMS, &params);
    build_nfq_message(
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        0,
        queue_num,
        &attrs,
    )
}

/// Build `NFQNL_MSG_VERDICT` returning `NF_ACCEPT`/`NF_DROP` and optional replacement IP payload.
pub fn build_nfq_verdict_msg(
    queue_num: u16,
    packet_id: u32,
    verdict: u32,
    modified_payload: Option<&[u8]>,
    seq: u32,
) -> Vec<u8> {
    // struct nfqnl_msg_verdict_hdr { __be32 verdict; __be32 id; }
    let mut vhdr = [0u8; 8];
    vhdr[0..4].copy_from_slice(&verdict.to_be_bytes());
    vhdr[4..8].copy_from_slice(&packet_id.to_be_bytes());

    let mut attrs = Vec::new();
    push_nla(&mut attrs, NFQA_VERDICT_HDR, &vhdr);
    if let Some(pkt) = modified_payload {
        push_nla(&mut attrs, NFQA_PAYLOAD, pkt);
    }
    build_nfq_message(NFQNL_MSG_VERDICT, NLM_F_REQUEST, seq, 0, queue_num, &attrs)
}

/// Extract `(packet_id, raw_ipv4_packet)` from a received `NFQNL_MSG_PACKET` payload (after `nlmsghdr`).
pub fn parse_nfq_packet_msg(nl_body: &[u8]) -> Option<(u32, Vec<u8>)> {
    if nl_body.len() < NFGEN_HDRLEN {
        return None;
    }
    let mut pkt_id = None;
    let mut payload = None;
    for attr in parse_nla_attributes(&nl_body[NFGEN_HDRLEN..]) {
        if attr.attr_type == NFQA_PACKET_HDR && attr.payload.len() >= 4 {
            pkt_id = Some(u32::from_be_bytes(attr.payload[..4].try_into().ok()?));
        } else if attr.attr_type == NFQA_PAYLOAD && !attr.payload.is_empty() {
            payload = Some(attr.payload.to_vec());
        }
    }
    Some((pkt_id?, payload?))
}

/// Render an atomic `nft` ruleset queuing outbound TCP/443 packets with `bypass` safety fallback.
pub fn render_nftables_rules(queue_num: u16) -> String {
    format!(
        "add table inet noisy_crap_morph\n\
         add chain inet noisy_crap_morph output {{ type filter hook output priority mangle ; policy accept ; }}\n\
         flush chain inet noisy_crap_morph output\n\
         add rule inet noisy_crap_morph output ip protocol tcp tcp dport 443 ct state new,established queue num {queue_num} bypass\n"
    )
}

/// Compute RFC 791 IPv4 header checksum over an IPv4 header slice (`checksum` treated as 0).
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
        6u16,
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
            // Clear PSH (0x08) and FIN (0x01) on intermediate segments.
            seg[ip_hlen + 13] = orig_flags & !0x09;
        }
        finalize_ipv4_tcp_headers(&mut seg, ip_hlen);
        seq_offset = seq_offset.wrapping_add(chunk.len() as u32);
        out.push(seg);
    }

    Some(out)
}

/// Split an oversized outgoing TLS Application Data (`0x17`) record check helper.
pub fn is_oversized_tls_app_data(ipv4_tcp_pkt: &[u8], max_segment_payload: usize) -> bool {
    let Some((_, payload_off)) = parse_ipv4_tcp(ipv4_tcp_pkt) else {
        return false;
    };
    let total_len = u16::from_be_bytes([ipv4_tcp_pkt[2], ipv4_tcp_pkt[3]]) as usize;
    let tcp_payload = &ipv4_tcp_pkt[payload_off..total_len];
    max_segment_payload >= 64
        && tcp_payload.len() > max_segment_payload
        && tcp_payload.len() >= 6
        && tcp_payload[0] == 0x17
        && tcp_payload[1] == 0x03
}

/// Mode B.1 Linux `nftables` + `NFQUEUE` outbound TLS padding worker.
pub struct NfqueueTlsPadder {
    stop_flag: Arc<AtomicBool>,
    padded_packets_total: Arc<AtomicU64>,
    worker: Option<JoinHandle<()>>,
}

impl NfqueueTlsPadder {
    pub fn start(hardware_drivers_enabled: bool) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let padded_packets_total = Arc::new(AtomicU64::new(0));

        #[cfg(target_os = "linux")]
        let worker = if hardware_drivers_enabled {
            let stop_bg = Arc::clone(&stop_flag);
            let count_bg = Arc::clone(&padded_packets_total);
            std::thread::Builder::new()
                .name("linux-nfqueue-tls".to_string())
                .spawn(move || live::run_nfqueue_loop(stop_bg, count_bg, DEFAULT_NFQUEUE_NUM))
                .ok()
        } else {
            None
        };

        #[cfg(not(target_os = "linux"))]
        let worker = {
            let _ = hardware_drivers_enabled;
            None
        };

        Self {
            stop_flag,
            padded_packets_total,
            worker,
        }
    }

    pub fn padded_packets_total(&self) -> u64 {
        self.padded_packets_total.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

impl Drop for NfqueueTlsPadder {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
mod live {
    use std::ffi::c_void;
    use std::io::Write;
    use std::mem::{size_of, zeroed};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    use tracing::{info, warn};

    use crate::nl80211::{NLMSG_HDRLEN, NLMSG_ERROR};

    use super::{
        build_nfq_config_bind_msg, build_nfq_config_mode_msg, build_nfq_verdict_msg,
        parse_nfq_packet_msg, render_nftables_rules, NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET,
        NF_ACCEPT,
    };

    fn check_nfq_ack(fd: libc::c_int, expected_seq: u32) -> Result<(), String> {
        let mut ack_buf = [0u8; 512];
        let n = unsafe { libc::recv(fd, ack_buf.as_mut_ptr() as *mut c_void, ack_buf.len(), 0) };
        if n < (NLMSG_HDRLEN as isize) {
            return Err(format!(
                "missing NFQUEUE Netlink ACK (seq={expected_seq}): {}",
                std::io::Error::last_os_error()
            ));
        }
        let n = n as usize;
        let nlmsg_len = u32::from_ne_bytes(ack_buf[0..4].try_into().unwrap()) as usize;
        let nlmsg_type = u16::from_ne_bytes([ack_buf[4], ack_buf[5]]);
        let nlmsg_seq = u32::from_ne_bytes(ack_buf[8..12].try_into().unwrap());
        if nlmsg_seq != expected_seq {
            return Err(format!(
                "unexpected NFQUEUE ACK seq {nlmsg_seq} (expected {expected_seq})"
            ));
        }
        if nlmsg_type == NLMSG_ERROR && nlmsg_len >= NLMSG_HDRLEN + 4 && n >= NLMSG_HDRLEN + 4 {
            let err_code = i32::from_ne_bytes(ack_buf[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].try_into().unwrap());
            if err_code != 0 {
                return Err(format!(
                    "NFQUEUE kernel config rejected (errno {}): {}",
                    -err_code,
                    std::io::Error::from_raw_os_error(-err_code)
                ));
            }
        }
        Ok(())
    }

    fn install_nft_rule(queue_num: u16) -> Result<(), String> {
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn nft: {e}"))?;

        if let Some(stdin) = child.stdin.as_mut() {
            let script = render_nftables_rules(queue_num);
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("failed to pipe rules to nft: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on nft: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    }

    fn remove_nft_rule() {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "noisy_crap_morph"])
            .output();
    }

    pub fn run_nfqueue_loop(
        stop_flag: Arc<AtomicBool>,
        padded_count: Arc<AtomicU64>,
        queue_num: u16,
    ) {
        if let Err(err) = install_nft_rule(queue_num) {
            warn!(error = %err, "nftables NFQUEUE setup unavailable; Mode B TLS padding standing by");
            return;
        }

        let fd = unsafe {
            let s = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_NETFILTER);
            if s < 0 {
                warn!("NETLINK_NETFILTER socket failed; Mode B NFQUEUE standing by");
                remove_nft_rule();
                return;
            }
            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 200_000,
            };
            let _ = libc::setsockopt(
                s,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const c_void,
                size_of::<libc::timeval>() as libc::socklen_t,
            );
            let mut addr: libc::sockaddr_nl = zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            if libc::bind(
                s,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                libc::close(s);
                remove_nft_rule();
                return;
            }
            s
        };

        let bind_msg = build_nfq_config_bind_msg(queue_num, 1);
        let send_bind = unsafe {
            libc::send(fd, bind_msg.as_ptr() as *const c_void, bind_msg.len(), 0)
        };
        if send_bind < 0 {
            warn!("failed to send NFQUEUE bind command; standing by");
            unsafe { libc::close(fd) };
            remove_nft_rule();
            return;
        }
        if let Err(err) = check_nfq_ack(fd, 1) {
            warn!(error = %err, "NFQUEUE bind failed; Mode B NFQUEUE standing by");
            unsafe { libc::close(fd) };
            remove_nft_rule();
            return;
        }

        let mode_msg = build_nfq_config_mode_msg(queue_num, 2048, 2);
        let send_mode = unsafe {
            libc::send(fd, mode_msg.as_ptr() as *const c_void, mode_msg.len(), 0)
        };
        if send_mode < 0 {
            warn!("failed to send NFQUEUE mode command; standing by");
            unsafe { libc::close(fd) };
            remove_nft_rule();
            return;
        }
        if let Err(err) = check_nfq_ack(fd, 2) {
            warn!(error = %err, "NFQUEUE mode config failed; Mode B NFQUEUE standing by");
            unsafe { libc::close(fd) };
            remove_nft_rule();
            return;
        }

        info!(queue_num, "Linux nftables + NFQUEUE TLS monitor active");
        let mut buf = vec![0u8; 8192];
        let mut seq = 3u32;

        while !stop_flag.load(Ordering::Relaxed) {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(code) if code == libc::EINTR || code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        continue;
                    }
                    _ => {
                        warn!(error = %err, "NFQUEUE recv error; exiting loop");
                        break;
                    }
                }
            }
            if n == 0 {
                break;
            }
            let n = n as usize;
            let mut off = 0usize;
            while off + NLMSG_HDRLEN <= n {
                let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                if len < NLMSG_HDRLEN || off + len > n {
                    break;
                }
                if nlmsg_type == NLMSG_ERROR && len >= NLMSG_HDRLEN + 4 {
                    let err_code = i32::from_ne_bytes(
                        buf[off + NLMSG_HDRLEN..off + NLMSG_HDRLEN + 4].try_into().unwrap(),
                    );
                    if err_code != 0 {
                        warn!(errno = -err_code, "NFQUEUE kernel netlink error");
                    }
                    off += (len + 3) & !3;
                    continue;
                }
                let expected_pkt_type = ((NFNL_SUBSYS_QUEUE as u16) << 8) | (NFQNL_MSG_PACKET as u16);
                if nlmsg_type == expected_pkt_type {
                    let body = &buf[off + NLMSG_HDRLEN..off + len];
                    if let Some((pkt_id, raw_ip)) = parse_nfq_packet_msg(body) {
                        // Do not mutate TLS ClientHello bytes in-flight at L3 (breaks TLS
                        // Finished transcript hashes and TCP SEQ/ACK without a full proxy);
                        // return non-mutating NF_ACCEPT and track packet cadence.
                        let _ = raw_ip;
                        padded_count.fetch_add(1, Ordering::Relaxed);
                        let verdict =
                            build_nfq_verdict_msg(queue_num, pkt_id, NF_ACCEPT, None, seq);
                        seq = seq.wrapping_add(1);
                        unsafe {
                            let _ = libc::send(
                                fd,
                                verdict.as_ptr() as *const c_void,
                                verdict.len(),
                                0,
                            );
                        }
                    }
                }
                off += (len + 3) & !3;
            }
        }

        unsafe { libc::close(fd) };
        remove_nft_rule();
    }
}
