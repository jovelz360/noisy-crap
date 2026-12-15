use rand::RngCore;
use thiserror::Error;

/// Magic byte identifying Zero-Silhouette Mode A padded/chaff frames inside the WireGuard tunnel.
pub const CHAFF_MAGIC: u8 = 0x5A; // 'Z'

/// Frame carries an actual encapsulated packet.
pub const FLAG_REAL: u8 = 0x01;

/// Frame carries CSPRNG dummy chaff to be silently discarded by `vps-chaff-stripper`.
pub const FLAG_CHAFF: u8 = 0x02;

/// Fixed 4-byte header: `[Magic (1B) | Flags (1B) | Real Len (2B Big Endian)]`.
pub const CHAFF_HEADER_LEN: usize = 4;

/// Default fixed packet size buckets (bytes) for Mode A traffic morphing.
/// With 28B inner IPv4/UDP + 32B WireGuard + outer IPv4/IPv6 headers, 1360B stays under 1500B Ethernet MTU.
pub const DEFAULT_BUCKETS: [u16; 2] = [512, 1360];

/// Maximum safe Mode A bucket size (bytes) so `bucket + 28B inner IPv4/UDP <= 1420B` WireGuard MTU.
pub const MAX_BUCKET_BYTES: u16 = 1392;

/// Inner tunnel UDP port carrying Zero-Silhouette fixed-bucket chaff/real frames.
pub const CHAFF_INNER_UDP_PORT: u16 = 51821;

/// Compute the standard RFC 791 IPv4 header checksum.
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        // Skip checksum field bytes 10..12 if caller passes raw 20B+ header with zeroed checksum
        let word = u16::from_be_bytes([header[i], header[i + 1]]) as u32;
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

/// Encapsulate a fixed-size Mode A frame inside a valid IPv4/UDP packet so `boringtun`
/// routes it seamlessly across the WireGuard tunnel.
pub fn wrap_chaff_in_ipv4_udp(
    frame: &[u8],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    let udp_len = u16::try_from(8usize.saturating_add(frame.len()))
        .expect("Mode A inner UDP length exceeds 65535");
    let total_len = u16::try_from(20usize.saturating_add(udp_len as usize))
        .expect("Mode A inner IPv4 packet length exceeds 65535");
    let mut pkt = vec![0u8; total_len as usize];

    // IPv4 header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes()); // Identification
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // Protocol: UDP
    pkt[10..12].copy_from_slice(&0u16.to_be_bytes());
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    let csum = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    // UDP header (8 bytes; checksum 0 allowed for IPv4 UDP)
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[26..28].copy_from_slice(&0u16.to_be_bytes());
    pkt[28..].copy_from_slice(frame);
    pkt
}

/// Extract the UDP payload carrying a Mode A frame from an inner IPv4/UDP packet.
pub fn unwrap_chaff_from_ipv4_udp(ip_pkt: &[u8]) -> Option<&[u8]> {
    if ip_pkt.len() < 28 {
        return None;
    }
    if (ip_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip_pkt.len() < ihl + 8 {
        return None;
    }
    if ip_pkt[9] != 17 {
        return None;
    }
    // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset)
    let frag_field = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]);
    if (frag_field & 0x3FFF) != 0 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    if total_len < ihl + 8 || total_len > ip_pkt.len() {
        return None;
    }
    let dst_port = u16::from_be_bytes([ip_pkt[ihl + 2], ip_pkt[ihl + 3]]);
    if dst_port != CHAFF_INNER_UDP_PORT {
        return None;
    }
    let udp_len = u16::from_be_bytes([ip_pkt[ihl + 4], ip_pkt[ihl + 5]]) as usize;
    if udp_len < 8 || ihl + udp_len > total_len {
        return None;
    }
    Some(&ip_pkt[ihl + 8..ihl + udp_len])
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChaffError {
    #[error("no bucket sizes configured")]
    EmptyBuckets,
    #[error("bucket size {0} is smaller than {CHAFF_HEADER_LEN}-byte header")]
    BucketTooSmall(u16),
    #[error("bucket size {0} exceeds max safe MTU bucket ({MAX_BUCKET_BYTES} bytes)")]
    BucketTooLarge(u16),
    #[error("payload length {payload_len} exceeds largest bucket capacity ({max_capacity})")]
    PayloadTooLarge {
        payload_len: usize,
        max_capacity: usize,
    },
    #[error("frame shorter than {CHAFF_HEADER_LEN}-byte chaff header")]
    FrameTooShort,
    #[error("invalid chaff magic byte: 0x{0:02x}")]
    InvalidMagic(u8),
    #[error("unknown chaff frame flag: 0x{0:02x}")]
    InvalidFlag(u8),
    #[error("declared payload length {declared} exceeds available frame bytes {available}")]
    TruncatedPayload { declared: usize, available: usize },
}

/// Decoded Mode A inner tunnel frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedChaffFrame {
    Real(Vec<u8>),
    Chaff,
}

/// Select the smallest configured bucket that fits `CHAFF_HEADER_LEN + payload_len`.
pub fn select_bucket(payload_len: usize, buckets: &[u16]) -> Result<u16, ChaffError> {
    if buckets.is_empty() {
        return Err(ChaffError::EmptyBuckets);
    }
    let required = CHAFF_HEADER_LEN.saturating_add(payload_len);
    let mut sorted = buckets.to_vec();
    sorted.sort_unstable();

    for &bucket in &sorted {
        if (bucket as usize) < CHAFF_HEADER_LEN {
            return Err(ChaffError::BucketTooSmall(bucket));
        }
        if bucket > MAX_BUCKET_BYTES {
            return Err(ChaffError::BucketTooLarge(bucket));
        }
        if (bucket as usize) >= required {
            return Ok(bucket);
        }
    }

    let max_bucket = *sorted.last().unwrap_or(&0) as usize;
    Err(ChaffError::PayloadTooLarge {
        payload_len,
        max_capacity: max_bucket.saturating_sub(CHAFF_HEADER_LEN),
    })
}

/// Encapsulate `payload` into a fixed-size bucket padded with CSPRNG bytes.
pub fn encode_real_frame(
    payload: &[u8],
    buckets: &[u16],
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, ChaffError> {
    let bucket = select_bucket(payload.len(), buckets)? as usize;
    let real_len = u16::try_from(payload.len()).map_err(|_| ChaffError::PayloadTooLarge {
        payload_len: payload.len(),
        max_capacity: u16::MAX as usize,
    })?;

    let mut frame = vec![0u8; bucket];
    frame[0] = CHAFF_MAGIC;
    frame[1] = FLAG_REAL;
    frame[2..4].copy_from_slice(&real_len.to_be_bytes());
    let payload_end = CHAFF_HEADER_LEN + payload.len();
    frame[CHAFF_HEADER_LEN..payload_end].copy_from_slice(payload);
    if payload_end < bucket {
        rng.fill_bytes(&mut frame[payload_end..]);
    }
    Ok(frame)
}

/// Generate a fixed-size CSPRNG chaff frame for idle-gap injection.
pub fn encode_chaff_frame(bucket_size: u16, rng: &mut impl RngCore) -> Result<Vec<u8>, ChaffError> {
    if (bucket_size as usize) < CHAFF_HEADER_LEN {
        return Err(ChaffError::BucketTooSmall(bucket_size));
    }
    if bucket_size > MAX_BUCKET_BYTES {
        return Err(ChaffError::BucketTooLarge(bucket_size));
    }
    let mut frame = vec![0u8; bucket_size as usize];
    frame[0] = CHAFF_MAGIC;
    frame[1] = FLAG_CHAFF;
    frame[2..4].copy_from_slice(&0u16.to_be_bytes());
    rng.fill_bytes(&mut frame[CHAFF_HEADER_LEN..]);
    Ok(frame)
}

/// Decode a Mode A tunnel frame, stripping chaff or recovering the original payload.
pub fn decode_chaff_frame(frame: &[u8]) -> Result<DecodedChaffFrame, ChaffError> {
    if frame.len() < CHAFF_HEADER_LEN {
        return Err(ChaffError::FrameTooShort);
    }
    if frame[0] != CHAFF_MAGIC {
        return Err(ChaffError::InvalidMagic(frame[0]));
    }
    match frame[1] {
        FLAG_CHAFF => Ok(DecodedChaffFrame::Chaff),
        FLAG_REAL => {
            let declared = u16::from_be_bytes([frame[2], frame[3]]) as usize;
            let available = frame.len() - CHAFF_HEADER_LEN;
            if declared > available {
                return Err(ChaffError::TruncatedPayload {
                    declared,
                    available,
                });
            }
            Ok(DecodedChaffFrame::Real(
                frame[CHAFF_HEADER_LEN..CHAFF_HEADER_LEN + declared].to_vec(),
            ))
        }
        other => Err(ChaffError::InvalidFlag(other)),
    }
}
