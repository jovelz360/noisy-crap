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
pub const DEFAULT_BUCKETS: [u16; 2] = [512, 1400];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChaffError {
    #[error("no bucket sizes configured")]
    EmptyBuckets,
    #[error("bucket size {0} is smaller than {CHAFF_HEADER_LEN}-byte header")]
    BucketTooSmall(u16),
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
