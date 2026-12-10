use thiserror::Error;

/// Unified error returned by Windows and Linux platform backend implementations.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("elevated privileges required: {0}")]
    PermissionDenied(String),
    #[error("required hardware or adapter unavailable: {0}")]
    HardwareUnavailable(String),
    #[error("capability unsupported on this OS or driver: {0}")]
    UnsupportedCapability(String),
    #[error("OS driver or API rejected operation: {0}")]
    DriverRejected(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal backend error: {0}")]
    Internal(String),
}

pub type PlatformResult<T> = Result<T, PlatformError>;
