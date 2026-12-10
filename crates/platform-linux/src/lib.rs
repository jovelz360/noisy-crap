pub mod bluetooth_guard;
pub mod em_shield;
pub mod rf_controller;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_core::PlatformBackend;

pub use bluetooth_guard::LinuxBluetoothGuard;
pub use em_shield::LinuxEmShield;
pub use rf_controller::LinuxRfController;
pub use traffic_morpher::LinuxTrafficMorpher;
pub use window_watcher::LinuxWindowWatcher;

/// Construct the Linux Release 2 `PlatformBackend` stub.
pub fn build_linux_backend() -> PlatformBackend {
    PlatformBackend {
        os_name: "linux".to_string(),
        em_shield: Arc::new(LinuxEmShield),
        rf_controller: Arc::new(LinuxRfController),
        traffic_morpher: Arc::new(LinuxTrafficMorpher),
        bluetooth_guard: Arc::new(LinuxBluetoothGuard),
        window_watcher: Arc::new(LinuxWindowWatcher::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noisy_crap_core::PlatformError;
    use noisy_crap_ipc::{EmShieldConfig, TxPowerGranularity};

    #[tokio::test]
    async fn linux_stub_reports_release2_capabilities_and_errors() {
        let backend = build_linux_backend();
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "linux");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::ExactDbm);
        assert_eq!(caps.rf.min_dbm, Some(1));
        assert_eq!(caps.rf.max_dbm, Some(20));

        assert!(matches!(
            backend.em_shield.apply_config(EmShieldConfig::default()).await,
            Err(PlatformError::UnsupportedCapability(_))
        ));
        assert!(backend.em_shield.status().await.is_ok());
    }
}
