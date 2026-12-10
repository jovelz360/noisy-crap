pub mod bluetooth_guard;
pub mod em_shield;
pub mod rf_controller;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_core::PlatformBackend;

pub use bluetooth_guard::WinBluetoothGuard;
pub use em_shield::WinEmShield;
pub use rf_controller::WinRfController;
pub use traffic_morpher::WinTrafficMorpher;
pub use window_watcher::WinWindowWatcher;

/// Construct the Windows Release 1 `PlatformBackend`.
pub fn build_windows_backend() -> PlatformBackend {
    PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(WinEmShield::default()),
        rf_controller: Arc::new(WinRfController::default()),
        traffic_morpher: Arc::new(WinTrafficMorpher::default()),
        bluetooth_guard: Arc::new(WinBluetoothGuard::default()),
        window_watcher: Arc::new(WinWindowWatcher::default()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noisy_crap_core::PlatformError;
    use noisy_crap_ipc::{
        BluetoothConfig, BluetoothRadioState, EmShieldConfig, PowerStep, TrafficMorphConfig,
        TxPowerGranularity, TxPowerTarget, WifiBandPreference,
    };

    #[tokio::test]
    async fn windows_stubs_update_state_and_advertise_capabilities() {
        let backend = build_windows_backend();
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "windows");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::CoarseSteps);

        backend
            .em_shield
            .apply_config(EmShieldConfig::default())
            .await
            .unwrap();
        backend.em_shield.set_active(true).await.unwrap();
        let em_status = backend.em_shield.status().await.unwrap();
        assert!(em_status.overlay_active);
        assert!(em_status.lsb_dithering_active);

        backend
            .rf_controller
            .set_band_preference(WifiBandPreference::Band5GhzOnly)
            .await
            .unwrap();
        let tx = backend
            .rf_controller
            .set_tx_power(TxPowerTarget::Step(PowerStep::Lowest))
            .await
            .unwrap();
        assert_eq!(tx.step, PowerStep::Lowest);
        assert!(matches!(
            backend.rf_controller.set_tx_power(TxPowerTarget::ExactDbm(5)).await,
            Err(PlatformError::UnsupportedCapability(_))
        ));

        backend
            .bluetooth_guard
            .apply_policy(BluetoothConfig::default())
            .await
            .unwrap();
        backend
            .bluetooth_guard
            .allow_temporary_pairing(30)
            .await
            .unwrap();
        assert_eq!(
            backend.bluetooth_guard.status().await.unwrap().radio_state,
            BluetoothRadioState::PairingWindowOpen
        );

        backend
            .traffic_morpher
            .apply_config(TrafficMorphConfig::default())
            .await
            .unwrap();
        backend.traffic_morpher.start().await.unwrap();
        assert!(backend.traffic_morpher.status().await.unwrap().active);
        backend.traffic_morpher.stop().await.unwrap();
        assert!(!backend.traffic_morpher.status().await.unwrap().active);

        let active = backend.window_watcher.active_window().await;
        assert!(active.is_ok());
        let rx = backend.window_watcher.subscribe().await;
        assert!(rx.is_ok());
    }
}
