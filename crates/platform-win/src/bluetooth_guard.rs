use std::sync::Mutex;

use async_trait::async_trait;
use noisy_crap_core::{BluetoothGuard, PlatformResult};
use noisy_crap_ipc::{
    BluetoothCapabilities, BluetoothConfig, BluetoothRadioState, BluetoothStatus,
};
use tracing::debug;

#[derive(Debug, Default)]
struct State {
    config: BluetoothConfig,
    asleep: bool,
    pairing_remaining_secs: Option<u64>,
}

/// Windows Release 1 Bluetooth Guard stub (WinRT Bluetooth APIs added in Stage 1.4).
#[derive(Debug, Default)]
pub struct WinBluetoothGuard {
    state: Mutex<State>,
}

#[async_trait]
impl BluetoothGuard for WinBluetoothGuard {
    async fn apply_policy(&self, config: BluetoothConfig) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(?config, "WinBluetoothGuard::apply_policy (stub)");
        guard.config = config;
        Ok(())
    }

    async fn allow_temporary_pairing(&self, duration_secs: u64) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(duration_secs, "WinBluetoothGuard::allow_temporary_pairing (stub)");
        guard.asleep = false;
        guard.pairing_remaining_secs = Some(duration_secs);
        Ok(())
    }

    async fn set_radio_sleep(&self, asleep: bool) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(asleep, "WinBluetoothGuard::set_radio_sleep (stub)");
        guard.asleep = asleep;
        if asleep {
            guard.pairing_remaining_secs = None;
        }
        Ok(())
    }

    async fn status(&self) -> PlatformResult<BluetoothStatus> {
        let guard = self.state.lock().unwrap();
        let radio_state = if guard.asleep {
            BluetoothRadioState::OffOrAsleep
        } else if guard.pairing_remaining_secs.is_some() {
            BluetoothRadioState::PairingWindowOpen
        } else {
            BluetoothRadioState::CloakedNonDiscoverable
        };
        let pairing_open = guard.pairing_remaining_secs.is_some();
        Ok(BluetoothStatus {
            radio_state,
            discoverable: pairing_open || !guard.config.auto_cloak,
            connectable: pairing_open || !guard.config.auto_cloak,
            le_secure_connections_enforced: guard.config.enforce_le_secure_connections,
            active_connections: 0,
            idle_seconds: 0,
            pairing_window_remaining_secs: guard.pairing_remaining_secs,
        })
    }

    fn capabilities(&self) -> BluetoothCapabilities {
        BluetoothCapabilities {
            cloak_supported: true,
            radio_sleep_supported: true,
            le_secure_connections_enforcement: true,
            backend_name: "windows-winrt-bluetooth-stub".to_string(),
        }
    }
}
