use async_trait::async_trait;
use noisy_crap_core::{BluetoothGuard, PlatformError, PlatformResult};
use noisy_crap_ipc::{BluetoothCapabilities, BluetoothConfig, BluetoothStatus};

fn unsupported() -> PlatformError {
    PlatformError::UnsupportedCapability("Linux backend scheduled for Release 2".to_string())
}

/// Linux Release 2 Bluetooth Guard stub (BlueZ D-Bus + raw HCI key-entropy enforcement).
#[derive(Debug, Default)]
pub struct LinuxBluetoothGuard;

#[async_trait]
impl BluetoothGuard for LinuxBluetoothGuard {
    async fn apply_policy(&self, _config: BluetoothConfig) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn allow_temporary_pairing(&self, _duration_secs: u64) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn set_radio_sleep(&self, _asleep: bool) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn status(&self) -> PlatformResult<BluetoothStatus> {
        Ok(BluetoothStatus::default())
    }

    fn capabilities(&self) -> BluetoothCapabilities {
        BluetoothCapabilities {
            cloak_supported: true,
            radio_sleep_supported: true,
            le_secure_connections_enforcement: true,
            backend_name: "linux-bluez-hci-stub".to_string(),
        }
    }
}
