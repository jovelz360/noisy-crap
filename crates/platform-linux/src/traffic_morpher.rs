use async_trait::async_trait;
use noisy_crap_core::{PlatformError, PlatformResult, TrafficMorpher};
use noisy_crap_ipc::{TrafficCapabilities, TrafficMorphConfig, TrafficMorphStatus};

fn unsupported() -> PlatformError {
    PlatformError::UnsupportedCapability("Linux backend scheduled for Release 2".to_string())
}

/// Linux Release 2 Traffic Morpher stub (native `tun` + `boringtun` and `NFQUEUE`/eBPF).
#[derive(Debug, Default)]
pub struct LinuxTrafficMorpher;

#[async_trait]
impl TrafficMorpher for LinuxTrafficMorpher {
    async fn apply_config(&self, _config: TrafficMorphConfig) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn start(&self) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn stop(&self) -> PlatformResult<()> {
        Err(unsupported())
    }

    fn notify_activity_hint(&self) {}

    async fn status(&self) -> PlatformResult<TrafficMorphStatus> {
        Ok(TrafficMorphStatus::default())
    }

    fn capabilities(&self) -> TrafficCapabilities {
        TrafficCapabilities {
            vps_wireguard_supported: true,
            serverless_tls_padding_supported: true,
            serverless_decoy_supported: true,
            backend_name: "linux-tun-nfqueue-stub".to_string(),
        }
    }
}
