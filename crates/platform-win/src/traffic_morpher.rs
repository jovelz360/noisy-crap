use std::sync::Mutex;

use async_trait::async_trait;
use noisy_crap_core::{PlatformResult, TrafficMorpher};
use noisy_crap_ipc::{
    TrafficCapabilities, TrafficMorphConfig, TrafficMorphMode, TrafficMorphStatus,
};
use tracing::debug;

#[derive(Debug, Default)]
struct State {
    config: TrafficMorphConfig,
    active: bool,
}

/// Windows Release 1 Traffic Morpher stub (`wintun`+`boringtun` & `WinDivert` added in Stage 1.5).
#[derive(Debug, Default)]
pub struct WinTrafficMorpher {
    state: Mutex<State>,
}

#[async_trait]
impl TrafficMorpher for WinTrafficMorpher {
    async fn apply_config(&self, config: TrafficMorphConfig) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(?config, "WinTrafficMorpher::apply_config (stub)");
        guard.config = config;
        Ok(())
    }

    async fn start(&self) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!("WinTrafficMorpher::start (stub)");
        guard.active = true;
        Ok(())
    }

    async fn stop(&self) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!("WinTrafficMorpher::stop (stub)");
        guard.active = false;
        Ok(())
    }

    fn notify_activity_hint(&self) {
        debug!("WinTrafficMorpher::notify_activity_hint (stub)");
    }

    async fn status(&self) -> PlatformResult<TrafficMorphStatus> {
        let guard = self.state.lock().unwrap();
        Ok(TrafficMorphStatus {
            active: guard.active,
            mode: guard.config.mode,
            tunnel_connected: guard.active
                && guard.config.mode == TrafficMorphMode::VpsWireGuard
                && guard.config.vps_peer.is_some(),
            real_kbps: 0.0,
            chaff_kbps: 0.0,
            padded_packets_total: 0,
            chaff_packets_total: 0,
        })
    }

    fn capabilities(&self) -> TrafficCapabilities {
        TrafficCapabilities {
            vps_wireguard_supported: true,
            serverless_tls_padding_supported: true,
            serverless_decoy_supported: true,
            backend_name: "windows-wintun-windivert-stub".to_string(),
        }
    }
}
