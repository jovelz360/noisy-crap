use std::sync::Mutex;

use async_trait::async_trait;
use noisy_crap_core::{EmShield, PlatformResult};
use noisy_crap_ipc::{EmCapabilities, EmShieldConfig, EmShieldStatus, OverlayTarget};
use tracing::debug;

#[derive(Debug, Default)]
struct State {
    config: EmShieldConfig,
    active: bool,
    target: Option<OverlayTarget>,
}

/// Windows Release 1 EM Shield stub (Direct3D 11 HLSL overlay + DRAM/L3 bus masking added in Stage 1.3).
#[derive(Debug, Default)]
pub struct WinEmShield {
    state: Mutex<State>,
}

#[async_trait]
impl EmShield for WinEmShield {
    async fn apply_config(&self, config: EmShieldConfig) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(?config, "WinEmShield::apply_config (stub)");
        guard.config = config;
        Ok(())
    }

    async fn set_target(&self, target: OverlayTarget) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(?target, "WinEmShield::set_target (stub)");
        guard.target = Some(target);
        Ok(())
    }

    async fn set_active(&self, active: bool) -> PlatformResult<()> {
        let mut guard = self.state.lock().unwrap();
        debug!(active, "WinEmShield::set_active (stub)");
        guard.active = active;
        Ok(())
    }

    async fn status(&self) -> PlatformResult<EmShieldStatus> {
        let guard = self.state.lock().unwrap();
        Ok(EmShieldStatus {
            overlay_active: guard.active,
            target_mode: guard.config.target_mode,
            overlay_fps: if guard.active { 60.0 } else { 0.0 },
            lsb_dithering_active: guard.active && guard.config.lsb_dithering_enabled,
            edge_softening_active: guard.active && guard.config.edge_softening_enabled,
            bus_masking_active: guard.active && guard.config.bus_masking_enabled,
            bus_masking_cpu_percent: 0.0,
        })
    }

    fn capabilities(&self) -> EmCapabilities {
        EmCapabilities {
            overlay_supported: true,
            window_targeted_overlay: true,
            bus_masking_supported: true,
            backend_name: "windows-d3d11-hlsl-stub".to_string(),
        }
    }
}
