use std::sync::Mutex;

use async_trait::async_trait;
use noisy_crap_core::{EmShield, PlatformResult};
use noisy_crap_ipc::{EmCapabilities, EmShieldConfig, EmShieldStatus, OverlayTarget};
use tracing::{debug, info};

use crate::bus_masking::BusMaskingEngine;
use crate::d3d11_overlay::D3D11OverlayEngine;

#[derive(Debug)]
struct State {
    config: EmShieldConfig,
    active: bool,
    target: OverlayTarget,
}

impl Default for State {
    fn default() -> Self {
        Self {
            config: EmShieldConfig::default(),
            active: false,
            target: OverlayTarget::FullDisplay,
        }
    }
}

/// Windows Release 1 EM Shield: Direct3D 11 HLSL Soft TEMPEST overlay + Reverse-AirHopper bus masking.
pub struct WinEmShield {
    state: Mutex<State>,
    overlay: Mutex<Option<D3D11OverlayEngine>>,
    bus_masking: BusMaskingEngine,
}

impl WinEmShield {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            overlay: Mutex::new(None),
            bus_masking: BusMaskingEngine::new(),
        }
    }

    fn sync_bus_masking(&self, active: bool, config: &EmShieldConfig) {
        let should_arm = active && config.bus_masking_enabled;
        self.bus_masking
            .set_policy(should_arm, config.bus_masking_intensity);
    }
}

impl Default for WinEmShield {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EmShield for WinEmShield {
    async fn apply_config(&self, config: EmShieldConfig) -> PlatformResult<()> {
        let active = {
            let mut guard = self.state.lock().unwrap();
            debug!(?config, "WinEmShield::apply_config");
            guard.config = config.clone();
            guard.active
        };

        if let Some(overlay) = self.overlay.lock().unwrap().as_ref() {
            overlay.apply_config(config.clone());
        }
        self.sync_bus_masking(active, &config);
        Ok(())
    }

    async fn set_target(&self, target: OverlayTarget) -> PlatformResult<()> {
        {
            let mut guard = self.state.lock().unwrap();
            debug!(?target, "WinEmShield::set_target");
            guard.target = target;
        }
        if let Some(overlay) = self.overlay.lock().unwrap().as_ref() {
            overlay.set_target(target);
        }
        Ok(())
    }

    async fn set_active(&self, active: bool) -> PlatformResult<()> {
        let (config, target) = {
            let guard = self.state.lock().unwrap();
            debug!(active, "WinEmShield::set_active");
            (guard.config.clone(), guard.target)
        };

        if active {
            let mut overlay_slot = self.overlay.lock().unwrap();
            if overlay_slot.is_none() {
                info!("starting D3D11 Soft TEMPEST overlay engine for Level 2");
                let engine = D3D11OverlayEngine::start()?;
                engine.apply_config(config.clone());
                engine.set_target(target);
                *overlay_slot = Some(engine);
            }
            if let Some(overlay) = overlay_slot.as_ref() {
                overlay.apply_config(config.clone());
                overlay.set_target(target);
                overlay.set_active(true);
            }
        } else if let Some(overlay) = self.overlay.lock().unwrap().as_ref() {
            overlay.set_active(false);
        }

        self.state.lock().unwrap().active = active;
        self.sync_bus_masking(active, &config);
        Ok(())
    }

    async fn status(&self) -> PlatformResult<EmShieldStatus> {
        let (active, config) = {
            let guard = self.state.lock().unwrap();
            (guard.active, guard.config.clone())
        };
        let (overlay_active, overlay_fps) = {
            let guard = self.overlay.lock().unwrap();
            match guard.as_ref() {
                Some(ov) => (ov.is_active(), ov.fps()),
                None => (false, 0.0),
            }
        };

        Ok(EmShieldStatus {
            overlay_active,
            target_mode: config.target_mode,
            overlay_fps,
            lsb_dithering_active: active && overlay_active && config.lsb_dithering_enabled,
            edge_softening_active: active && overlay_active && config.edge_softening_enabled,
            bus_masking_active: active && config.bus_masking_enabled && self.bus_masking.is_armed(),
            bus_masking_cpu_percent: self.bus_masking.cpu_percent(),
        })
    }

    fn capabilities(&self) -> EmCapabilities {
        EmCapabilities {
            overlay_supported: true,
            window_targeted_overlay: true,
            bus_masking_supported: true,
            backend_name: "windows-d3d11-hlsl".to_string(),
        }
    }
}
