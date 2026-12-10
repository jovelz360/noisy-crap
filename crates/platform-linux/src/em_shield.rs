use async_trait::async_trait;
use noisy_crap_core::{EmShield, PlatformError, PlatformResult};
use noisy_crap_ipc::{EmCapabilities, EmShieldConfig, EmShieldStatus, OverlayTarget};

fn unsupported() -> PlatformError {
    PlatformError::UnsupportedCapability("Linux backend scheduled for Release 2".to_string())
}

/// Linux Release 2 EM Shield stub (Wayland/X11 GLSL overlay + `sched_setaffinity` bus masking).
#[derive(Debug, Default)]
pub struct LinuxEmShield;

#[async_trait]
impl EmShield for LinuxEmShield {
    async fn apply_config(&self, _config: EmShieldConfig) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn set_target(&self, _target: OverlayTarget) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn set_active(&self, _active: bool) -> PlatformResult<()> {
        Err(unsupported())
    }

    async fn status(&self) -> PlatformResult<EmShieldStatus> {
        Ok(EmShieldStatus::default())
    }

    fn capabilities(&self) -> EmCapabilities {
        EmCapabilities {
            overlay_supported: true,
            window_targeted_overlay: true,
            bus_masking_supported: true,
            backend_name: "linux-wayland-x11-glsl-stub".to_string(),
        }
    }
}
