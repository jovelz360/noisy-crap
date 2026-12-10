use async_trait::async_trait;
use noisy_crap_ipc::{EmCapabilities, EmShieldConfig, EmShieldStatus, OverlayTarget};

use crate::error::PlatformResult;

/// Pillar 1: Anti-Van Eck GPU Soft TEMPEST overlay and Reverse-AirHopper bus masking.
#[async_trait]
pub trait EmShield: Send + Sync {
    /// Apply shader parameters (LSB dithering, edge softening) and bus-masking duty cycle.
    async fn apply_config(&self, config: EmShieldConfig) -> PlatformResult<()>;

    /// Update the overlay target (active sensitive window rect/handle or full display).
    async fn set_target(&self, target: OverlayTarget) -> PlatformResult<()>;

    /// Fast arm/disarm hook invoked by the Policy Engine on Level 2 transitions.
    async fn set_active(&self, active: bool) -> PlatformResult<()>;

    /// Snapshot current overlay FPS, active layers, and bus-masking thread load.
    async fn status(&self) -> PlatformResult<EmShieldStatus>;

    fn capabilities(&self) -> EmCapabilities;
}
