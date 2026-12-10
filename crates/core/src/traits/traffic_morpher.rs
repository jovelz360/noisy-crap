use async_trait::async_trait;
use noisy_crap_ipc::{TrafficCapabilities, TrafficMorphConfig, TrafficMorphStatus};

use crate::error::PlatformResult;

/// Pillar 3: Optional Mode A (VPS WireGuard chaffing) and Mode B (Serverless fallback).
#[async_trait]
pub trait TrafficMorpher: Send + Sync {
    /// Validate and stage Mode A (VPS WireGuard) or Mode B (Serverless TLS padding / decoy) settings.
    async fn apply_config(&self, config: TrafficMorphConfig) -> PlatformResult<()>;

    /// Start active traffic morphing (idempotent if already running).
    async fn start(&self) -> PlatformResult<()>;

    /// Stop traffic morphing and tear down TUN/packet-filter handles cleanly.
    async fn stop(&self) -> PlatformResult<()>;

    /// Optional activity hint for Mode B Local Decoy Noise to time asynchronous bursts around user traffic.
    fn notify_activity_hint(&self);

    /// Live counters: mode, tunnel health, real vs. chaff throughput, padded packet count.
    async fn status(&self) -> PlatformResult<TrafficMorphStatus>;

    fn capabilities(&self) -> TrafficCapabilities;
}
