use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use noisy_crap_core::{PlatformError, PlatformResult, TrafficMorpher};
use noisy_crap_ipc::{
    TrafficCapabilities, TrafficMorphConfig, TrafficMorphMode, TrafficMorphStatus,
};
use tracing::info;

use crate::traffic::decoy_noise::{DecoyMetrics, DecoyNoiseEngine};
use crate::traffic::nfqueue::NfqueueTlsPadder;
use crate::traffic::vps_tunnel::{LinuxVpsChaffTunnel, VpsTunnelMetrics};

enum ActiveEngine {
    ModeA {
        tunnel: LinuxVpsChaffTunnel,
        metrics: Arc<VpsTunnelMetrics>,
    },
    ModeB {
        tls_padder: Option<NfqueueTlsPadder>,
        decoy: Option<DecoyNoiseEngine>,
        decoy_metrics: Option<Arc<DecoyMetrics>>,
    },
}

struct InnerState {
    config: TrafficMorphConfig,
    active: bool,
    hardware_drivers_enabled: bool,
    loopback_decoy_sink: Option<SocketAddr>,
    engine: Option<ActiveEngine>,
}

impl Default for InnerState {
    fn default() -> Self {
        Self {
            config: TrafficMorphConfig::default(),
            active: false,
            hardware_drivers_enabled: true,
            loopback_decoy_sink: None,
            engine: None,
        }
    }
}

/// Linux Release 2 Dual-Mode Traffic Morpher:
/// - **Mode A (`VpsWireGuard`):** `/dev/net/tun` + `boringtun` Noise_IK tunnel with `[512, 1400]` B
///   fixed-size buckets and adaptive `0x5A` dummy chaff.
/// - **Mode B (`ServerlessFallback`):** `nftables` + `NFQUEUE` RFC 7685 TLS padding +
///   activity-aware local decoy burst generator.
pub struct LinuxTrafficMorpher {
    inner: Mutex<InnerState>,
    async_lock: tokio::sync::Mutex<()>,
}

impl LinuxTrafficMorpher {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerState::default()),
            async_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Construct a morpher safe for automated tests (skips `/dev/net/tun` and `nftables`/`NFQUEUE`).
    pub fn new_test_safe(loopback_decoy_sink: Option<SocketAddr>) -> Self {
        Self {
            inner: Mutex::new(InnerState {
                hardware_drivers_enabled: false,
                loopback_decoy_sink,
                ..InnerState::default()
            }),
            async_lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn start_engine_locked(&self) -> PlatformResult<()> {
        let (old_engine, cfg, hw, sink) = {
            let mut guard = self.inner.lock().unwrap();
            guard.active = false;
            (
                guard.engine.take(),
                guard.config.clone(),
                guard.hardware_drivers_enabled,
                guard.loopback_decoy_sink,
            )
        };
        if let Some(old) = old_engine {
            let _ = tokio::task::spawn_blocking(move || drop(old)).await;
        }

        let engine = match cfg.mode {
            TrafficMorphMode::VpsWireGuard => {
                let peer = cfg.vps_peer.as_ref().ok_or_else(|| {
                    PlatformError::InvalidConfig(
                        "Mode A (VPS WireGuard) requires importing a WireGuard .conf first"
                            .to_string(),
                    )
                })?;
                let tunnel =
                    LinuxVpsChaffTunnel::start_from_config(peer, cfg.bandwidth_cap_kbps, hw)
                        .await?;
                let metrics = tunnel.metrics();
                info!(endpoint = %peer.endpoint, "started Linux Mode A BoringTun traffic morpher");
                ActiveEngine::ModeA { tunnel, metrics }
            }
            TrafficMorphMode::ServerlessFallback => {
                let tls_padder = if cfg.serverless.tls_record_padding {
                    Some(NfqueueTlsPadder::start(hw))
                } else {
                    None
                };
                let (decoy, decoy_metrics) = if cfg.serverless.local_decoy_noise {
                    let eng = DecoyNoiseEngine::start(
                        cfg.serverless.decoy_scope,
                        cfg.bandwidth_cap_kbps,
                        sink,
                    )
                    .await?;
                    let m = eng.metrics();
                    (Some(eng), Some(m))
                } else {
                    (None, None)
                };
                info!(
                    tls_padding = cfg.serverless.tls_record_padding,
                    decoy_noise = cfg.serverless.local_decoy_noise,
                    "started Linux Mode B Serverless traffic morpher"
                );
                ActiveEngine::ModeB {
                    tls_padder,
                    decoy,
                    decoy_metrics,
                }
            }
        };

        let mut guard = self.inner.lock().unwrap();
        guard.engine = Some(engine);
        guard.active = true;
        Ok(())
    }
}

impl Default for LinuxTrafficMorpher {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TrafficMorpher for LinuxTrafficMorpher {
    async fn apply_config(&self, config: TrafficMorphConfig) -> PlatformResult<()> {
        let _op_guard = self.async_lock.lock().await;
        let was_active = {
            let mut guard = self.inner.lock().unwrap();
            guard.config = config;
            guard.active
        };
        if was_active {
            self.start_engine_locked().await?;
        }
        Ok(())
    }

    async fn start(&self) -> PlatformResult<()> {
        let _op_guard = self.async_lock.lock().await;
        if self.inner.lock().unwrap().active {
            return Ok(());
        }
        self.start_engine_locked().await
    }

    async fn stop(&self) -> PlatformResult<()> {
        let _op_guard = self.async_lock.lock().await;
        let prev = {
            let mut guard = self.inner.lock().unwrap();
            guard.active = false;
            guard.engine.take()
        };
        if let Some(eng) = prev {
            match &eng {
                ActiveEngine::ModeA { tunnel, .. } => tunnel.stop(),
                ActiveEngine::ModeB {
                    tls_padder, decoy, ..
                } => {
                    if let Some(p) = tls_padder {
                        p.stop();
                    }
                    if let Some(d) = decoy {
                        d.stop();
                    }
                }
            }
            let _ = tokio::task::spawn_blocking(move || drop(eng)).await;
        }
        Ok(())
    }

    fn notify_activity_hint(&self) {
        let guard = self.inner.lock().unwrap();
        if let Some(ActiveEngine::ModeB {
            decoy: Some(d), ..
        }) = guard.engine.as_ref()
        {
            d.notify_activity_hint();
        }
    }

    async fn status(&self) -> PlatformResult<TrafficMorphStatus> {
        let guard = self.inner.lock().unwrap();
        let mode = guard.config.mode;
        match guard.engine.as_ref() {
            Some(ActiveEngine::ModeA { metrics, .. }) => Ok(TrafficMorphStatus {
                active: guard.active,
                mode,
                tunnel_connected: metrics.tunnel_connected.load(Ordering::Relaxed),
                real_kbps: metrics.real_kbps(),
                chaff_kbps: metrics.chaff_kbps(),
                padded_packets_total: metrics.padded_packets_total.load(Ordering::Relaxed),
                chaff_packets_total: metrics.chaff_packets_total.load(Ordering::Relaxed),
            }),
            Some(ActiveEngine::ModeB {
                tls_padder,
                decoy_metrics,
                ..
            }) => Ok(TrafficMorphStatus {
                active: guard.active,
                mode,
                tunnel_connected: false,
                real_kbps: 0.0,
                chaff_kbps: decoy_metrics.as_ref().map_or(0.0, |m| m.chaff_kbps()),
                padded_packets_total: tls_padder
                    .as_ref()
                    .map_or(0, |p| p.padded_packets_total()),
                chaff_packets_total: decoy_metrics
                    .as_ref()
                    .map_or(0, |m| m.chaff_packets_total.load(Ordering::Relaxed)),
            }),
            None => Ok(TrafficMorphStatus {
                active: false,
                mode,
                tunnel_connected: false,
                real_kbps: 0.0,
                chaff_kbps: 0.0,
                padded_packets_total: 0,
                chaff_packets_total: 0,
            }),
        }
    }

    fn capabilities(&self) -> TrafficCapabilities {
        TrafficCapabilities {
            vps_wireguard_supported: true,
            serverless_tls_padding_supported: true,
            serverless_decoy_supported: true,
            backend_name: "linux-tun-nfqueue".to_string(),
        }
    }
}
