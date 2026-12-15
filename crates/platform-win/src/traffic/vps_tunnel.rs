use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use noisy_crap_core::{PlatformError, PlatformResult};
use noisy_crap_ipc::chaff::{
    decode_chaff_frame, encode_chaff_frame, encode_real_frame, unwrap_chaff_from_ipv4_udp,
    wrap_chaff_in_ipv4_udp, DecodedChaffFrame, CHAFF_INNER_UDP_PORT, DEFAULT_BUCKETS,
};
use noisy_crap_ipc::VpsPeerConfig;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::traffic::wintun_ffi::WintunDll;

#[derive(Debug, Default)]
pub struct VpsTunnelMetrics {
    pub tunnel_connected: AtomicBool,
    pub real_kbps_x10: AtomicU32,
    pub chaff_kbps_x10: AtomicU32,
    pub padded_packets_total: AtomicU64,
    pub chaff_packets_total: AtomicU64,
}

impl VpsTunnelMetrics {
    pub fn real_kbps(&self) -> f32 {
        self.real_kbps_x10.load(Ordering::Relaxed) as f32 / 10.0
    }

    pub fn chaff_kbps(&self) -> f32 {
        self.chaff_kbps_x10.load(Ordering::Relaxed) as f32 / 10.0
    }
}

pub fn parse_wg_key_32(b64: &str) -> PlatformResult<[u8; 32]> {
    let bytes = B64
        .decode(b64.trim())
        .map_err(|e| PlatformError::InvalidConfig(format!("invalid WireGuard base64 key: {e}")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        PlatformError::InvalidConfig("WireGuard key must decode to 32 bytes".to_string())
    })?;
    Ok(arr)
}

pub fn parse_ipv4_cidr_host(cidr: &str) -> [u8; 4] {
    let ip_part = cidr.split('/').next().unwrap_or("10.66.0.2").trim();
    ip_part
        .parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.octets())
        .unwrap_or([10, 66, 0, 2])
}

/// Read the WireGuard private key persisted daemon-side by `ConfigStore::import_wireguard_conf`.
pub fn read_daemon_private_key() -> PlatformResult<[u8; 32]> {
    let mut candidates = Vec::new();
    if let Ok(explicit) = std::env::var("NOISY_CRAP_WG_KEY_PATH") {
        candidates.push(PathBuf::from(explicit));
    }
    candidates.push(PathBuf::from(r"C:\ProgramData\NoisyCrap\vps_peer.wg.key"));
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("NoisyCrap").join("vps_peer.wg.key"));
    }

    for path in candidates {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            return parse_wg_key_32(&raw);
        }
    }

    Err(PlatformError::InvalidConfig(
        "WireGuard private key not found; import a .conf file first".to_string(),
    ))
}

/// Mode A encrypted tunnel handle (`boringtun` Noise_IK + fixed-bucket padding + adaptive chaff).
pub struct VpsChaffTunnel {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: Option<mpsc::Receiver<Vec<u8>>>,
    shutdown_tx: watch::Sender<bool>,
    metrics: Arc<VpsTunnelMetrics>,
    tun_rx_handle: Option<JoinHandle<()>>,
}

impl VpsChaffTunnel {
    pub async fn start_from_config(
        peer: &VpsPeerConfig,
        bandwidth_cap_kbps: u32,
        hardware_drivers_enabled: bool,
    ) -> PlatformResult<Self> {
        let priv_bytes = read_daemon_private_key()?;
        Self::start_with_private_key(peer, priv_bytes, bandwidth_cap_kbps, hardware_drivers_enabled)
            .await
    }

    pub async fn start_with_private_key(
        peer: &VpsPeerConfig,
        private_key_bytes: [u8; 32],
        bandwidth_cap_kbps: u32,
        hardware_drivers_enabled: bool,
    ) -> PlatformResult<Self> {
        let server_pub_bytes = parse_wg_key_32(&peer.server_public_key)?;
        let endpoint: SocketAddr = peer.endpoint.parse().map_err(|e| {
            PlatformError::InvalidConfig(format!("invalid VPS endpoint '{}': {e}", peer.endpoint))
        })?;

        let static_priv = StaticSecret::from(private_key_bytes);
        let peer_pub = PublicKey::from(server_pub_bytes);
        let tunnel = Tunn::new(static_priv, peer_pub, None, Some(25), 1, None);

        let bind_addr: SocketAddr = if endpoint.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let udp = UdpSocket::bind(bind_addr).await?;
        udp.connect(endpoint).await?;

        let buckets = if peer.bucket_sizes.is_empty() {
            DEFAULT_BUCKETS.to_vec()
        } else {
            peer.bucket_sizes.clone()
        };
        let client_ip = parse_ipv4_cidr_host(&peer.client_address_cidr);
        let server_ip = [client_ip[0], client_ip[1], client_ip[2], 1];

        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(256);
        let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::new(VpsTunnelMetrics::default());

        // Optional Wintun adapter attachment when running with driver binaries + Administrator rights
        let wintun_session = if hardware_drivers_enabled {
            match WintunDll::load().and_then(|dll| {
                dll.open_or_create_session("NoisyCrapTunnel", "ZeroSilhouette", 0x40_0000)
            }) {
                Ok(session) => {
                    info!("attached Wintun TUN adapter for Mode A traffic morphing");
                    Some(Arc::new(session))
                }
                Err(err) => {
                    warn!(error = %err, "Wintun unavailable; Mode A WireGuard/chaff running without kernel TUN interface");
                    None
                }
            }
        } else {
            None
        };

        let tun_rx_handle = if let Some(session) = wintun_session.as_ref() {
            let sess_rx = Arc::clone(session);
            let tx_out = outbound_tx.clone();
            let sd_tun = shutdown_rx.clone();
            std::thread::Builder::new()
                .name("wintun-rx".to_string())
                .spawn(move || {
                    while !*sd_tun.borrow() {
                        if let Some(pkt) = sess_rx.receive_packet() {
                            if tx_out.blocking_send(pkt).is_err() {
                                break;
                            }
                        } else {
                            sess_rx.wait_read(100);
                        }
                    }
                })
                .ok()
        } else {
            None
        };

        let metrics_bg = Arc::clone(&metrics);
        let wintun_tx = wintun_session;
        tokio::spawn(tunnel_event_loop(
            tunnel,
            udp,
            outbound_rx,
            inbound_tx,
            wintun_tx,
            shutdown_rx,
            metrics_bg,
            buckets,
            client_ip,
            server_ip,
            bandwidth_cap_kbps,
        ));

        Ok(Self {
            outbound_tx,
            inbound_rx: Some(inbound_rx),
            shutdown_tx,
            metrics,
            tun_rx_handle,
        })
    }

    pub fn metrics(&self) -> Arc<VpsTunnelMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Queue a real inner payload for fixed-bucket padding and WireGuard encryption.
    pub async fn send_inner_packet(&self, payload: Vec<u8>) -> PlatformResult<()> {
        self.outbound_tx
            .send(payload)
            .await
            .map_err(|_| PlatformError::Internal("VPS tunnel loop closed".to_string()))
    }

    pub fn take_inbound_rx(&mut self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.inbound_rx.take()
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        self.metrics.tunnel_connected.store(false, Ordering::Relaxed);
    }
}

impl Drop for VpsChaffTunnel {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.tun_rx_handle.take() {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn tunnel_event_loop(
    mut tunnel: Tunn,
    udp: UdpSocket,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    wintun_session: Option<Arc<crate::traffic::wintun_ffi::WintunSession>>,
    mut shutdown: watch::Receiver<bool>,
    metrics: Arc<VpsTunnelMetrics>,
    buckets: Vec<u16>,
    client_ip: [u8; 4],
    server_ip: [u8; 4],
    bandwidth_cap_kbps: u32,
) {
    let mut rng = ChaCha20Rng::from_entropy();
    let mut wg_dst = vec![0u8; 4096];
    let mut wg_src = vec![0u8; 4096];
    let mut tun_dst = vec![0u8; 4096];

    // Trigger initial Noise_IK handshake via empty keepalive encapsulation
    if let TunnResult::WriteToNetwork(init_pkt) = tunnel.encapsulate(&[], &mut wg_dst) {
        let _ = udp.send(init_pkt).await;
    }

    let min_bucket = *buckets.iter().min().unwrap_or(&512);
    let max_bucket = *buckets.iter().max().unwrap_or(&1360);
    let chaff_bytes_per_sec = ((bandwidth_cap_kbps.max(16) as f64) * 1000.0 / 8.0).max(2048.0);
    let avg_chaff_wire_bytes = 0.75 * (min_bucket as f64) + 0.25 * (max_bucket as f64) + 60.0;
    let chaff_interval_ms =
        ((avg_chaff_wire_bytes / chaff_bytes_per_sec) * 1000.0).clamp(15.0, 1000.0) as u64;

    let mut timer_tick = tokio::time::interval(Duration::from_millis(100));
    let mut chaff_tick = tokio::time::interval(Duration::from_millis(chaff_interval_ms));
    let mut rate_tick = tokio::time::interval(Duration::from_secs(1));
    timer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    chaff_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    rate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut real_bytes_window: u64 = 0;
    let mut chaff_bytes_window: u64 = 0;
    let mut window_start = Instant::now();
    let mut last_real_sent = Instant::now();
    let mut last_rehandshake: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            maybe_payload = outbound_rx.recv() => {
                let Some(payload) = maybe_payload else {
                    break;
                };
                match encode_real_frame(&payload, &buckets, &mut rng) {
                    Ok(padded) => {
                        let inner = wrap_chaff_in_ipv4_udp(
                            &padded,
                            client_ip,
                            server_ip,
                            CHAFF_INNER_UDP_PORT,
                            CHAFF_INNER_UDP_PORT,
                        );
                        match tunnel.encapsulate(&inner, &mut wg_dst) {
                            TunnResult::WriteToNetwork(pkt) => {
                                if udp.send(pkt).await.is_ok() {
                                    metrics.padded_packets_total.fetch_add(1, Ordering::Relaxed);
                                    real_bytes_window += pkt.len() as u64;
                                    last_real_sent = Instant::now();
                                }
                            }
                            TunnResult::Done => {
                                metrics.padded_packets_total.fetch_add(1, Ordering::Relaxed);
                                last_real_sent = Instant::now();
                            }
                            TunnResult::Err(err) => {
                                debug!(?err, "boringtun encapsulate real frame error");
                            }
                            _ => {}
                        }
                    }
                    Err(err) => {
                        debug!(?err, len = payload.len(), "failed to pad outgoing payload into bucket");
                    }
                }
            }
            _ = chaff_tick.tick() => {
                // Inject adaptive dummy chaff during idle gaps once handshake is established
                if metrics.tunnel_connected.load(Ordering::Relaxed)
                    && last_real_sent.elapsed() >= Duration::from_millis(chaff_interval_ms / 2)
                {
                    let bucket = if rng.gen_bool(0.75) { min_bucket } else { max_bucket };
                    if let Ok(chaff_frame) = encode_chaff_frame(bucket, &mut rng) {
                        let inner = wrap_chaff_in_ipv4_udp(
                            &chaff_frame,
                            client_ip,
                            server_ip,
                            CHAFF_INNER_UDP_PORT,
                            CHAFF_INNER_UDP_PORT,
                        );
                        if let TunnResult::WriteToNetwork(pkt) = tunnel.encapsulate(&inner, &mut wg_dst) {
                            if udp.send(pkt).await.is_ok() {
                                metrics.chaff_packets_total.fetch_add(1, Ordering::Relaxed);
                                chaff_bytes_window += pkt.len() as u64;
                            }
                        }
                    }
                }
            }
            _ = timer_tick.tick() => {
                match tunnel.update_timers(&mut wg_dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let _ = udp.send(pkt).await;
                    }
                    TunnResult::Err(WireGuardError::ConnectionExpired) => {
                        metrics.tunnel_connected.store(false, Ordering::Relaxed);
                        if last_rehandshake.map_or(true, |t| t.elapsed() >= Duration::from_secs(10)) {
                            last_rehandshake = Some(Instant::now());
                            if let TunnResult::WriteToNetwork(init_pkt) =
                                tunnel.format_handshake_initiation(&mut wg_dst, true)
                            {
                                let _ = udp.send(init_pkt).await;
                            }
                        }
                    }
                    TunnResult::Err(err) => {
                        debug!(?err, "boringtun update_timers event");
                        metrics.tunnel_connected.store(false, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            _ = rate_tick.tick() => {
                let secs = window_start.elapsed().as_secs_f64().max(0.1);
                let real_kbps = (real_bytes_window as f64 * 8.0 / 1000.0 / secs) as f32;
                let chaff_kbps = (chaff_bytes_window as f64 * 8.0 / 1000.0 / secs) as f32;
                metrics.real_kbps_x10.store((real_kbps * 10.0) as u32, Ordering::Relaxed);
                metrics.chaff_kbps_x10.store((chaff_kbps * 10.0) as u32, Ordering::Relaxed);
                real_bytes_window = 0;
                chaff_bytes_window = 0;
                window_start = Instant::now();
            }
            recv_res = udp.recv(&mut wg_src) => {
                match recv_res {
                    Ok(n) if n > 0 => {
                        let mut first = true;
                        loop {
                            let input = if first {
                                first = false;
                                &wg_src[..n]
                            } else {
                                &[]
                            };
                            match tunnel.decapsulate(None, input, &mut tun_dst) {
                                TunnResult::WriteToNetwork(pkt) => {
                                    let _ = udp.send(pkt).await;
                                }
                                TunnResult::WriteToTunnelV4(pkt, _)
                                | TunnResult::WriteToTunnelV6(pkt, _) => {
                                    metrics.tunnel_connected.store(true, Ordering::Relaxed);
                                    let forwarded = if let Some(inner) = unwrap_chaff_from_ipv4_udp(pkt) {
                                        match decode_chaff_frame(inner) {
                                            Ok(DecodedChaffFrame::Chaff) => continue,
                                            Ok(DecodedChaffFrame::Real(real)) => real,
                                            Err(_) => pkt.to_vec(),
                                        }
                                    } else {
                                        pkt.to_vec()
                                    };
                                    if let Some(sess) = wintun_session.as_ref() {
                                        let _ = sess.send_packet(&forwarded);
                                    }
                                    let _ = inbound_tx.try_send(forwarded);
                                }
                                TunnResult::Done => {
                                    if tunnel.time_since_last_handshake().is_some() {
                                        metrics.tunnel_connected.store(true, Ordering::Relaxed);
                                    }
                                    break;
                                }
                                TunnResult::Err(err) => {
                                    debug!(?err, "boringtun decapsulate error");
                                    break;
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        debug!(error = %err, "VPS UDP recv error");
                    }
                }
            }
        }
    }
}
