use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use noisy_crap_ipc::DecoyScope;
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::debug;

#[derive(Debug, Default)]
pub struct DecoyMetrics {
    pub chaff_packets_total: AtomicU64,
    pub chaff_kbps_x10: AtomicU32,
    pub last_activity_ms: AtomicU64,
}

impl DecoyMetrics {
    pub fn chaff_kbps(&self) -> f32 {
        self.chaff_kbps_x10.load(Ordering::Relaxed) as f32 / 10.0
    }
}

/// Mode B.2 bandwidth-capped asynchronous local decoy burst generator.
pub struct DecoyNoiseEngine {
    shutdown_tx: watch::Sender<bool>,
    metrics: Arc<DecoyMetrics>,
}

impl DecoyNoiseEngine {
    pub async fn start(
        scope: DecoyScope,
        bandwidth_cap_kbps: u32,
        loopback_sink: Option<SocketAddr>,
    ) -> std::io::Result<Self> {
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        if matches!(scope, DecoyScope::LanDummyBursts) && loopback_sink.is_none() {
            let _ = udp.set_ttl(1);
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::new(DecoyMetrics::default());

        let metrics_bg = Arc::clone(&metrics);
        tokio::spawn(decoy_loop(
            udp,
            scope,
            bandwidth_cap_kbps.clamp(16, 4096),
            loopback_sink,
            metrics_bg,
            shutdown_rx,
        ));

        Ok(Self {
            shutdown_tx,
            metrics,
        })
    }

    pub fn notify_activity_hint(&self) {
        self.metrics
            .last_activity_ms
            .store(now_ms(), Ordering::Relaxed);
    }

    pub fn metrics(&self) -> Arc<DecoyMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for DecoyNoiseEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn decoy_loop(
    udp: UdpSocket,
    scope: DecoyScope,
    bandwidth_cap_kbps: u32,
    loopback_sink: Option<SocketAddr>,
    metrics: Arc<DecoyMetrics>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut rng = ChaCha20Rng::from_entropy();
    let max_bytes_per_sec = (bandwidth_cap_kbps as f64) * 1000.0 / 8.0;
    let mut budget_bytes = max_bytes_per_sec * 0.25;
    let mut last_tick = Instant::now();
    let mut rate_window_start = Instant::now();
    let mut bytes_sent_window: u64 = 0;

    let mut payload = vec![0u8; 1400];

    loop {
        let activity_age_ms = now_ms().saturating_sub(metrics.last_activity_ms.load(Ordering::Relaxed));
        let delay_ms = if loopback_sink.is_some() {
            rng.gen_range(15..=40)
        } else if activity_age_ms < 2000 {
            // Asynchronous burst around active user traffic
            rng.gen_range(40..=180)
        } else {
            rng.gen_range(300..=900)
        };

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
        }

        let elapsed = last_tick.elapsed().as_secs_f64();
        last_tick = Instant::now();
        budget_bytes = (budget_bytes + elapsed * max_bytes_per_sec).min(max_bytes_per_sec);

        let pkt_len = if rng.gen_bool(0.7) { 512usize } else { 1400usize };
        if budget_bytes < pkt_len as f64 {
            continue;
        }

        rng.fill_bytes(&mut payload[..pkt_len]);
        let target: SocketAddr = if let Some(sink) = loopback_sink {
            sink
        } else {
            match scope {
                // RFC 1918 / link-local discard decoy target (UDP port 9 Discard)
                DecoyScope::LanDummyBursts => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9),
                DecoyScope::CoverHttpsDns | DecoyScope::Both => {
                    // RFC 5737 TEST-NET-1 documentation/sink address avoids external spam unless configured
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443)
                }
            }
        };

        match udp.send_to(&payload[..pkt_len], target).await {
            Ok(sent) => {
                budget_bytes -= sent as f64;
                bytes_sent_window += sent as u64;
                metrics.chaff_packets_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                debug!(error = %err, "decoy burst send failed");
            }
        }

        let win_secs = rate_window_start.elapsed().as_secs_f64();
        if win_secs >= 0.25 {
            let kbps = (bytes_sent_window as f64 * 8.0 / 1000.0 / win_secs) as f32;
            metrics
                .chaff_kbps_x10
                .store((kbps * 10.0) as u32, Ordering::Relaxed);
            if win_secs >= 1.0 {
                bytes_sent_window = 0;
                rate_window_start = Instant::now();
            }
        }
    }
}
