use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use noisy_crap_ipc::chaff::{
    decode_chaff_frame, encode_chaff_frame, encode_real_frame, unwrap_chaff_from_ipv4_udp,
    wrap_chaff_in_ipv4_udp, DecodedChaffFrame, CHAFF_INNER_UDP_PORT, DEFAULT_BUCKETS,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info};

#[derive(Debug, Default)]
pub struct StripperStats {
    pub real_forwarded: AtomicU64,
    pub chaff_stripped: AtomicU64,
}

fn parse_key_32(b64: &str) -> Result<[u8; 32], String> {
    let bytes = B64
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 key: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "WireGuard key must decode to 32 bytes".to_string())
}

pub fn generate_keypair_bundle(endpoint: &str) -> String {
    let server_priv = StaticSecret::random_from_rng(OsRng);
    let server_pub = PublicKey::from(&server_priv);
    let client_priv = StaticSecret::random_from_rng(OsRng);
    let client_pub = PublicKey::from(&client_priv);

    let server_priv_b64 = B64.encode(server_priv.to_bytes());
    let server_pub_b64 = B64.encode(server_pub.as_bytes());
    let client_priv_b64 = B64.encode(client_priv.to_bytes());
    let client_pub_b64 = B64.encode(client_pub.as_bytes());

    format!(
        "# === VPS Stripper Env / Args ===\n\
         SERVER_PRIVATE_KEY={server_priv_b64}\n\
         CLIENT_PUBLIC_KEY={client_pub_b64}\n\n\
         # === Import into Noisy Crap UI (Mode A) ===\n\
         [Interface]\n\
         PrivateKey = {client_priv_b64}\n\
         Address = 10.66.0.2/32\n\n\
         [Peer]\n\
         PublicKey = {server_pub_b64}\n\
         Endpoint = {endpoint}\n"
    )
}

/// Companion VPS daemon that terminates the `boringtun` WireGuard session,
/// silently drops Mode A dummy chaff frames, and forwards unpadded real payloads.
pub async fn run_stripper_server(
    listen_addr: SocketAddr,
    server_private_key: [u8; 32],
    client_public_key: [u8; 32],
    forward_udp: Option<SocketAddr>,
    on_real_packet: Option<mpsc::Sender<Vec<u8>>>,
    stats: Arc<StripperStats>,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let udp = UdpSocket::bind(listen_addr).await?;
    run_stripper_server_with_socket(
        udp,
        server_private_key,
        client_public_key,
        forward_udp,
        on_real_packet,
        stats,
        shutdown,
    )
    .await
}

pub async fn run_stripper_server_with_socket(
    udp: UdpSocket,
    server_private_key: [u8; 32],
    client_public_key: [u8; 32],
    forward_udp: Option<SocketAddr>,
    on_real_packet: Option<mpsc::Sender<Vec<u8>>>,
    stats: Arc<StripperStats>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listen_addr = udp.local_addr()?;
    let forward_sock = if forward_udp.is_some() {
        Some(UdpSocket::bind("0.0.0.0:0").await?)
    } else {
        None
    };

    let mut tunn = Tunn::new(
        StaticSecret::from(server_private_key),
        PublicKey::from(client_public_key),
        None,
        None,
        1,
        None,
    );

    let mut rx_buf = vec![0u8; 4096];
    let mut tun_buf = vec![0u8; 4096];
    let mut peer_addr: Option<SocketAddr> = None;
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    info!(%listen_addr, "noisy-crap-vps-stripper listening");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = timer.tick() => {
                if let Some(src) = peer_addr {
                    if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut tun_buf) {
                        let _ = udp.send_to(pkt, src).await;
                    }
                }
            }
            res = udp.recv_from(&mut rx_buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(err) => {
                        debug!(%err, "transient UDP recv error in stripper");
                        continue;
                    }
                };
                let mut first = true;
                let mut authenticated = false;
                loop {
                    let input = if first { first = false; &rx_buf[..n] } else { &[] };
                    match tunn.decapsulate(Some(src.ip()), input, &mut tun_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            authenticated = true;
                            let _ = udp.send_to(pkt, src).await;
                        }
                        TunnResult::WriteToTunnelV4(pkt, _)
                        | TunnResult::WriteToTunnelV6(pkt, _) => {
                            authenticated = true;
                            let real_payload = if let Some(inner) = unwrap_chaff_from_ipv4_udp(pkt) {
                                match decode_chaff_frame(inner) {
                                    Ok(DecodedChaffFrame::Chaff) => {
                                        stats.chaff_stripped.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    Ok(DecodedChaffFrame::Real(data)) => data,
                                    Err(_) => pkt.to_vec(),
                                }
                            } else {
                                pkt.to_vec()
                            };

                            stats.real_forwarded.fetch_add(1, Ordering::Relaxed);
                            if let (Some(sock), Some(dst)) = (&forward_sock, forward_udp) {
                                let _ = sock.send_to(&real_payload, dst).await;
                            }
                            if let Some(tx) = &on_real_packet {
                                let _ = tx.send(real_payload).await;
                            }
                        }
                        TunnResult::Done => {
                            authenticated = true;
                            break;
                        }
                        TunnResult::Err(err) => {
                            debug!(?err, "stripper decapsulate error");
                            break;
                        }
                    }
                }
                if authenticated {
                    peer_addr = Some(src);
                }
            }
        }
    }
    Ok(())
}

async fn run_self_test() -> Result<(), String> {
    let mut rng = ChaCha20Rng::from_entropy();
    let server_priv = StaticSecret::random_from_rng(OsRng);
    let server_pub = PublicKey::from(&server_priv);
    let client_priv = StaticSecret::random_from_rng(OsRng);
    let client_pub = PublicKey::from(&client_priv);

    let server_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind server: {e}"))?;
    let listen_addr = server_udp.local_addr().map_err(|e| e.to_string())?;

    let (sd_tx, sd_rx) = watch::channel(false);
    let (real_tx, mut real_rx) = mpsc::channel::<Vec<u8>>(16);
    let stats = Arc::new(StripperStats::default());
    let stats_srv = Arc::clone(&stats);

    let server_handle = tokio::spawn(run_stripper_server_with_socket(
        server_udp,
        server_priv.to_bytes(),
        client_pub.to_bytes(),
        None,
        Some(real_tx),
        stats_srv,
        sd_rx,
    ));

    let client_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind client: {e}"))?;
    client_udp
        .connect(listen_addr)
        .await
        .map_err(|e| format!("connect client: {e}"))?;

    let mut client_tunn = Tunn::new(client_priv, server_pub, None, None, 1, None);
    let mut wg_dst = vec![0u8; 4096];
    let mut wg_in = vec![0u8; 4096];
    let mut tun_in = vec![0u8; 4096];

    // Complete Noise_IK handshake
    match client_tunn.format_handshake_initiation(&mut wg_dst, false) {
        TunnResult::WriteToNetwork(init) => {
            client_udp.send(init).await.map_err(|e| e.to_string())?;
        }
        other => return Err(format!("unexpected handshake initiation result: {other:?}")),
    }
    let n = tokio::time::timeout(Duration::from_secs(2), client_udp.recv(&mut wg_in))
        .await
        .map_err(|_| "handshake response timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let mut first = true;
    loop {
        let input = if first { first = false; &wg_in[..n] } else { &[] };
        match client_tunn.decapsulate(None, input, &mut tun_in) {
            TunnResult::WriteToNetwork(pkt) => {
                client_udp.send(pkt).await.map_err(|e| e.to_string())?;
            }
            TunnResult::Done => break,
            TunnResult::Err(err) => return Err(format!("handshake decapsulate error: {err:?}")),
            _ => break,
        }
    }

    // Send 1 padded real packet (512B bucket) + 2 dummy chaff packets (1400B bucket)
    let payload = b"zero-silhouette-mode-a-inner-packet".to_vec();
    let real_frame = encode_real_frame(&payload, &DEFAULT_BUCKETS, &mut rng)
        .map_err(|e| format!("encode_real_frame: {e}"))?;
    let real_ip = wrap_chaff_in_ipv4_udp(
        &real_frame,
        [10, 66, 0, 2],
        [10, 66, 0, 1],
        CHAFF_INNER_UDP_PORT,
        CHAFF_INNER_UDP_PORT,
    );
    if let TunnResult::WriteToNetwork(pkt) = client_tunn.encapsulate(&real_ip, &mut wg_dst) {
        client_udp.send(pkt).await.map_err(|e| e.to_string())?;
    }

    for _ in 0..2 {
        let chaff = encode_chaff_frame(1360, &mut rng).map_err(|e| e.to_string())?;
        let chaff_ip = wrap_chaff_in_ipv4_udp(
            &chaff,
            [10, 66, 0, 2],
            [10, 66, 0, 1],
            CHAFF_INNER_UDP_PORT,
            CHAFF_INNER_UDP_PORT,
        );
        if let TunnResult::WriteToNetwork(pkt) = client_tunn.encapsulate(&chaff_ip, &mut wg_dst) {
            client_udp.send(pkt).await.map_err(|e| e.to_string())?;
        }
    }

    let got = tokio::time::timeout(Duration::from_secs(2), real_rx.recv())
        .await
        .map_err(|_| "timed out waiting for unpadded real payload".to_string())?
        .ok_or_else(|| "real payload channel closed".to_string())?;
    if got != payload {
        return Err("recovered payload mismatch".to_string());
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let stripped = stats.chaff_stripped.load(Ordering::Relaxed);
    if stripped != 2 {
        return Err(format!("expected 2 chaff frames stripped, got {stripped}"));
    }

    let _ = sd_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
    Ok(())
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("noisy-crap-vps-stripper {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if args.iter().any(|a| a == "--generate-keys") {
        let ep = flag_value(&args, "--endpoint").unwrap_or_else(|| "YOUR_VPS_IP:51820".to_string());
        print!("{}", generate_keypair_bundle(&ep));
        return;
    }

    if args.iter().any(|a| a == "--self-test") {
        match run_self_test().await {
            Ok(()) => {
                println!(
                    "vps-chaff-stripper self-test PASSED (WireGuard Noise_IK handshake + 512B/1360B buckets + 2 chaff frames stripped)"
                );
            }
            Err(err) => {
                eprintln!("vps-chaff-stripper self-test FAILED: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    let listen: SocketAddr = flag_value(&args, "--listen")
        .unwrap_or_else(|| "0.0.0.0:51820".to_string())
        .parse()
        .expect("valid --listen socket address");
    let key_file = PathBuf::from(
        flag_value(&args, "--private-key-file")
            .unwrap_or_else(|| "/etc/noisy-crap/server.key".to_string()),
    );
    let client_pub_b64 = flag_value(&args, "--client-public-key")
        .or_else(|| std::env::var("CLIENT_PUBLIC_KEY").ok())
        .expect("--client-public-key or CLIENT_PUBLIC_KEY is required");
    let server_priv_b64 = std::fs::read_to_string(&key_file)
        .or_else(|_| std::env::var("SERVER_PRIVATE_KEY"))
        .expect("readable --private-key-file or SERVER_PRIVATE_KEY");

    let server_priv = parse_key_32(&server_priv_b64).expect("valid server private key");
    let client_pub = parse_key_32(&client_pub_b64).expect("valid client public key");
    let forward_udp = flag_value(&args, "--forward-udp")
        .map(|s| s.parse::<SocketAddr>().expect("valid --forward-udp address"));

    let (sd_tx, sd_rx) = watch::channel(false);
    let stats = Arc::new(StripperStats::default());
    let srv_handle = tokio::spawn(run_stripper_server(
        listen,
        server_priv,
        client_pub,
        forward_udp,
        None,
        stats,
        sd_rx,
    ));

    let _ = tokio::signal::ctrl_c().await;
    let _ = sd_tx.send(true);
    let _ = srv_handle.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_bundle_contains_valid_sections() {
        let out = generate_keypair_bundle("203.0.113.10:51820");
        assert!(out.contains("SERVER_PRIVATE_KEY="));
        assert!(out.contains("CLIENT_PUBLIC_KEY="));
        assert!(out.contains("[Interface]"));
        assert!(out.contains("[Peer]"));
        assert!(out.contains("Endpoint = 203.0.113.10:51820"));
    }

    #[tokio::test]
    async fn loopback_wireguard_stripper_drops_chaff_and_recovers_real() {
        run_self_test().await.expect("stripper loopback self-test");
    }
}
