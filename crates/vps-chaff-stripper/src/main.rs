use noisy_crap_ipc::chaff::{
    decode_chaff_frame, encode_chaff_frame, encode_real_frame, DecodedChaffFrame, DEFAULT_BUCKETS,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tracing::info;

fn run_self_test() -> Result<(), String> {
    let mut rng = ChaCha20Rng::from_entropy();
    let payload = b"zero-silhouette-mode-a-inner-packet";

    let padded = encode_real_frame(payload, &DEFAULT_BUCKETS, &mut rng)
        .map_err(|e| format!("encode_real_frame failed: {e}"))?;
    if padded.len() != 512 {
        return Err(format!("expected 512B bucket, got {}", padded.len()));
    }

    match decode_chaff_frame(&padded) {
        Ok(DecodedChaffFrame::Real(recovered)) if recovered == payload => {}
        other => return Err(format!("unexpected decode result for real frame: {other:?}")),
    }

    let chaff = encode_chaff_frame(1400, &mut rng)
        .map_err(|e| format!("encode_chaff_frame failed: {e}"))?;
    if chaff.len() != 1400 {
        return Err(format!("expected 1400B chaff frame, got {}", chaff.len()));
    }

    match decode_chaff_frame(&chaff) {
        Ok(DecodedChaffFrame::Chaff) => {}
        other => return Err(format!("unexpected decode result for chaff frame: {other:?}")),
    }

    Ok(())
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

    if args.iter().any(|a| a == "--self-test") {
        match run_self_test() {
            Ok(()) => {
                println!("vps-chaff-stripper self-test PASSED (buckets: 512B/1400B, chaff stripped)");
            }
            Err(err) => {
                eprintln!("vps-chaff-stripper self-test FAILED: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "noisy-crap-vps-stripper Stage 1.1 skeleton (TUN/WireGuard forwarding wired in Stage 1.5)"
    );
}
