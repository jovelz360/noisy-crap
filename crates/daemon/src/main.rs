use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use noisy_crap_core::PlatformBackend;
use noisy_crap_daemon::config_store::ConfigStore;
use noisy_crap_daemon::ipc_server::{default_ipc_endpoint, run_ipc_server};
use noisy_crap_daemon::policy::DaemonController;
use noisy_crap_ipc::PROTOCOL_VERSION;
use tokio::sync::watch;
use tracing::{error, info, warn};

fn build_platform_backend() -> PlatformBackend {
    #[cfg(target_os = "windows")]
    {
        noisy_crap_win::build_windows_backend()
    }
    #[cfg(target_os = "linux")]
    {
        noisy_crap_linux::build_linux_backend()
    }
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

#[cfg(target_os = "windows")]
fn enable_per_monitor_dpi_v2() {
    use windows_sys::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    // SAFETY: Process-wide DPI initialization invoked before any window/overlay threads exist.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    enable_per_monitor_dpi_v2();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!(
            "noisy-crap-daemon {} (ipc protocol v{})",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION
        );
        return;
    }

    let endpoint = parse_flag_value(&args, "--socket")
        .or_else(|| parse_flag_value(&args, "--pipe"))
        .or_else(|| {
            std::env::var("NOISY_CRAP_IPC_ENDPOINT")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| default_ipc_endpoint().to_string());
    let config_path = parse_flag_value(&args, "--config")
        .map(PathBuf::from)
        .unwrap_or_else(ConfigStore::default_path);

    let store = ConfigStore::new(config_path.clone());
    // Set environment variable while single-threaded before launching the Tokio worker pool.
    std::env::set_var("NOISY_CRAP_WG_KEY_PATH", store.wireguard_key_path());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to construct Tokio runtime");
    rt.block_on(async_main(args, endpoint, config_path, store));
}

async fn async_main(
    args: Vec<String>,
    endpoint: String,
    config_path: PathBuf,
    store: ConfigStore,
) {
    let backend = build_platform_backend();

    if args.iter().any(|a| a == "--check-config") {
        let controller = DaemonController::new(backend, store);
        let snap = controller.snapshot().await;
        println!(
            "daemon_version={}\nprotocol_version={}\nipc_endpoint={}\nconfig_path={}\nactive_level={:?}",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION,
            endpoint,
            config_path.display(),
            snap.telemetry.active_level,
        );
        println!(
            "capabilities={}",
            serde_json::to_string_pretty(&snap.capabilities).expect("serialize capabilities")
        );
        return;
    }

    let window_watcher = Arc::clone(&backend.window_watcher);
    let controller = DaemonController::new(backend, store);
    controller.initialize().await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Event-driven active window focus listener + 2s periodic RSSI/link reconcile ticker
    let ctrl_monitor = Arc::clone(&controller);
    let mut sd_monitor = shutdown_rx.clone();
    let monitor_task = tokio::spawn(async move {
        let mut win_rx = window_watcher.subscribe().await.ok();
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = sd_monitor.changed() => {
                    if *sd_monitor.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    ctrl_monitor.reconcile().await;
                }
                changed = async {
                    match win_rx.as_mut() {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if changed.is_ok() {
                        ctrl_monitor.reconcile().await;
                    } else {
                        win_rx = None;
                    }
                }
            }
        }
    });

    let ctrl_ipc = Arc::clone(&controller);
    let sd_ipc = shutdown_rx.clone();
    let endpoint_ipc = endpoint.clone();
    let ipc_task = tokio::spawn(async move {
        if let Err(err) = run_ipc_server(endpoint_ipc, ctrl_ipc, sd_ipc).await {
            error!(error = %err, "IPC server terminated with error");
        }
    });

    info!(
        version = env!("CARGO_PKG_VERSION"),
        protocol_version = PROTOCOL_VERSION,
        %endpoint,
        config_path = %config_path.display(),
        "noisy-crap-daemon running (Ctrl+C to stop)"
    );

    wait_for_shutdown_signal().await;
    info!("shutdown signal received");
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), ipc_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), monitor_task).await;
    controller.shutdown().await;
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if let Err(err) = res {
                            warn!(error = %err, "failed to listen for SIGINT");
                        }
                    }
                    _ = sigterm.recv() => {
                        info!("received SIGTERM");
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "failed to register SIGTERM handler; falling back to Ctrl+C");
                if let Err(err) = tokio::signal::ctrl_c().await {
                    warn!(error = %err, "failed to listen for Ctrl+C");
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(error = %err, "failed to listen for Ctrl+C");
        }
    }
}
