mod config_store;
mod ipc_server;
mod policy;

use noisy_crap_core::PlatformBackend;
use noisy_crap_ipc::PROTOCOL_VERSION;
use tracing::info;

use crate::config_store::ConfigStore;
use crate::ipc_server::default_ipc_endpoint;
use crate::policy::PolicyEngineState;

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
        println!(
            "noisy-crap-daemon {} (ipc protocol v{})",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION
        );
        return;
    }

    let backend = build_platform_backend();
    let capabilities = backend.capabilities();
    let store = ConfigStore {
        path: ConfigStore::default_path(),
    };
    let config = store.load_or_default();
    let policy = PolicyEngineState::from_config(&config);

    if args.iter().any(|a| a == "--check-config") {
        println!(
            "daemon_version={}\nprotocol_version={}\nipc_endpoint={}\nconfig_path={}\nactive_level={:?}",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION,
            default_ipc_endpoint(),
            store.path.display(),
            policy.active_level,
        );
        println!(
            "capabilities={}",
            serde_json::to_string_pretty(&capabilities).expect("serialize capabilities")
        );
        return;
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        protocol_version = PROTOCOL_VERSION,
        endpoint = default_ipc_endpoint(),
        os = %capabilities.os_name,
        "noisy-crap-daemon Stage 1.1 skeleton initialized (run with --check-config for diagnostics)"
    );
}
