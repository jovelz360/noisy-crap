mod ipc_client;

use noisy_crap_ipc::{
    AppConfig, BluetoothConfig, DaemonStateSnapshot, EmShieldConfig, IpcRequest, IpcResponse,
    SecurityLevel, SecurityMode, SensitiveAppRule, TrafficMorphConfig, WifiConfig,
};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager,
};

use crate::ipc_client::{
    default_endpoint, local_ipc_metadata, send_request, spawn_event_subscriber, IpcMetadata,
};

fn expect_ack(resp: IpcResponse) -> Result<(), String> {
    match resp {
        IpcResponse::Ack => Ok(()),
        IpcResponse::Error { message, .. } => Err(message),
        other => Err(format!("unexpected IPC response: {other:?}")),
    }
}

#[tauri::command]
fn get_ipc_metadata() -> IpcMetadata {
    local_ipc_metadata()
}

#[tauri::command]
fn get_default_config() -> AppConfig {
    AppConfig::default()
}

#[tauri::command]
async fn get_snapshot() -> Result<DaemonStateSnapshot, String> {
    let endpoint = default_endpoint();
    match send_request(&endpoint, IpcRequest::GetSnapshot).await? {
        IpcResponse::Snapshot(snap) => Ok(snap),
        IpcResponse::Error { message, .. } => Err(message),
        other => Err(format!("unexpected response to GetSnapshot: {other:?}")),
    }
}

#[tauri::command]
async fn set_security_mode(mode: SecurityMode) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(send_request(&endpoint, IpcRequest::SetSecurityMode(mode)).await?)
}

#[tauri::command]
async fn update_wifi_config(wifi: WifiConfig) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(send_request(&endpoint, IpcRequest::UpdateWifiConfig(wifi)).await?)
}

#[tauri::command]
async fn update_em_config(em: EmShieldConfig) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(send_request(&endpoint, IpcRequest::UpdateEmConfig(em)).await?)
}

#[tauri::command]
async fn update_traffic_config(traffic: TrafficMorphConfig) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(send_request(&endpoint, IpcRequest::UpdateTrafficConfig(traffic)).await?)
}

#[tauri::command]
async fn import_vps_wireguard_config(conf_text: String) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(
        send_request(&endpoint, IpcRequest::ImportVpsWireGuardConfig { conf_text }).await?,
    )
}

#[tauri::command]
async fn update_bluetooth_config(bluetooth: BluetoothConfig) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(send_request(&endpoint, IpcRequest::UpdateBluetoothConfig(bluetooth)).await?)
}

#[tauri::command]
async fn trigger_bluetooth_pairing(duration_secs: u64) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(
        send_request(&endpoint, IpcRequest::TriggerBluetoothPairing { duration_secs }).await?,
    )
}

#[tauri::command]
async fn update_watchlist(rules: Vec<SensitiveAppRule>) -> Result<(), String> {
    let endpoint = default_endpoint();
    expect_ack(send_request(&endpoint, IpcRequest::UpdateWatchlist(rules)).await?)
}

fn send_tray_mode(app: AppHandle, mode: SecurityMode) {
    let endpoint = default_endpoint();
    tauri::async_runtime::spawn(async move {
        let res = match send_request(&endpoint, IpcRequest::SetSecurityMode(mode)).await {
            Ok(resp) => expect_ack(resp),
            Err(err) => Err(err),
        };
        if let Err(err) = res {
            let _ = app.emit(
                "daemon://alert",
                serde_json::json!({
                    "severity": "warning",
                    "code": "TRAY_ACTION_FAILED",
                    "message": format!("Tray security mode change failed: {err}")
                }),
            );
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Show Noisy Crap", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let auto_item = MenuItem::with_id(app, "mode_auto", "Auto-Context Mode", true, None::<&str>)?;
            let l0_item = MenuItem::with_id(app, "mode_l0", "Lock Level 0: Dormant", true, None::<&str>)?;
            let l1_item = MenuItem::with_id(app, "mode_l1", "Lock Level 1: Public Shield", true, None::<&str>)?;
            let l2_item = MenuItem::with_id(app, "mode_l2", "Lock Level 2: Phantom Mode", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit UI", true, None::<&str>)?;

            let tray_menu = Menu::with_items(
                app,
                &[
                    &show_item, &sep1, &auto_item, &l0_item, &l1_item, &l2_item, &sep2, &quit_item,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("Noisy Crap — Zero-Silhouette")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "mode_auto" => send_tray_mode(app.clone(), SecurityMode::AutoContext),
                    "mode_l0" => send_tray_mode(
                        app.clone(),
                        SecurityMode::ManualOverride(SecurityLevel::Level0Dormant),
                    ),
                    "mode_l1" => send_tray_mode(
                        app.clone(),
                        SecurityMode::ManualOverride(SecurityLevel::Level1PublicShield),
                    ),
                    "mode_l2" => send_tray_mode(
                        app.clone(),
                        SecurityMode::ManualOverride(SecurityLevel::Level2PhantomMode),
                    ),
                    "quit" => app.exit(0),
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;

            spawn_event_subscriber(app.handle().clone(), default_endpoint());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_ipc_metadata,
            get_default_config,
            get_snapshot,
            set_security_mode,
            update_wifi_config,
            update_em_config,
            update_traffic_config,
            import_vps_wireguard_config,
            update_bluetooth_config,
            trigger_bluetooth_pairing,
            update_watchlist,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Noisy Crap desktop application");
}
