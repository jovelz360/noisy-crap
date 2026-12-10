mod ipc_client;

use noisy_crap_ipc::AppConfig;

use crate::ipc_client::{local_ipc_metadata, IpcMetadata};

#[tauri::command]
fn get_ipc_metadata() -> IpcMetadata {
    local_ipc_metadata()
}

#[tauri::command]
fn get_default_config() -> AppConfig {
    AppConfig::default()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_ipc_metadata,
            get_default_config
        ])
        .run(tauri::generate_context!())
        .expect("error while running Noisy Crap desktop application");
}
