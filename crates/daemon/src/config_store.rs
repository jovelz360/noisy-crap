use std::path::PathBuf;

use noisy_crap_ipc::AppConfig;

/// Offline-first local configuration store (persisted JSON; Stage 1.2 wires disk load/save).
#[derive(Debug, Clone)]
pub struct ConfigStore {
    pub path: PathBuf,
}

impl ConfigStore {
    pub fn default_path() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            PathBuf::from(r"C:\ProgramData\NoisyCrap\config.json")
        }
        #[cfg(not(target_os = "windows"))]
        {
            PathBuf::from("/etc/noisy-crap/config.json")
        }
    }

    pub fn load_or_default(&self) -> AppConfig {
        AppConfig::default()
    }
}
