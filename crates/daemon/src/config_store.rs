use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use noisy_crap_ipc::{AppConfig, VpsPeerConfig};
use tracing::{info, warn};

/// Offline-first local JSON configuration store and daemon-side WireGuard key vault.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    pub path: PathBuf,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Resolve the default persisted config path, preferring system-wide storage when writable
    /// and falling back cleanly to the current user's profile directory when unprivileged.
    pub fn default_path() -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            let system_path = PathBuf::from(r"C:\ProgramData\NoisyCrap\config.json");
            if is_location_writable(&system_path) {
                return system_path;
            }
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                return PathBuf::from(local_app_data)
                    .join("NoisyCrap")
                    .join("config.json");
            }
            system_path
        }
        #[cfg(not(target_os = "windows"))]
        {
            let system_path = PathBuf::from("/etc/noisy-crap/config.json");
            if is_location_writable(&system_path) {
                return system_path;
            }
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home)
                    .join(".config")
                    .join("noisy-crap")
                    .join("config.json");
            }
            system_path
        }
    }

    /// Load config from disk, or return `AppConfig::default()` if absent/corrupt.
    pub fn load_or_default(&self) -> AppConfig {
        match fs::read_to_string(&self.path) {
            Ok(raw) => match serde_json::from_str::<AppConfig>(&raw) {
                Ok(cfg) => {
                    info!(path = %self.path.display(), "loaded persisted configuration");
                    cfg
                }
                Err(err) => {
                    warn!(
                        path = %self.path.display(),
                        error = %err,
                        "corrupt config.json; falling back to default configuration"
                    );
                    AppConfig::default()
                }
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => AppConfig::default(),
            Err(err) => {
                warn!(
                    path = %self.path.display(),
                    error = %err,
                    "unable to read config.json; using defaults"
                );
                AppConfig::default()
            }
        }
    }

    /// Atomically persist `config` to disk using a sibling `.tmp` file.
    pub fn save(&self, config: &AppConfig) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tmp_path = self.path.with_extension("json.tmp");
        fs::write(&tmp_path, json)?;

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            if self.path.exists() {
                fs::remove_file(&self.path)?;
                fs::rename(&tmp_path, &self.path)?;
            } else {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
        Ok(())
    }

    /// Sibling daemon-only file storing the WireGuard private key (never echoed over IPC).
    pub fn wireguard_key_path(&self) -> PathBuf {
        self.path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("vps_peer.wg.key")
    }

    /// Parse a standard WireGuard `.conf`, store `PrivateKey` daemon-side only,
    /// and return a sanitized `VpsPeerConfig` for IPC/UI display.
    pub fn import_wireguard_conf(&self, conf_text: &str) -> Result<VpsPeerConfig, String> {
        let parsed = parse_wireguard_ini(conf_text)?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to prepare config directory: {e}"))?;
        }
        let key_path = self.wireguard_key_path();
        fs::write(&key_path, parsed.private_key.as_bytes())
            .map_err(|e| format!("failed to store WireGuard private key: {e}"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }

        Ok(VpsPeerConfig {
            endpoint: parsed.endpoint,
            server_public_key: parsed.server_public_key,
            client_address_cidr: parsed.client_address_cidr,
            bucket_sizes: vec![512, 1400],
            has_private_key: true,
        })
    }
}

struct ParsedWireGuardConf {
    private_key: String,
    client_address_cidr: String,
    server_public_key: String,
    endpoint: String,
}

fn validate_wireguard_key(key: &str, field_name: &str) -> Result<(), String> {
    let trimmed = key.trim();
    if trimmed.len() != 44 || !trimmed.ends_with('=') {
        return Err(format!(
            "invalid {field_name}: expected 44-character base64 WireGuard key"
        ));
    }
    let valid_chars = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=');
    if !valid_chars {
        return Err(format!("invalid {field_name}: non-base64 characters"));
    }
    Ok(())
}

fn parse_wireguard_ini(conf_text: &str) -> Result<ParsedWireGuardConf, String> {
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut private_key: Option<String> = None;
    let mut address: Option<String> = None;
    let mut public_key: Option<String> = None;
    let mut endpoint: Option<String> = None;

    for raw_line in conf_text.lines() {
        let line = raw_line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => Section::Interface,
                "peer" => Section::Peer,
                _ => Section::None,
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        match (section, key.as_str()) {
            (Section::Interface, "privatekey") => private_key = Some(val),
            (Section::Interface, "address") => {
                // Take the first comma-separated CIDR if dual-stack is listed
                let first = val.split(',').next().unwrap_or("").trim().to_string();
                if !first.is_empty() {
                    address = Some(first);
                }
            }
            (Section::Peer, "publickey") => public_key = Some(val),
            (Section::Peer, "endpoint") => endpoint = Some(val),
            _ => {}
        }
    }

    let private_key =
        private_key.ok_or_else(|| "missing [Interface] PrivateKey".to_string())?;
    let client_address_cidr =
        address.ok_or_else(|| "missing [Interface] Address".to_string())?;
    let server_public_key =
        public_key.ok_or_else(|| "missing [Peer] PublicKey".to_string())?;
    let endpoint = endpoint.ok_or_else(|| "missing [Peer] Endpoint".to_string())?;

    validate_wireguard_key(&private_key, "PrivateKey")?;
    validate_wireguard_key(&server_public_key, "PublicKey")?;
    if !client_address_cidr.contains('/') {
        return Err("invalid [Interface] Address: expected CIDR notation (e.g. 10.66.0.2/32)".to_string());
    }
    if !endpoint.contains(':') || endpoint.starts_with(':') || endpoint.ends_with(':') {
        return Err("invalid [Peer] Endpoint: expected host:port".to_string());
    }

    Ok(ParsedWireGuardConf {
        private_key,
        client_address_cidr,
        server_public_key,
        endpoint,
    })
}

fn is_location_writable(path: &Path) -> bool {
    if path.exists() {
        return fs::OpenOptions::new().write(true).open(path).is_ok();
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if !parent.exists() && fs::create_dir_all(parent).is_err() {
        return false;
    }
    let probe = parent.join(".write-probe.tmp");
    match fs::write(&probe, b"") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "noisy-crap-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn config_save_and_load_roundtrip() {
        let dir = temp_config_dir("roundtrip");
        let store = ConfigStore::new(dir.join("config.json"));

        // Missing file loads default
        let initial = store.load_or_default();
        assert_eq!(initial, AppConfig::default());

        let mut updated = initial.clone();
        updated.wifi.trusted_ssids.push("HomeLab".to_string());
        updated.traffic_morph.bandwidth_cap_kbps = 512;
        store.save(&updated).expect("save config");

        let reloaded = store.load_or_default();
        assert_eq!(reloaded, updated);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wireguard_import_stores_private_key_separately_and_sanitizes_output() {
        let dir = temp_config_dir("wg");
        let store = ConfigStore::new(dir.join("config.json"));

        let priv_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let pub_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        let conf = format!(
            "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.66.0.2/32, fd00::2/128\n\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 203.0.113.10:51820\n"
        );

        let peer = store.import_wireguard_conf(&conf).expect("valid wg conf");
        assert_eq!(peer.endpoint, "203.0.113.10:51820");
        assert_eq!(peer.server_public_key, pub_key);
        assert_eq!(peer.client_address_cidr, "10.66.0.2/32");
        assert_eq!(peer.bucket_sizes, vec![512, 1400]);
        assert!(peer.has_private_key);

        let serialized = serde_json::to_string(&peer).unwrap();
        assert!(!serialized.contains(priv_key));
        assert_eq!(
            fs::read_to_string(store.wireguard_key_path()).unwrap(),
            priv_key
        );

        assert!(store.import_wireguard_conf("[Interface]\nAddress = 10.0.0.1/32").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
