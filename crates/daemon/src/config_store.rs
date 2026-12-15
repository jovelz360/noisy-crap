use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use noisy_crap_ipc::{AppConfig, VpsPeerConfig};
use tracing::{info, warn};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Offline-first local JSON configuration store and daemon-side WireGuard key vault.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    pub path: PathBuf,
    save_lock: Arc<Mutex<()>>,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            save_lock: Arc::new(Mutex::new(())),
        }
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
                Ok(mut cfg) => {
                    cfg.sanitize();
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

    /// Atomically persist `config` to disk using a unique sibling `.tmp` file + fsync + replace.
    pub fn save(&self, config: &AppConfig) -> io::Result<()> {
        let _guard = self
            .save_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(config)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        write_atomic_bytes(&self.path, json.as_bytes(), false)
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
        if let Ok(meta) = fs::symlink_metadata(&key_path) {
            if meta.file_type().is_symlink() {
                return Err("refusing to overwrite symlink WireGuard key path".to_string());
            }
        }
        write_atomic_bytes(&key_path, parsed.private_key.as_bytes(), true)
            .map_err(|e| format!("failed to store WireGuard private key: {e}"))?;

        Ok(VpsPeerConfig {
            endpoint: parsed.endpoint,
            server_public_key: parsed.server_public_key,
            client_address_cidr: parsed.client_address_cidr,
            bucket_sizes: vec![512, 1360],
            has_private_key: true,
        })
    }
}

fn unique_tmp_path(target: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    target.with_file_name(format!(".{name}.{pid}.{seq}.tmp"))
}

fn write_atomic_bytes(target: &Path, bytes: &[u8], secret_mode: bool) -> io::Result<()> {
    let tmp_path = unique_tmp_path(target);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if secret_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret_mode;

    let mut file = opts.open(&tmp_path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if let Err(err) = atomic_replace_file(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_w: Vec<u16> = src
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both paths are valid null-terminated UTF-16 strings.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(src, dst)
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
    let decoded = B64
        .decode(trimmed)
        .map_err(|_| format!("invalid {field_name}: invalid base64 WireGuard key"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "invalid {field_name}: expected 32-byte base64 WireGuard key"
        ));
    }
    Ok(())
}

fn validate_ipv4_cidr(cidr: &str) -> Result<(), String> {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return Err("invalid [Interface] Address: expected CIDR notation (e.g. 10.66.0.2/32)".to_string());
    };
    if ip_str.trim().parse::<Ipv4Addr>().is_err() {
        return Err("invalid [Interface] Address: expected valid IPv4 address".to_string());
    }
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .map_err(|_| "invalid [Interface] Address: invalid CIDR prefix length".to_string())?;
    if prefix > 32 {
        return Err("invalid [Interface] Address: IPv4 CIDR prefix must be <= 32".to_string());
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    let trimmed = endpoint.trim();
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, after)) = rest.split_once("]:") else {
            return Err("invalid [Peer] Endpoint: malformed IPv6 bracket endpoint".to_string());
        };
        (h, after)
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return Err("invalid [Peer] Endpoint: IPv6 address must be bracketed".to_string());
        }
        (h, p)
    } else {
        return Err("invalid [Peer] Endpoint: expected host:port".to_string());
    };

    if host.trim().is_empty() {
        return Err("invalid [Peer] Endpoint: empty host".to_string());
    }
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| "invalid [Peer] Endpoint: invalid UDP port".to_string())?;
    if port == 0 {
        return Err("invalid [Peer] Endpoint: port must be >= 1".to_string());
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
    let mut peer_sections = 0usize;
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
                "peer" => {
                    peer_sections += 1;
                    if peer_sections > 1 {
                        return Err("WireGuard config must contain only a single [Peer] section".to_string());
                    }
                    Section::Peer
                }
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
                // Take the first comma-separated IPv4 CIDR if dual-stack is listed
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
    validate_ipv4_cidr(&client_address_cidr)?;
    validate_endpoint(&endpoint)?;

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

        let priv_key = B64.encode([0x11u8; 32]);
        let pub_key = B64.encode([0x22u8; 32]);
        let conf = format!(
            "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.66.0.2/32, fd00::2/128\n\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 203.0.113.10:51820\n"
        );

        let peer = store.import_wireguard_conf(&conf).expect("valid wg conf");
        assert_eq!(peer.endpoint, "203.0.113.10:51820");
        assert_eq!(peer.server_public_key, pub_key);
        assert_eq!(peer.client_address_cidr, "10.66.0.2/32");
        assert_eq!(peer.bucket_sizes, vec![512, 1360]);
        assert!(peer.has_private_key);

        let serialized = serde_json::to_string(&peer).unwrap();
        assert!(!serialized.contains(&priv_key));
        assert_eq!(
            fs::read_to_string(store.wireguard_key_path()).unwrap(),
            priv_key
        );

        assert!(store.import_wireguard_conf("[Interface]\nAddress = 10.0.0.1/32").is_err());
        // Reject duplicate [Peer], invalid base64 key, invalid CIDR, invalid port
        let dup_peer = format!("{conf}\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 203.0.113.11:51820\n");
        assert!(store.import_wireguard_conf(&dup_peer).is_err());
        let bad_b64 = format!(
            "[Interface]\nPrivateKey = !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!=\nAddress = 10.66.0.2/32\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 203.0.113.10:51820\n"
        );
        assert!(store.import_wireguard_conf(&bad_b64).is_err());
        let bad_cidr = format!(
            "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.66.0.2/99\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 203.0.113.10:51820\n"
        );
        assert!(store.import_wireguard_conf(&bad_cidr).is_err());
        let bad_port = format!(
            "[Interface]\nPrivateKey = {priv_key}\nAddress = 10.66.0.2/32\n[Peer]\nPublicKey = {pub_key}\nEndpoint = 203.0.113.10:0\n"
        );
        assert!(store.import_wireguard_conf(&bad_port).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
