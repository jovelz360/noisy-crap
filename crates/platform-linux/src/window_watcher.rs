use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use noisy_crap_core::{PlatformResult, WindowWatcher};
use noisy_crap_ipc::{ActiveWindowInfo, WindowRect};
use tokio::sync::watch;

/// Magic header for Sway / i3 native Unix socket binary IPC (`i3-ipc`).
pub const I3_IPC_MAGIC: &[u8; 6] = b"i3-ipc";
/// Sway / i3 IPC message type for `GET_TREE`.
pub const I3_IPC_MSG_GET_TREE: u32 = 4;

/// Detected Linux display server / compositor environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayServer {
    Hyprland,
    Sway,
    WaylandGeneric,
    X11,
    Headless,
}

/// Detect the active Linux display server from environment variables in priority order.
pub fn detect_display_server_from_env(
    hyprland_sig: Option<&str>,
    swaysock: Option<&str>,
    i3sock: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
    xdg_session_type: Option<&str>,
) -> DisplayServer {
    if hyprland_sig.is_some_and(|s| !s.trim().is_empty()) {
        return DisplayServer::Hyprland;
    }
    if swaysock.is_some_and(|s| !s.trim().is_empty()) {
        return DisplayServer::Sway;
    }
    if wayland_display.is_some_and(|s| !s.trim().is_empty())
        || xdg_session_type.is_some_and(|s| s.eq_ignore_ascii_case("wayland"))
    {
        return DisplayServer::WaylandGeneric;
    }
    if display.is_some_and(|s| !s.trim().is_empty())
        || i3sock.is_some_and(|s| !s.trim().is_empty())
        || xdg_session_type.is_some_and(|s| s.eq_ignore_ascii_case("x11"))
    {
        return DisplayServer::X11;
    }
    DisplayServer::Headless
}

/// Extracted X11 window properties from `xprop -id <id>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct X11WindowProps {
    pub pid: Option<u32>,
    pub title: Option<String>,
    pub class_name: Option<String>,
}

/// Parse Hyprland `j/activewindow` JSON response into `ActiveWindowInfo`.
pub fn parse_hyprland_active_window_json(raw: &str) -> Option<ActiveWindowInfo> {
    let val: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let obj = val.as_object()?;
    if obj.is_empty() {
        return None;
    }

    let pid = obj.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let class_name = obj
        .get("class")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            obj.get("initialClass")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string();
    let title = obj
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| obj.get("initialTitle").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();

    if pid == 0 && class_name.is_empty() && title.is_empty() {
        return None;
    }

    let native_handle = obj
        .get("address")
        .and_then(|v| v.as_str())
        .and_then(|s| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(pid as u64);

    let at = obj.get("at").and_then(|v| v.as_array());
    let size = obj.get("size").and_then(|v| v.as_array());
    let rect = WindowRect {
        x: at
            .and_then(|a| a.first())
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32,
        y: at
            .and_then(|a| a.get(1))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32,
        width: size
            .and_then(|s| s.first())
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        height: size
            .and_then(|s| s.get(1))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
    };

    Some(ActiveWindowInfo {
        pid,
        process_name: if class_name.is_empty() {
            "unknown".to_string()
        } else {
            class_name
        },
        executable_path: None,
        window_title: title,
        native_handle,
        rect,
    })
}

/// Encode a Sway / i3 binary IPC request frame (`"i3-ipc" + len_le + type_le + payload`).
pub fn encode_i3_ipc_request(msg_type: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(I3_IPC_MAGIC);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse a 14-byte Sway / i3 IPC response header into `(payload_len, msg_type)`.
pub fn parse_i3_ipc_header(hdr: &[u8; 14]) -> Option<(u32, u32)> {
    if &hdr[..6] != I3_IPC_MAGIC {
        return None;
    }
    let len = u32::from_le_bytes([hdr[6], hdr[7], hdr[8], hdr[9]]);
    let msg_type = u32::from_le_bytes([hdr[10], hdr[11], hdr[12], hdr[13]]);
    Some((len, msg_type))
}

fn find_focused_sway_node(node: &serde_json::Value) -> Option<&serde_json::Value> {
    if node.get("focused").and_then(|v| v.as_bool()) == Some(true) {
        return Some(node);
    }
    for branch_key in ["nodes", "floating_nodes"] {
        if let Some(children) = node.get(branch_key).and_then(|v| v.as_array()) {
            for child in children {
                if let Some(found) = find_focused_sway_node(child) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// Parse Sway / i3 `GET_TREE` JSON into the currently focused `ActiveWindowInfo`.
pub fn parse_sway_tree_focused_window_json(raw: &str) -> Option<ActiveWindowInfo> {
    let root: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let focused = find_focused_sway_node(&root)?;

    let node_type = focused.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if !node_type.is_empty() && node_type != "con" && node_type != "floating_con" {
        return None;
    }

    let pid = focused.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let title = focused
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let app_id = focused
        .get("app_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            focused
                .get("window_properties")
                .and_then(|wp| wp.get("class"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });

    if pid == 0 && app_id.is_none() && title.is_empty() {
        return None;
    }

    let rect_obj = focused.get("rect").and_then(|v| v.as_object());
    let rect = WindowRect {
        x: rect_obj
            .and_then(|r| r.get("x"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32,
        y: rect_obj
            .and_then(|r| r.get("y"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0) as i32,
        width: rect_obj
            .and_then(|r| r.get("width"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        height: rect_obj
            .and_then(|r| r.get("height"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
    };

    let native_handle = focused
        .get("id")
        .and_then(|v| v.as_u64())
        .unwrap_or(pid as u64);

    Some(ActiveWindowInfo {
        pid,
        process_name: app_id.unwrap_or_else(|| "unknown".to_string()),
        executable_path: None,
        window_title: title,
        native_handle,
        rect,
    })
}

/// Parse X11 root `_NET_ACTIVE_WINDOW` output into a non-zero X11 Window ID.
pub fn parse_x11_active_window_id(xprop_root_output: &str) -> Option<u64> {
    let idx = xprop_root_output.find("0x")?;
    let hex_slice = &xprop_root_output[idx + 2..];
    let hex_digits: String = hex_slice
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_digits.is_empty() {
        return None;
    }
    let id = u64::from_str_radix(&hex_digits, 16).ok()?;
    if id == 0 {
        None
    } else {
        Some(id)
    }
}

fn extract_quoted_values(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut cur = String::new();

    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            if in_quotes {
                out.push(std::mem::take(&mut cur));
                in_quotes = false;
            } else {
                in_quotes = true;
            }
            continue;
        }
        if in_quotes {
            cur.push(ch);
        }
    }
    out
}

/// Parse `xprop -id <win> _NET_WM_PID _NET_WM_NAME WM_NAME WM_CLASS` output.
pub fn parse_x11_window_props(xprop_win_output: &str) -> X11WindowProps {
    let mut props = X11WindowProps::default();

    for line in xprop_win_output.lines() {
        let trimmed = line.trim();
        if let Some((_, rhs)) = trimmed.split_once('=') {
            let rhs = rhs.trim();
            if trimmed.starts_with("_NET_WM_PID") {
                if let Ok(pid) = rhs.parse::<u32>() {
                    props.pid = Some(pid);
                }
            } else if trimmed.starts_with("_NET_WM_NAME") {
                if let Some(first) = extract_quoted_values(rhs).into_iter().next() {
                    props.title = Some(first);
                }
            } else if trimmed.starts_with("WM_NAME") && props.title.is_none() {
                if let Some(first) = extract_quoted_values(rhs).into_iter().next() {
                    props.title = Some(first);
                }
            } else if trimmed.starts_with("WM_CLASS") {
                // `WM_CLASS(STRING) = "keepassxc", "KeePassXC"` -> prefer instance or class
                let vals = extract_quoted_values(rhs);
                if let Some(cls) = vals.last().or_else(|| vals.first()) {
                    if !cls.is_empty() {
                        props.class_name = Some(cls.clone());
                    }
                }
            }
        }
    }

    props
}

/// Parse `xwininfo -id <win>` bounding geometry lines.
pub fn parse_xwininfo_geometry(xwininfo_output: &str) -> WindowRect {
    let mut rect = WindowRect {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };

    for line in xwininfo_output.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Absolute upper-left X:") {
            rect.x = v.trim().parse::<i32>().unwrap_or(rect.x);
        } else if let Some(v) = trimmed.strip_prefix("Absolute upper-left Y:") {
            rect.y = v.trim().parse::<i32>().unwrap_or(rect.y);
        } else if let Some(v) = trimmed.strip_prefix("Width:") {
            rect.width = v.trim().parse::<u32>().unwrap_or(rect.width);
        } else if let Some(v) = trimmed.strip_prefix("Height:") {
            rect.height = v.trim().parse::<u32>().unwrap_or(rect.height);
        }
    }

    rect
}

/// Linux Release 2 Active Window Watcher (Hyprland IPC, Sway/i3 IPC, Wayland, X11 `_NET_ACTIVE_WINDOW`).
pub struct LinuxWindowWatcher {
    tx: watch::Sender<Option<ActiveWindowInfo>>,
    stop_ctrl: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl LinuxWindowWatcher {
    /// Start monitoring foreground window focus changes at a low-overhead 250ms cadence.
    pub fn new() -> Self {
        let initial = query_foreground_window_live();
        let (tx, _rx) = watch::channel(initial);
        let stop_ctrl = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let mut worker = None;

        if detect_current_display_server() != DisplayServer::Headless {
            let tx_bg = tx.clone();
            let stop_bg = Arc::clone(&stop_ctrl);
            worker = std::thread::Builder::new()
                .name("linux-window-watcher".to_string())
                .spawn(move || {
                    let (lock, cv) = &*stop_bg;
                    loop {
                        let deadline = std::time::Instant::now() + Duration::from_millis(250);
                        let mut guard = lock.lock().unwrap();
                        while !*guard {
                            let now = std::time::Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let (next_g, _) = cv
                                .wait_timeout(guard, deadline.saturating_duration_since(now))
                                .unwrap();
                            guard = next_g;
                        }
                        if *guard {
                            break;
                        }
                        drop(guard);
                        let next = query_foreground_window_live();
                        if *tx_bg.borrow() != next {
                            tx_bg.send_replace(next);
                        }
                    }
                })
                .ok();
        }

        Self {
            tx,
            stop_ctrl,
            worker,
        }
    }

    /// Construct a watcher without spawning a background polling thread (for unit tests).
    pub fn new_passive() -> Self {
        let (tx, _rx) = watch::channel(None);
        Self {
            tx,
            stop_ctrl: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
            worker: None,
        }
    }
}

impl Default for LinuxWindowWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LinuxWindowWatcher {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.stop_ctrl;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[async_trait]
impl WindowWatcher for LinuxWindowWatcher {
    async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>> {
        // Non-blocking snapshot from the dedicated 250ms watcher thread; never blocks Tokio workers.
        Ok(self.tx.borrow().clone())
    }

    async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>> {
        Ok(self.tx.subscribe())
    }
}

fn detect_current_display_server() -> DisplayServer {
    #[cfg(target_os = "linux")]
    {
        let hypr = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok();
        let sway = std::env::var("SWAYSOCK").ok();
        let i3 = std::env::var("I3SOCK").ok();
        let wayland = std::env::var("WAYLAND_DISPLAY").ok();
        let display = std::env::var("DISPLAY").ok();
        let session = std::env::var("XDG_SESSION_TYPE").ok();
        detect_display_server_from_env(
            hypr.as_deref(),
            sway.as_deref(),
            i3.as_deref(),
            wayland.as_deref(),
            display.as_deref(),
            session.as_deref(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        DisplayServer::Headless
    }
}

#[cfg(target_os = "linux")]
fn enrich_from_proc(mut info: ActiveWindowInfo) -> ActiveWindowInfo {
    if info.pid == 0 {
        return info;
    }
    if info.executable_path.is_none() {
        if let Ok(exe_path) = std::fs::read_link(format!("/proc/{}/exe", info.pid)) {
            if let Some(file_name) = exe_path.file_name().and_then(|s| s.to_str()) {
                if !file_name.is_empty() && info.process_name == "unknown" {
                    info.process_name = file_name.to_string();
                }
            }
            info.executable_path = Some(exe_path.to_string_lossy().to_string());
        }
    }
    if info.process_name == "unknown" {
        if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", info.pid)) {
            let trimmed = comm.trim();
            if !trimmed.is_empty() {
                info.process_name = trimmed.to_string();
            }
        }
    }
    info
}

#[cfg(target_os = "linux")]
fn query_hyprland_window() -> Option<ActiveWindowInfo> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    let sig = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok()?;
    let mut candidates = Vec::new();
    if let Ok(xdg_rt) = std::env::var("XDG_RUNTIME_DIR") {
        candidates.push(
            PathBuf::from(xdg_rt)
                .join("hypr")
                .join(&sig)
                .join(".socket.sock"),
        );
    }
    candidates.push(PathBuf::from("/tmp/hypr").join(&sig).join(".socket.sock"));

    let sock_path = candidates.into_iter().find(|p| p.exists())?;
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
    stream.write_all(b"j/activewindow").ok()?;
    stream.flush().ok()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    parse_hyprland_active_window_json(&raw).map(enrich_from_proc)
}

#[cfg(target_os = "linux")]
fn query_sway_or_i3_window(sock_env_key: &str) -> Option<ActiveWindowInfo> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let sock_path = std::env::var(sock_env_key).ok()?;
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));

    let req = encode_i3_ipc_request(I3_IPC_MSG_GET_TREE, &[]);
    stream.write_all(&req).ok()?;
    stream.flush().ok()?;

    let mut hdr = [0u8; 14];
    stream.read_exact(&mut hdr).ok()?;
    let (len, _msg_type) = parse_i3_ipc_header(&hdr)?;
    if len == 0 || len > 8 * 1024 * 1024 {
        return None;
    }

    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).ok()?;
    let raw = String::from_utf8(payload).ok()?;
    parse_sway_tree_focused_window_json(&raw).map(enrich_from_proc)
}

#[cfg(target_os = "linux")]
fn query_x11_window() -> Option<ActiveWindowInfo> {
    use std::process::Command;

    if std::env::var("I3SOCK").is_ok_and(|s| !s.trim().is_empty()) {
        if let Some(win) = query_sway_or_i3_window("I3SOCK") {
            return Some(win);
        }
    }

    let root_out = Command::new("xprop")
        .args(["-root", "_NET_ACTIVE_WINDOW"])
        .output()
        .ok()?;
    if !root_out.status.success() {
        return None;
    }
    let win_id = parse_x11_active_window_id(&String::from_utf8_lossy(&root_out.stdout))?;
    let hex_id = format!("0x{win_id:x}");

    let props_out = Command::new("xprop")
        .args([
            "-id",
            &hex_id,
            "_NET_WM_PID",
            "_NET_WM_NAME",
            "WM_NAME",
            "WM_CLASS",
        ])
        .output()
        .ok()?;
    if !props_out.status.success() {
        return None;
    }
    let props = parse_x11_window_props(&String::from_utf8_lossy(&props_out.stdout));

    let rect = Command::new("xwininfo")
        .args(["-id", &hex_id])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_xwininfo_geometry(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(WindowRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        });

    let pid = props.pid.unwrap_or(0);
    let process_name = props.class_name.unwrap_or_else(|| "unknown".to_string());
    let window_title = props.title.unwrap_or_default();

    Some(enrich_from_proc(ActiveWindowInfo {
        pid,
        process_name,
        executable_path: None,
        window_title,
        native_handle: win_id,
        rect,
    }))
}

#[cfg(target_os = "linux")]
fn query_wayland_generic_window() -> Option<ActiveWindowInfo> {
    use std::process::Command;

    // Try KDE kdotool if available on Wayland KDE Plasma
    if let Ok(out) = Command::new("kdotool").arg("getactivewindow").output() {
        if out.status.success() {
            let wid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !wid.is_empty() {
                let title = Command::new("kdotool")
                    .args(["getwindowname", &wid])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                let pid = Command::new("kdotool")
                    .args(["getwindowpid", &wid])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
                    .unwrap_or(0);
                let cls = Command::new("kdotool")
                    .args(["getwindowclassname", &wid])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "unknown".to_string());
                return Some(enrich_from_proc(ActiveWindowInfo {
                    pid,
                    process_name: cls,
                    executable_path: None,
                    window_title: title,
                    native_handle: pid as u64,
                    rect: WindowRect {
                        x: 0,
                        y: 0,
                        width: 0,
                        height: 0,
                    },
                }));
            }
        }
    }

    // Also try XWayland active window fallback if DISPLAY is exported
    if std::env::var("DISPLAY").is_ok_and(|s| !s.trim().is_empty()) {
        return query_x11_window();
    }

    None
}

fn query_foreground_window_live() -> Option<ActiveWindowInfo> {
    #[cfg(target_os = "linux")]
    {
        match detect_current_display_server() {
            DisplayServer::Hyprland => query_hyprland_window(),
            DisplayServer::Sway => query_sway_or_i3_window("SWAYSOCK"),
            DisplayServer::WaylandGeneric => query_wayland_generic_window(),
            DisplayServer::X11 => query_x11_window(),
            DisplayServer::Headless => None,
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_server_detection_respects_priority() {
        assert_eq!(
            detect_display_server_from_env(
                Some("abc123"),
                Some("/run/user/1000/sway.sock"),
                None,
                Some("wayland-1"),
                Some(":0"),
                Some("wayland"),
            ),
            DisplayServer::Hyprland
        );
        assert_eq!(
            detect_display_server_from_env(
                None,
                Some("/run/user/1000/sway.sock"),
                None,
                Some("wayland-1"),
                Some(":0"),
                Some("wayland"),
            ),
            DisplayServer::Sway
        );
        assert_eq!(
            detect_display_server_from_env(
                None,
                None,
                None,
                Some("wayland-0"),
                Some(":0"),
                Some("wayland"),
            ),
            DisplayServer::WaylandGeneric
        );
        assert_eq!(
            detect_display_server_from_env(None, None, None, None, Some(":0"), Some("x11")),
            DisplayServer::X11
        );
        assert_eq!(
            detect_display_server_from_env(None, None, None, None, None, None),
            DisplayServer::Headless
        );
    }

    #[test]
    fn parses_hyprland_activewindow_json_and_empty_object() {
        assert!(parse_hyprland_active_window_json("{}").is_none());

        let sample = r#"{
            "address": "0x55a1c80f9b20",
            "at": [120, 80],
            "size": [1100, 760],
            "class": "org.keepassxc.KeePassXC",
            "title": "Vault.kdbx [Locked] - KeePassXC",
            "pid": 4242
        }"#;
        let info = parse_hyprland_active_window_json(sample).expect("parse hyprland json");
        assert_eq!(info.pid, 4242);
        assert_eq!(info.process_name, "org.keepassxc.KeePassXC");
        assert_eq!(info.window_title, "Vault.kdbx [Locked] - KeePassXC");
        assert_eq!(info.native_handle, 0x55a1c80f9b20);
        assert_eq!(info.rect.x, 120);
        assert_eq!(info.rect.y, 80);
        assert_eq!(info.rect.width, 1100);
        assert_eq!(info.rect.height, 760);
    }

    #[test]
    fn sway_i3_ipc_framing_and_tree_parsing() {
        let req = encode_i3_ipc_request(I3_IPC_MSG_GET_TREE, &[]);
        assert_eq!(req.len(), 14);
        let hdr: [u8; 14] = req.try_into().unwrap();
        assert_eq!(parse_i3_ipc_header(&hdr), Some((0, I3_IPC_MSG_GET_TREE)));

        let bad_hdr = *b"not-i3\x00\x00\x00\x00\x04\x00\x00\x00";
        assert_eq!(parse_i3_ipc_header(&bad_hdr), None);

        let tree_json = r#"{
            "id": 1,
            "name": "root",
            "focused": false,
            "nodes": [
                {
                    "id": 2,
                    "name": "eDP-1",
                    "focused": false,
                    "floating_nodes": [
                        {
                            "id": 99,
                            "name": "1Password",
                            "app_id": "1password",
                            "pid": 8112,
                            "focused": true,
                            "rect": { "x": 300, "y": 180, "width": 920, "height": 640 }
                        }
                    ],
                    "nodes": []
                }
            ],
            "floating_nodes": []
        }"#;
        let win = parse_sway_tree_focused_window_json(tree_json).expect("focused sway node");
        assert_eq!(win.pid, 8112);
        assert_eq!(win.process_name, "1password");
        assert_eq!(win.window_title, "1Password");
        assert_eq!(win.native_handle, 99);
        assert_eq!(win.rect.width, 920);
    }

    #[test]
    fn x11_xprop_and_xwininfo_parsers_extract_window_metadata() {
        let root = "_NET_ACTIVE_WINDOW(WINDOW): window id # 0x3a00007\n";
        assert_eq!(parse_x11_active_window_id(root), Some(0x3a00007));
        assert_eq!(
            parse_x11_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0\n"),
            None
        );

        let props_raw = r#"
_NET_WM_PID(CARDINAL) = 19840
_NET_WM_NAME(UTF8_STRING) = "Personal Vault - \"KeePassXC\""
WM_CLASS(STRING) = "keepassxc", "KeePassXC"
"#;
        let props = parse_x11_window_props(props_raw);
        assert_eq!(props.pid, Some(19840));
        assert_eq!(props.title.as_deref(), Some("Personal Vault - \"KeePassXC\""));
        assert_eq!(props.class_name.as_deref(), Some("KeePassXC"));

        let wininfo_raw = r#"
xwininfo: Window id: 0x3a00007 "Personal Vault"

  Absolute upper-left X:  144
  Absolute upper-left Y:  92
  Relative upper-left X:  0
  Relative upper-left Y:  28
  Width: 1280
  Height: 720
"#;
        let rect = parse_xwininfo_geometry(wininfo_raw);
        assert_eq!(
            rect,
            WindowRect {
                x: 144,
                y: 92,
                width: 1280,
                height: 720
            }
        );
    }
}
