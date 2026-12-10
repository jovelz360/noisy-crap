use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use noisy_crap_core::{PlatformResult, WindowWatcher};
use noisy_crap_ipc::ActiveWindowInfo;
use tokio::sync::watch;

/// Windows Release 1 Active Window Watcher backed by Win32 `GetForegroundWindow`.
pub struct WinWindowWatcher {
    tx: watch::Sender<Option<ActiveWindowInfo>>,
    stop_flag: Arc<AtomicBool>,
}

impl WinWindowWatcher {
    /// Start monitoring foreground window focus changes at a low-overhead 250ms cadence.
    pub fn new() -> Self {
        let initial = query_foreground_window();
        let (tx, _rx) = watch::channel(initial);
        let stop_flag = Arc::new(AtomicBool::new(false));

        let tx_bg = tx.clone();
        let stop_bg = Arc::clone(&stop_flag);
        std::thread::Builder::new()
            .name("win-window-watcher".to_string())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(250));
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let next = query_foreground_window();
                    if *tx_bg.borrow() != next {
                        tx_bg.send_replace(next);
                    }
                }
            })
            .ok();

        Self { tx, stop_flag }
    }
}

impl Default for WinWindowWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WinWindowWatcher {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

#[async_trait]
impl WindowWatcher for WinWindowWatcher {
    async fn active_window(&self) -> PlatformResult<Option<ActiveWindowInfo>> {
        let current = query_foreground_window();
        if *self.tx.borrow() != current {
            self.tx.send_replace(current.clone());
        }
        Ok(current)
    }

    async fn subscribe(&self) -> PlatformResult<watch::Receiver<Option<ActiveWindowInfo>>> {
        Ok(self.tx.subscribe())
    }
}

#[cfg(target_os = "windows")]
fn query_foreground_window() -> Option<ActiveWindowInfo> {
    use std::path::Path;
    use noisy_crap_ipc::WindowRect;
    use windows_sys::Win32::Foundation::{CloseHandle, RECT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
        GetWindowThreadProcessId,
    };

    // SAFETY: Win32 handles and output buffers are validated for null/bounds before use.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }

        let title_len = GetWindowTextLengthW(hwnd);
        let window_title = if title_len > 0 {
            let mut buf = vec![0u16; (title_len as usize) + 1];
            let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if copied > 0 {
                String::from_utf16_lossy(&buf[..copied as usize])
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let window_rect = if GetWindowRect(hwnd, &mut rect) != 0 {
            WindowRect {
                x: rect.left,
                y: rect.top,
                width: (rect.right - rect.left).max(0) as u32,
                height: (rect.bottom - rect.top).max(0) as u32,
            }
        } else {
            WindowRect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }
        };

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);

        let executable_path = if pid != 0 {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !handle.is_null() {
                let mut path_buf = vec![0u16; 1024];
                let mut size = path_buf.len() as u32;
                let ok = QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut size);
                CloseHandle(handle);
                if ok != 0 && size > 0 {
                    Some(String::from_utf16_lossy(&path_buf[..size as usize]))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let process_name = executable_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("pid-{pid}"));

        Some(ActiveWindowInfo {
            pid,
            process_name,
            executable_path,
            window_title,
            native_handle: hwnd as usize as u64,
            rect: window_rect,
        })
    }
}

#[cfg(not(target_os = "windows"))]
fn query_foreground_window() -> Option<ActiveWindowInfo> {
    None
}
