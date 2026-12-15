use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use noisy_crap_core::{PlatformResult, WindowWatcher};
use noisy_crap_ipc::ActiveWindowInfo;
use tokio::sync::watch;

/// Windows Release 1 Active Window Watcher backed by Win32 `GetForegroundWindow`.
pub struct WinWindowWatcher {
    tx: watch::Sender<Option<ActiveWindowInfo>>,
    stop_ctrl: Arc<(Mutex<bool>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl WinWindowWatcher {
    /// Start monitoring foreground window focus changes at a low-overhead 250ms cadence.
    pub fn new() -> Self {
        let initial = query_foreground_window();
        let (tx, _rx) = watch::channel(initial);
        let stop_ctrl = Arc::new((Mutex::new(false), Condvar::new()));

        let tx_bg = tx.clone();
        let stop_bg = Arc::clone(&stop_ctrl);
        let worker = std::thread::Builder::new()
            .name("win-window-watcher".to_string())
            .spawn(move || {
                let (lock, cv) = &*stop_bg;
                loop {
                    let deadline = Instant::now() + Duration::from_millis(250);
                    let mut guard = lock.lock().unwrap();
                    while !*guard {
                        let now = Instant::now();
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
                    let next = query_foreground_window();
                    if *tx_bg.borrow() != next {
                        tx_bg.send_replace(next);
                    }
                }
            })
            .ok();

        Self {
            tx,
            stop_ctrl,
            worker,
        }
    }
}

impl Default for WinWindowWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WinWindowWatcher {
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
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
    use windows_sys::Win32::Foundation::{CloseHandle, LPARAM, RECT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, GetForegroundWindow, GetWindowRect, GetWindowTextLengthW,
        GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    };

    unsafe extern "system" fn find_hosted_uwp_pid(child: windows_sys::Win32::Foundation::HWND, lparam: LPARAM) -> i32 {
        let state = &mut *(lparam as *mut (u32, u32));
        let mut child_pid = 0u32;
        GetWindowThreadProcessId(child, &mut child_pid);
        if child_pid != 0 && child_pid != state.0 {
            state.1 = child_pid;
            return 0;
        }
        1
    }

    // SAFETY: Win32 handles and output buffers are validated for null/bounds before use.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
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

        let mut rect = windows::Win32::Foundation::RECT::default();
        let dwm_ok = DwmGetWindowAttribute(
            HWND(hwnd),
            DWMWA_EXTENDED_FRAME_BOUNDS,
            &mut rect as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<windows::Win32::Foundation::RECT>() as u32,
        )
        .is_ok();
        let window_rect = if dwm_ok {
            WindowRect {
                x: rect.left,
                y: rect.top,
                width: (rect.right - rect.left).max(0) as u32,
                height: (rect.bottom - rect.top).max(0) as u32,
            }
        } else {
            let mut gwr = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut gwr) == 0 {
                return None;
            }
            WindowRect {
                x: gwr.left,
                y: gwr.top,
                width: (gwr.right - gwr.left).max(0) as u32,
                height: (gwr.bottom - gwr.top).max(0) as u32,
            }
        };

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);

        let query_exe_for_pid = |target_pid: u32| -> Option<String> {
            if target_pid == 0 {
                return None;
            }
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, target_pid);
            if handle.is_null() {
                return None;
            }
            let mut path_buf = vec![0u16; 1024];
            let mut size = path_buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok != 0 && size > 0 {
                Some(String::from_utf16_lossy(&path_buf[..size as usize]))
            } else {
                None
            }
        };

        let mut executable_path = query_exe_for_pid(pid);
        let mut process_name = executable_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("pid-{pid}"));

        if process_name.eq_ignore_ascii_case("ApplicationFrameHost.exe") {
            let mut child_state = (pid, 0u32);
            let _ = EnumChildWindows(
                hwnd,
                Some(find_hosted_uwp_pid),
                (&mut child_state as *mut (u32, u32)) as LPARAM,
            );
            if child_state.1 != 0 {
                pid = child_state.1;
                executable_path = query_exe_for_pid(pid);
                process_name = executable_path
                    .as_deref()
                    .and_then(|p| Path::new(p).file_name())
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("pid-{pid}"));
            }
        }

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
