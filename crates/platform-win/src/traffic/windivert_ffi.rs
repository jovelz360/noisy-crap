use std::ffi::{c_void, CString};

use noisy_crap_core::{PlatformError, PlatformResult};

use crate::traffic::wintun_ffi::candidate_dll_paths;

#[cfg(target_os = "windows")]
use windows::core::{BOOL, PCSTR, PCWSTR};
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
#[cfg(target_os = "windows")]
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

/// WinDivert `WINDIVERT_ADDRESS` ABI layout (80 bytes on Win64).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub layer_event_flags: u64,
    pub data: [u64; 8],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            layer_event_flags: 0,
            data: [0; 8],
        }
    }
}

#[cfg(target_os = "windows")]
type WinDivertOpenFn =
    unsafe extern "system" fn(filter: PCSTR, layer: u32, priority: i16, flags: u64) -> HANDLE;
#[cfg(target_os = "windows")]
type WinDivertRecvFn = unsafe extern "system" fn(
    handle: HANDLE,
    p_packet: *mut c_void,
    packet_len: u32,
    p_recv_len: *mut u32,
    p_addr: *mut WinDivertAddress,
) -> BOOL;
#[cfg(target_os = "windows")]
type WinDivertSendFn = unsafe extern "system" fn(
    handle: HANDLE,
    p_packet: *const c_void,
    packet_len: u32,
    p_send_len: *mut u32,
    p_addr: *const WinDivertAddress,
) -> BOOL;
#[cfg(target_os = "windows")]
type WinDivertCloseFn = unsafe extern "system" fn(handle: HANDLE) -> BOOL;
#[cfg(target_os = "windows")]
type WinDivertShutdownFn = unsafe extern "system" fn(handle: HANDLE, how: u32) -> BOOL;
#[cfg(target_os = "windows")]
type WinDivertHelperCalcChecksumsFn = unsafe extern "system" fn(
    p_packet: *mut c_void,
    packet_len: u32,
    p_addr: *mut WinDivertAddress,
    flags: u64,
) -> BOOL;

#[cfg(target_os = "windows")]
const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;

/// Dynamic FFI bindings to `WinDivert.dll` loaded at runtime via `LoadLibraryW`.
pub struct WinDivertDll {
    #[cfg(target_os = "windows")]
    module: HMODULE,
    #[cfg(target_os = "windows")]
    open: WinDivertOpenFn,
    #[cfg(target_os = "windows")]
    recv: WinDivertRecvFn,
    #[cfg(target_os = "windows")]
    send: WinDivertSendFn,
    #[cfg(target_os = "windows")]
    close: WinDivertCloseFn,
    #[cfg(target_os = "windows")]
    shutdown: WinDivertShutdownFn,
    #[cfg(target_os = "windows")]
    calc_checksums: WinDivertHelperCalcChecksumsFn,
}

unsafe impl Send for WinDivertDll {}
unsafe impl Sync for WinDivertDll {}

#[cfg(target_os = "windows")]
impl Drop for WinDivertDll {
    fn drop(&mut self) {
        if !self.module.is_invalid() {
            // SAFETY: `self.module` was obtained from `LoadLibraryW`.
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

#[cfg(target_os = "windows")]
unsafe fn resolve_symbol<T: Copy>(module: HMODULE, name: &[u8]) -> PlatformResult<T> {
    let proc = GetProcAddress(module, PCSTR(name.as_ptr())).ok_or_else(|| {
        let label = String::from_utf8_lossy(name);
        PlatformError::DriverRejected(format!("missing WinDivert.dll export: {label}"))
    })?;
    Ok(std::mem::transmute_copy(&proc))
}

#[cfg(target_os = "windows")]
struct LoadedModule(HMODULE);

#[cfg(target_os = "windows")]
impl Drop for LoadedModule {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was obtained from `LoadLibraryW`.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

impl WinDivertDll {
    #[cfg(target_os = "windows")]
    pub fn load() -> PlatformResult<Self> {
        let mut module = HMODULE::default();
        for path in candidate_dll_paths("WinDivert.dll") {
            let wide: Vec<u16> = path
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: Null-terminated UTF-16 path passed to `LoadLibraryW`.
            if let Ok(h) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
                if !h.is_invalid() {
                    module = h;
                    break;
                }
            }
        }

        if module.is_invalid() {
            return Err(PlatformError::HardwareUnavailable(
                "WinDivert.dll not found (place WinDivert.dll + WinDivert64.sys in app directory or C:\\ProgramData\\NoisyCrap\\drivers\\)".to_string(),
            ));
        }

        let mut guard = LoadedModule(module);

        // SAFETY: All symbols verified non-null before transmuting.
        unsafe {
            let open = resolve_symbol(module, b"WinDivertOpen\0")?;
            let recv = resolve_symbol(module, b"WinDivertRecv\0")?;
            let send = resolve_symbol(module, b"WinDivertSend\0")?;
            let close = resolve_symbol(module, b"WinDivertClose\0")?;
            let shutdown = resolve_symbol(module, b"WinDivertShutdown\0")?;
            let calc_checksums = resolve_symbol(module, b"WinDivertHelperCalcChecksums\0")?;
            let owned_module = std::mem::take(&mut guard.0);
            Ok(Self {
                module: owned_module,
                open,
                recv,
                send,
                close,
                shutdown,
                calc_checksums,
            })
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn load() -> PlatformResult<Self> {
        Err(PlatformError::UnsupportedCapability(
            "WinDivert.dll is Windows-only".to_string(),
        ))
    }

    #[cfg(target_os = "windows")]
    pub fn open_network_filter(self, filter: &str) -> PlatformResult<WinDivertHandle> {
        let c_filter = CString::new(filter)
            .map_err(|_| PlatformError::InvalidConfig("invalid WinDivert filter".to_string()))?;
        // SAFETY: `WINDIVERT_LAYER_NETWORK = 0`, priority `0`, flags `0`.
        let handle = unsafe {
            (self.open)(PCSTR(c_filter.as_ptr() as *const u8), 0, 0, 0)
        };
        if handle.is_invalid() {
            return Err(PlatformError::PermissionDenied(
                "WinDivertOpen failed (requires Administrator privileges and WinDivert64.sys)".to_string(),
            ));
        }
        Ok(WinDivertHandle { dll: self, handle })
    }
}

/// RAII WinDivert filter handle.
pub struct WinDivertHandle {
    dll: WinDivertDll,
    #[cfg(target_os = "windows")]
    handle: HANDLE,
}

unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    #[cfg(target_os = "windows")]
    pub fn recv(&self, buf: &mut [u8], addr: &mut WinDivertAddress) -> Option<usize> {
        let mut recv_len: u32 = 0;
        // SAFETY: `buf` and `addr` are valid mutable buffers.
        let ok = unsafe {
            (self.dll.recv)(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                addr as *mut WinDivertAddress,
            )
        };
        if ok.as_bool() {
            Some(recv_len as usize)
        } else {
            None
        }
    }

    #[cfg(target_os = "windows")]
    pub fn send(&self, pkt: &[u8], addr: &WinDivertAddress) -> bool {
        let mut sent_len: u32 = 0;
        // SAFETY: `pkt` and `addr` are valid for the duration of `WinDivertSend`.
        unsafe {
            (self.dll.send)(
                self.handle,
                pkt.as_ptr() as *const c_void,
                pkt.len() as u32,
                &mut sent_len,
                addr as *const WinDivertAddress,
            )
            .as_bool()
        }
    }

    #[cfg(target_os = "windows")]
    pub fn calc_checksums(&self, pkt: &mut [u8], addr: &mut WinDivertAddress) {
        // SAFETY: Updates IPv4/TCP checksums in-place.
        unsafe {
            let _ = (self.dll.calc_checksums)(
                pkt.as_mut_ptr() as *mut c_void,
                pkt.len() as u32,
                addr as *mut WinDivertAddress,
                0,
            );
        }
    }

    /// Wakes any blocked `recv` loop and stops further packet queueing cleanly.
    pub fn shutdown(&self) {
        #[cfg(target_os = "windows")]
        if !self.handle.is_invalid() {
            // SAFETY: `self.handle` is owned by this struct until `Drop` closes it.
            unsafe {
                let _ = (self.dll.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
            }
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        if !self.handle.is_invalid() {
            // SAFETY: Handle opened by `WinDivertOpen`.
            unsafe {
                let _ = (self.dll.close)(self.handle);
            }
        }
    }
}
