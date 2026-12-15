use std::ffi::c_void;
use std::path::PathBuf;

use noisy_crap_core::{PlatformError, PlatformResult};

#[cfg(target_os = "windows")]
use windows::core::{PCWSTR, PWSTR};
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
#[cfg(target_os = "windows")]
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

#[cfg(target_os = "windows")]
type WintunCreateAdapterFn =
    unsafe extern "system" fn(name: PCWSTR, tunnel_type: PCWSTR, requested_guid: *const c_void) -> *mut c_void;
#[cfg(target_os = "windows")]
type WintunOpenAdapterFn = unsafe extern "system" fn(name: PCWSTR) -> *mut c_void;
#[cfg(target_os = "windows")]
type WintunCloseAdapterFn = unsafe extern "system" fn(adapter: *mut c_void);
#[cfg(target_os = "windows")]
type WintunStartSessionFn =
    unsafe extern "system" fn(adapter: *mut c_void, capacity: u32) -> *mut c_void;
#[cfg(target_os = "windows")]
type WintunEndSessionFn = unsafe extern "system" fn(session: *mut c_void);
#[cfg(target_os = "windows")]
type WintunGetReadWaitEventFn = unsafe extern "system" fn(session: *mut c_void) -> HANDLE;
#[cfg(target_os = "windows")]
type WintunReceivePacketFn =
    unsafe extern "system" fn(session: *mut c_void, packet_size: *mut u32) -> *mut u8;
#[cfg(target_os = "windows")]
type WintunReleaseReceivePacketFn =
    unsafe extern "system" fn(session: *mut c_void, packet: *const u8);
#[cfg(target_os = "windows")]
type WintunAllocateSendPacketFn =
    unsafe extern "system" fn(session: *mut c_void, packet_size: u32) -> *mut u8;
#[cfg(target_os = "windows")]
type WintunSendPacketFn = unsafe extern "system" fn(session: *mut c_void, packet: *const u8);

/// Dynamic FFI bindings to `wintun.dll` loaded at runtime via `LoadLibraryW`.
pub struct WintunDll {
    #[cfg(target_os = "windows")]
    module: HMODULE,
    #[cfg(target_os = "windows")]
    create_adapter: WintunCreateAdapterFn,
    #[cfg(target_os = "windows")]
    open_adapter: WintunOpenAdapterFn,
    #[cfg(target_os = "windows")]
    close_adapter: WintunCloseAdapterFn,
    #[cfg(target_os = "windows")]
    start_session: WintunStartSessionFn,
    #[cfg(target_os = "windows")]
    end_session: WintunEndSessionFn,
    #[cfg(target_os = "windows")]
    get_read_wait_event: WintunGetReadWaitEventFn,
    #[cfg(target_os = "windows")]
    receive_packet: WintunReceivePacketFn,
    #[cfg(target_os = "windows")]
    release_receive_packet: WintunReleaseReceivePacketFn,
    #[cfg(target_os = "windows")]
    allocate_send_packet: WintunAllocateSendPacketFn,
    #[cfg(target_os = "windows")]
    send_packet: WintunSendPacketFn,
}

// SAFETY: Exported Wintun entry points are thread-safe function pointers in a loaded DLL.
unsafe impl Send for WintunDll {}
unsafe impl Sync for WintunDll {}

#[cfg(target_os = "windows")]
impl Drop for WintunDll {
    fn drop(&mut self) {
        if !self.module.is_invalid() {
            // SAFETY: `self.module` was returned by `LoadLibraryW`.
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

pub fn candidate_dll_paths(dll_name: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join(dll_name));
            paths.push(dir.join("drivers").join(dll_name));
        }
    }
    paths.push(PathBuf::from(r"C:\ProgramData\NoisyCrap\drivers").join(dll_name));
    paths
}

#[cfg(target_os = "windows")]
unsafe fn resolve_symbol<T: Copy>(module: HMODULE, name: &[u8]) -> PlatformResult<T> {
    use windows::core::PCSTR;
    let proc = GetProcAddress(module, PCSTR(name.as_ptr())).ok_or_else(|| {
        let label = String::from_utf8_lossy(name);
        PlatformError::DriverRejected(format!("missing wintun.dll export: {label}"))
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

impl WintunDll {
    #[cfg(target_os = "windows")]
    pub fn load() -> PlatformResult<Self> {
        let mut module = HMODULE::default();
        for path in candidate_dll_paths("wintun.dll") {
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
                "wintun.dll not found (place wintun.dll in app directory or C:\\ProgramData\\NoisyCrap\\drivers\\)".to_string(),
            ));
        }

        let mut guard = LoadedModule(module);

        // SAFETY: All symbols are checked for non-null before transmuting to their ABI signatures.
        unsafe {
            let create_adapter = resolve_symbol(module, b"WintunCreateAdapter\0")?;
            let open_adapter = resolve_symbol(module, b"WintunOpenAdapter\0")?;
            let close_adapter = resolve_symbol(module, b"WintunCloseAdapter\0")?;
            let start_session = resolve_symbol(module, b"WintunStartSession\0")?;
            let end_session = resolve_symbol(module, b"WintunEndSession\0")?;
            let get_read_wait_event = resolve_symbol(module, b"WintunGetReadWaitEvent\0")?;
            let receive_packet = resolve_symbol(module, b"WintunReceivePacket\0")?;
            let release_receive_packet = resolve_symbol(module, b"WintunReleaseReceivePacket\0")?;
            let allocate_send_packet = resolve_symbol(module, b"WintunAllocateSendPacket\0")?;
            let send_packet = resolve_symbol(module, b"WintunSendPacket\0")?;

            let _ = PWSTR::null();
            let owned_module = std::mem::take(&mut guard.0);
            Ok(Self {
                module: owned_module,
                create_adapter,
                open_adapter,
                close_adapter,
                start_session,
                end_session,
                get_read_wait_event,
                receive_packet,
                release_receive_packet,
                allocate_send_packet,
                send_packet,
            })
        }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn load() -> PlatformResult<Self> {
        Err(PlatformError::UnsupportedCapability(
            "wintun.dll is Windows-only".to_string(),
        ))
    }

    #[cfg(target_os = "windows")]
    pub fn open_or_create_session(
        self,
        adapter_name: &str,
        tunnel_type: &str,
        ring_capacity: u32,
    ) -> PlatformResult<WintunSession> {
        let name_w: Vec<u16> = adapter_name.encode_utf16().chain(std::iter::once(0)).collect();
        let type_w: Vec<u16> = tunnel_type.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: Valid UTF-16 strings; handles are owned and released by `WintunSession::drop`.
        unsafe {
            let mut adapter = (self.open_adapter)(PCWSTR(name_w.as_ptr()));
            if adapter.is_null() {
                adapter = (self.create_adapter)(
                    PCWSTR(name_w.as_ptr()),
                    PCWSTR(type_w.as_ptr()),
                    std::ptr::null(),
                );
            }
            if adapter.is_null() {
                return Err(PlatformError::PermissionDenied(
                    "failed to open or create Wintun adapter (requires Administrator)".to_string(),
                ));
            }
            let session = (self.start_session)(adapter, ring_capacity);
            if session.is_null() {
                (self.close_adapter)(adapter);
                return Err(PlatformError::DriverRejected(
                    "WintunStartSession failed".to_string(),
                ));
            }
            let read_event = (self.get_read_wait_event)(session);
            Ok(WintunSession {
                dll: self,
                adapter,
                session,
                read_event,
            })
        }
    }
}

/// RAII Wintun TUN session handle.
pub struct WintunSession {
    dll: WintunDll,
    adapter: *mut c_void,
    session: *mut c_void,
    #[cfg(target_os = "windows")]
    read_event: HANDLE,
}

unsafe impl Send for WintunSession {}
unsafe impl Sync for WintunSession {}

impl WintunSession {
    #[cfg(target_os = "windows")]
    pub fn receive_packet(&self) -> Option<Vec<u8>> {
        let mut size: u32 = 0;
        // SAFETY: `self.session` is valid; packet slice is copied before `WintunReleaseReceivePacket`.
        unsafe {
            let ptr = (self.dll.receive_packet)(self.session, &mut size);
            if ptr.is_null() {
                return None;
            }
            let out = std::slice::from_raw_parts(ptr, size as usize).to_vec();
            (self.dll.release_receive_packet)(self.session, ptr);
            Some(out)
        }
    }

    #[cfg(target_os = "windows")]
    pub fn send_packet(&self, packet: &[u8]) -> bool {
        let Ok(len) = u32::try_from(packet.len()) else {
            return false;
        };
        // SAFETY: `WintunAllocateSendPacket` returns writable ring buffer of `len` bytes.
        unsafe {
            let dst = (self.dll.allocate_send_packet)(self.session, len);
            if dst.is_null() {
                return false;
            }
            std::ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
            (self.dll.send_packet)(self.session, dst);
            true
        }
    }

    #[cfg(target_os = "windows")]
    pub fn wait_read(&self, timeout_ms: u32) {
        use windows::Win32::System::Threading::WaitForSingleObject;
        if !self.read_event.is_invalid() {
            // SAFETY: `read_event` is owned by the active Wintun session.
            unsafe {
                let _ = WaitForSingleObject(self.read_event, timeout_ms);
            }
        }
    }
}

impl Drop for WintunSession {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        // SAFETY: Session and adapter are closed once in reverse acquisition order.
        unsafe {
            if !self.session.is_null() {
                (self.dll.end_session)(self.session);
            }
            if !self.adapter.is_null() {
                (self.dll.close_adapter)(self.adapter);
            }
        }
    }
}
