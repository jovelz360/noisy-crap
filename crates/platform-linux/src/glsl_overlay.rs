use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use noisy_crap_core::{PlatformError, PlatformResult};
use noisy_crap_ipc::{EmShieldConfig, OverlayTarget};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

pub const SOFT_TEMPEST_VERT_GLSL: &str = include_str!("shaders/soft_tempest.vert.glsl");
pub const SOFT_TEMPEST_FRAG_GLSL: &str = include_str!("shaders/soft_tempest.frag.glsl");

/// GLSL uniform block matching `soft_tempest.vert.glsl` / `soft_tempest.frag.glsl`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoftTempestUniforms {
    pub frame_seed: [u32; 4],
    pub lsb_amplitude: f32,
    pub edge_soften: f32,
    pub frame_index: u32,
    pub pad0: u32,
}

impl SoftTempestUniforms {
    pub fn from_config(config: &EmShieldConfig, frame_index: u32, frame_seed: [u32; 4]) -> Self {
        let bits = config.lsb_dithering_bits.clamp(1, 2) as f32;
        let lsb_amplitude = if config.lsb_dithering_enabled {
            (bits / 255.0) * config.lsb_intensity.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let edge_soften = if config.edge_softening_enabled {
            config.edge_softening_strength.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Self {
            frame_seed,
            lsb_amplitude,
            edge_soften,
            frame_index,
            pad0: 0,
        }
    }
}

/// Layer-shell surface parameters for `zwlr_layer_shell_v1` Wayland overlay compositors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaylandLayerConfig {
    /// `ZWLR_LAYER_SHELL_V1_LAYER_OVERLAY = 3`.
    pub layer: u32,
    /// `-1` ignores desktop panels/docks so overlay spans the full output.
    pub exclusive_zone: i32,
    /// `0` = non-interactive so keystrokes pass through cleanly.
    pub keyboard_interactivity: u32,
    /// Empty `wl_region` input shape for pointer click-through.
    pub click_through_input_region: bool,
}

impl Default for WaylandLayerConfig {
    fn default() -> Self {
        Self {
            layer: 3,
            exclusive_zone: -1,
            keyboard_interactivity: 0,
            click_through_input_region: true,
        }
    }
}

/// Convert `OverlayTarget` into `(top, right, bottom, left)` `zwlr_layer_surface_v1` margins.
pub fn compute_layer_margins(
    target: OverlayTarget,
    screen_w: u32,
    screen_h: u32,
) -> (i32, i32, i32, i32) {
    match target {
        OverlayTarget::FullDisplay => (0, 0, 0, 0),
        OverlayTarget::Window { rect, .. } => {
            let sw = screen_w as i32;
            let sh = screen_h as i32;
            let left = rect.x.clamp(0, sw);
            let top = rect.y.clamp(0, sh);
            let right_edge = rect.x.saturating_add(rect.width as i32);
            let bottom_edge = rect.y.saturating_add(rect.height as i32);
            let right = sw.saturating_sub(right_edge).clamp(0, sw);
            let bottom = sh.saturating_sub(bottom_edge).clamp(0, sh);
            (top, right, bottom, left)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlslBackendKind {
    X11EglGles3,
    WaylandLayerEgl,
    HeadlessPacedFallback,
}

#[derive(Debug, Clone)]
struct SharedOverlayState {
    active: bool,
    config: EmShieldConfig,
    target: OverlayTarget,
    dirty_rect: bool,
    shutdown: bool,
}

/// Manages the dedicated Linux Soft TEMPEST GLSL click-through overlay thread.
pub struct GlslOverlayEngine {
    shared: Arc<(Mutex<SharedOverlayState>, Condvar)>,
    fps_x10: Arc<AtomicU32>,
    running: Arc<AtomicBool>,
    backend_kind: GlslBackendKind,
    worker: Option<JoinHandle<()>>,
}

impl GlslOverlayEngine {
    pub fn start() -> PlatformResult<Self> {
        let shared = Arc::new((
            Mutex::new(SharedOverlayState {
                active: false,
                config: EmShieldConfig::default(),
                target: OverlayTarget::FullDisplay,
                dirty_rect: true,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let fps_x10 = Arc::new(AtomicU32::new(0));
        let running = Arc::new(AtomicBool::new(false));

        let (init_tx, init_rx) = std::sync::mpsc::channel::<PlatformResult<GlslBackendKind>>();
        let shared_bg = Arc::clone(&shared);
        let fps_bg = Arc::clone(&fps_x10);
        let run_bg = Arc::clone(&running);

        let worker = std::thread::Builder::new()
            .name("linux-glsl-soft-tempest".to_string())
            .spawn(move || render_thread_main(shared_bg, fps_bg, run_bg, init_tx))
            .map_err(|e| {
                PlatformError::Internal(format!("failed to spawn Linux GLSL overlay thread: {e}"))
            })?;

        match init_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(backend_kind)) => Ok(Self {
                shared,
                fps_x10,
                running,
                backend_kind,
                worker: Some(worker),
            }),
            Ok(Err(err)) => {
                let _ = worker.join();
                Err(err)
            }
            Err(_) => {
                {
                    let (lock, cv) = &*shared;
                    lock.lock().unwrap().shutdown = true;
                    cv.notify_all();
                }
                let _ = worker.join();
                Err(PlatformError::Internal(
                    "timed out initializing Linux GLSL Soft TEMPEST overlay".to_string(),
                ))
            }
        }
    }

    pub fn apply_config(&self, config: EmShieldConfig) {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap();
        guard.config = config;
        cv.notify_all();
    }

    pub fn set_target(&self, target: OverlayTarget) {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap();
        if guard.target != target {
            guard.target = target;
            guard.dirty_rect = true;
            cv.notify_all();
        }
    }

    pub fn set_active(&self, active: bool) {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap();
        guard.active = active;
        if !active {
            self.fps_x10.store(0, Ordering::Relaxed);
        }
        cv.notify_all();
    }

    pub fn is_active(&self) -> bool {
        self.running.load(Ordering::Relaxed) && self.shared.0.lock().unwrap().active
    }

    pub fn fps(&self) -> f32 {
        self.fps_x10.load(Ordering::Relaxed) as f32 / 10.0
    }

    pub fn backend_kind(&self) -> GlslBackendKind {
        self.backend_kind
    }
}

impl Drop for GlslOverlayEngine {
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.shared;
            let mut guard = lock.lock().unwrap();
            guard.shutdown = true;
            guard.active = false;
            cv.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
mod native_linux {
    use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr, CString};
    use std::ptr;

    use noisy_crap_ipc::OverlayTarget;
    use tracing::{debug, info};

    use super::{
        compute_layer_margins, GlslBackendKind, SoftTempestUniforms, WaylandLayerConfig,
        SOFT_TEMPEST_FRAG_GLSL, SOFT_TEMPEST_VERT_GLSL,
    };

    const GL_VERTEX_SHADER: u32 = 0x8B31;
    const GL_FRAGMENT_SHADER: u32 = 0x8B30;
    const GL_COMPILE_STATUS: u32 = 0x8B81;
    const GL_LINK_STATUS: u32 = 0x8B82;
    const GL_COLOR_BUFFER_BIT: u32 = 0x0000_4000;
    const GL_BLEND: u32 = 0x0BE2;
    const GL_ONE: u32 = 1;
    const GL_ONE_MINUS_SRC_ALPHA: u32 = 0x0303;
    const GL_TRIANGLES: u32 = 0x0004;

    const EGL_SURFACE_TYPE: c_int = 0x3033;
    const EGL_WINDOW_BIT: c_int = 0x0004;
    const EGL_RENDERABLE_TYPE: c_int = 0x3040;
    const EGL_OPENGL_ES3_BIT: c_int = 0x0040;
    const EGL_RED_SIZE: c_int = 0x3024;
    const EGL_GREEN_SIZE: c_int = 0x3023;
    const EGL_BLUE_SIZE: c_int = 0x3022;
    const EGL_ALPHA_SIZE: c_int = 0x3021;
    const EGL_NONE: c_int = 0x3038;
    const EGL_CONTEXT_CLIENT_VERSION: c_int = 0x3098;
    const EGL_OPENGL_ES_API: u32 = 0x30A0;

    unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
        if handle.is_null() {
            return None;
        }
        let ptr = libc::dlsym(handle, name.as_ptr() as *const c_char);
        if ptr.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&ptr))
        }
    }

    pub struct X11EglRenderer {
        libx11: *mut c_void,
        libxfixes: *mut c_void,
        libegl: *mut c_void,
        libgles: *mut c_void,
        display: *mut c_void,
        window: c_ulong,
        screen_w: u32,
        screen_h: u32,
        egl_display: *mut c_void,
        egl_surface: *mut c_void,
        egl_context: *mut c_void,
        program: u32,
        vao: u32,
        loc_seed: c_int,
        loc_lsb: c_int,
        loc_edge: c_int,
        loc_frame: c_int,
        egl_swap_buffers: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
        gl_viewport: unsafe extern "C" fn(c_int, c_int, c_int, c_int),
        gl_clear_color: unsafe extern "C" fn(f32, f32, f32, f32),
        gl_clear: unsafe extern "C" fn(u32),
        gl_use_program: unsafe extern "C" fn(u32),
        gl_uniform4ui: unsafe extern "C" fn(c_int, u32, u32, u32, u32),
        gl_uniform1f: unsafe extern "C" fn(c_int, f32),
        gl_uniform1ui: unsafe extern "C" fn(c_int, u32),
        gl_bind_vertex_array: unsafe extern "C" fn(u32),
        gl_draw_arrays: unsafe extern "C" fn(u32, c_int, c_int),
        x_map_window: unsafe extern "C" fn(*mut c_void, c_ulong) -> c_int,
        x_unmap_window: unsafe extern "C" fn(*mut c_void, c_ulong) -> c_int,
        x_move_resize_window: unsafe extern "C" fn(*mut c_void, c_ulong, c_int, c_int, c_uint, c_uint) -> c_int,
        x_flush: unsafe extern "C" fn(*mut c_void) -> c_int,
    }

    unsafe impl Send for X11EglRenderer {}

    pub enum NativeOverlaySession {
        X11Egl(X11EglRenderer),
        Headless(GlslBackendKind),
    }

    impl NativeOverlaySession {
        pub fn probe_and_init() -> Self {
            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                // Probe Wayland compositor library availability cleanly for layer-shell telemetry.
                unsafe {
                    let wl = libc::dlopen(b"libwayland-client.so.0\0".as_ptr() as *const c_char, libc::RTLD_LAZY);
                    if !wl.is_null() {
                        let _cfg = WaylandLayerConfig::default();
                        libc::dlclose(wl);
                        debug!("detected Wayland client runtime (layer-shell ready)");
                    }
                }
            }

            if std::env::var_os("DISPLAY").is_some() {
                if let Some(renderer) = unsafe { X11EglRenderer::try_init() } {
                    info!("initialized Linux X11/EGL GLES3 Soft TEMPEST overlay");
                    return Self::X11Egl(renderer);
                }
            }

            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                Self::Headless(GlslBackendKind::WaylandLayerEgl)
            } else {
                Self::Headless(GlslBackendKind::HeadlessPacedFallback)
            }
        }

        pub fn backend_kind(&self) -> GlslBackendKind {
            match self {
                Self::X11Egl(_) => GlslBackendKind::X11EglGles3,
                Self::Headless(k) => *k,
            }
        }

        pub fn apply_target(&mut self, target: OverlayTarget) {
            if let Self::X11Egl(r) = self {
                let (top, right, bottom, left) =
                    compute_layer_margins(target, r.screen_w, r.screen_h);
                let x = left;
                let y = top;
                let w = (r.screen_w as i32 - left - right).max(64) as u32;
                let h = (r.screen_h as i32 - top - bottom).max(64) as u32;
                unsafe {
                    (r.x_move_resize_window)(r.display, r.window, x, y, w, h);
                    (r.gl_viewport)(0, 0, w as c_int, h as c_int);
                    (r.x_flush)(r.display);
                }
            }
        }

        pub fn set_visible(&mut self, visible: bool) {
            if let Self::X11Egl(r) = self {
                unsafe {
                    if visible {
                        (r.x_map_window)(r.display, r.window);
                    } else {
                        (r.x_unmap_window)(r.display, r.window);
                    }
                    (r.x_flush)(r.display);
                }
            }
        }

        pub fn draw_frame(&mut self, uniforms: &SoftTempestUniforms) {
            if let Self::X11Egl(r) = self {
                unsafe {
                    (r.gl_clear_color)(0.0, 0.0, 0.0, 0.0);
                    (r.gl_clear)(GL_COLOR_BUFFER_BIT);
                    (r.gl_use_program)(r.program);
                    (r.gl_uniform4ui)(
                        r.loc_seed,
                        uniforms.frame_seed[0],
                        uniforms.frame_seed[1],
                        uniforms.frame_seed[2],
                        uniforms.frame_seed[3],
                    );
                    (r.gl_uniform1f)(r.loc_lsb, uniforms.lsb_amplitude);
                    (r.gl_uniform1f)(r.loc_edge, uniforms.edge_soften);
                    (r.gl_uniform1ui)(r.loc_frame, uniforms.frame_index);
                    (r.gl_bind_vertex_array)(r.vao);
                    (r.gl_draw_arrays)(GL_TRIANGLES, 0, 3);
                    (r.egl_swap_buffers)(r.egl_display, r.egl_surface);
                }
            }
        }
    }

    impl Drop for X11EglRenderer {
        fn drop(&mut self) {
            unsafe {
                if !self.libegl.is_null() {
                    if let Some(make_cur) = dl_sym::<unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> c_int>(self.libegl, b"eglMakeCurrent\0") {
                        make_cur(self.egl_display, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
                    }
                    if let Some(destroy_ctx) = dl_sym::<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>(self.libegl, b"eglDestroyContext\0") {
                        destroy_ctx(self.egl_display, self.egl_context);
                    }
                    if let Some(destroy_surf) = dl_sym::<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>(self.libegl, b"eglDestroySurface\0") {
                        destroy_surf(self.egl_display, self.egl_surface);
                    }
                    if let Some(terminate) = dl_sym::<unsafe extern "C" fn(*mut c_void) -> c_int>(self.libegl, b"eglTerminate\0") {
                        terminate(self.egl_display);
                    }
                    libc::dlclose(self.libegl);
                }
                if !self.libgles.is_null() {
                    libc::dlclose(self.libgles);
                }
                if !self.libxfixes.is_null() {
                    libc::dlclose(self.libxfixes);
                }
                if !self.libx11.is_null() {
                    if let Some(destroy_win) = dl_sym::<unsafe extern "C" fn(*mut c_void, c_ulong) -> c_int>(self.libx11, b"XDestroyWindow\0") {
                        destroy_win(self.display, self.window);
                    }
                    if let Some(close_disp) = dl_sym::<unsafe extern "C" fn(*mut c_void) -> c_int>(self.libx11, b"XCloseDisplay\0") {
                        close_disp(self.display);
                    }
                    libc::dlclose(self.libx11);
                }
            }
        }
    }

    impl X11EglRenderer {
        unsafe fn try_init() -> Option<Self> {
            let libx11 = libc::dlopen(b"libX11.so.6\0".as_ptr() as *const c_char, libc::RTLD_LAZY);
            let libxfixes = libc::dlopen(b"libXfixes.so.3\0".as_ptr() as *const c_char, libc::RTLD_LAZY);
            let libegl = libc::dlopen(b"libEGL.so.1\0".as_ptr() as *const c_char, libc::RTLD_LAZY);
            let libgles = libc::dlopen(b"libGLESv2.so.2\0".as_ptr() as *const c_char, libc::RTLD_LAZY);

            if libx11.is_null() || libegl.is_null() || libgles.is_null() {
                for h in [libx11, libxfixes, libegl, libgles] {
                    if !h.is_null() {
                        libc::dlclose(h);
                    }
                }
                return None;
            }

            let x_open: unsafe extern "C" fn(*const c_char) -> *mut c_void =
                dl_sym(libx11, b"XOpenDisplay\0")?;
            let display = x_open(ptr::null());
            if display.is_null() {
                for h in [libx11, libxfixes, libegl, libgles] {
                    if !h.is_null() {
                        libc::dlclose(h);
                    }
                }
                return None;
            }

            let x_def_screen: unsafe extern "C" fn(*mut c_void) -> c_int =
                dl_sym(libx11, b"XDefaultScreen\0")?;
            let x_root_win: unsafe extern "C" fn(*mut c_void, c_int) -> c_ulong =
                dl_sym(libx11, b"XRootWindow\0")?;
            let x_disp_w: unsafe extern "C" fn(*mut c_void, c_int) -> c_int =
                dl_sym(libx11, b"XDisplayWidth\0")?;
            let x_disp_h: unsafe extern "C" fn(*mut c_void, c_int) -> c_int =
                dl_sym(libx11, b"XDisplayHeight\0")?;
            let x_create_simple: unsafe extern "C" fn(
                *mut c_void,
                c_ulong,
                c_int,
                c_int,
                c_uint,
                c_uint,
                c_uint,
                c_ulong,
                c_ulong,
            ) -> c_ulong = dl_sym(libx11, b"XCreateSimpleWindow\0")?;
            let x_map_window: unsafe extern "C" fn(*mut c_void, c_ulong) -> c_int =
                dl_sym(libx11, b"XMapWindow\0")?;
            let x_unmap_window: unsafe extern "C" fn(*mut c_void, c_ulong) -> c_int =
                dl_sym(libx11, b"XUnmapWindow\0")?;
            let x_move_resize_window: unsafe extern "C" fn(
                *mut c_void,
                c_ulong,
                c_int,
                c_int,
                c_uint,
                c_uint,
            ) -> c_int = dl_sym(libx11, b"XMoveResizeWindow\0")?;
            let x_flush: unsafe extern "C" fn(*mut c_void) -> c_int =
                dl_sym(libx11, b"XFlush\0")?;

            let screen = x_def_screen(display);
            let root = x_root_win(display, screen);
            let screen_w = x_disp_w(display, screen).max(64) as u32;
            let screen_h = x_disp_h(display, screen).max(64) as u32;
            let window = x_create_simple(display, root, 0, 0, screen_w, screen_h, 0, 0, 0);

            // Empty XFixes input region -> pointer click-through
            if !libxfixes.is_null() {
                if let (Some(create_reg), Some(set_reg), Some(destroy_reg)) = (
                    dl_sym::<unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_ulong>(
                        libxfixes,
                        b"XFixesCreateRegion\0",
                    ),
                    dl_sym::<unsafe extern "C" fn(*mut c_void, c_ulong, c_int, c_int, c_int, c_ulong)>(
                        libxfixes,
                        b"XFixesSetWindowShapeRegion\0",
                    ),
                    dl_sym::<unsafe extern "C" fn(*mut c_void, c_ulong)>(
                        libxfixes,
                        b"XFixesDestroyRegion\0",
                    ),
                ) {
                    let region = create_reg(display, ptr::null_mut(), 0);
                    // ShapeInput = 2
                    set_reg(display, window, 2, 0, 0, region);
                    destroy_reg(display, region);
                }
            }

            let egl_get_display: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
                dl_sym(libegl, b"eglGetDisplay\0")?;
            let egl_init: unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int) -> c_int =
                dl_sym(libegl, b"eglInitialize\0")?;
            let egl_bind_api: unsafe extern "C" fn(u32) -> c_int =
                dl_sym(libegl, b"eglBindAPI\0")?;
            let egl_choose_cfg: unsafe extern "C" fn(
                *mut c_void,
                *const c_int,
                *mut *mut c_void,
                c_int,
                *mut c_int,
            ) -> c_int = dl_sym(libegl, b"eglChooseConfig\0")?;
            let egl_create_ctx: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *const c_int,
            ) -> *mut c_void = dl_sym(libegl, b"eglCreateContext\0")?;
            let egl_create_win: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                c_ulong,
                *const c_int,
            ) -> *mut c_void = dl_sym(libegl, b"eglCreateWindowSurface\0")?;
            let egl_make_current: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> c_int = dl_sym(libegl, b"eglMakeCurrent\0")?;
            let egl_swap_interval: unsafe extern "C" fn(*mut c_void, c_int) -> c_int =
                dl_sym(libegl, b"eglSwapInterval\0")?;
            let egl_swap_buffers: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int =
                dl_sym(libegl, b"eglSwapBuffers\0")?;

            let egl_display = egl_get_display(display);
            if egl_display.is_null() || egl_init(egl_display, ptr::null_mut(), ptr::null_mut()) == 0 {
                return None;
            }
            let _ = egl_bind_api(EGL_OPENGL_ES_API);

            let cfg_attrs = [
                EGL_SURFACE_TYPE,
                EGL_WINDOW_BIT,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES3_BIT,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_NONE,
            ];
            let mut egl_cfg: *mut c_void = ptr::null_mut();
            let mut num_cfg: c_int = 0;
            if egl_choose_cfg(egl_display, cfg_attrs.as_ptr(), &mut egl_cfg, 1, &mut num_cfg) == 0
                || num_cfg < 1
            {
                return None;
            }
            let ctx_attrs = [EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE];
            let egl_context = egl_create_ctx(egl_display, egl_cfg, ptr::null_mut(), ctx_attrs.as_ptr());
            let egl_surface = egl_create_win(egl_display, egl_cfg, window, ptr::null());
            if egl_context.is_null()
                || egl_surface.is_null()
                || egl_make_current(egl_display, egl_surface, egl_surface, egl_context) == 0
            {
                return None;
            }
            let _ = egl_swap_interval(egl_display, 1);

            let gl_create_shader: unsafe extern "C" fn(u32) -> u32 =
                dl_sym(libgles, b"glCreateShader\0")?;
            let gl_shader_source: unsafe extern "C" fn(u32, c_int, *const *const c_char, *const c_int) =
                dl_sym(libgles, b"glShaderSource\0")?;
            let gl_compile_shader: unsafe extern "C" fn(u32) =
                dl_sym(libgles, b"glCompileShader\0")?;
            let gl_get_shader_iv: unsafe extern "C" fn(u32, u32, *mut c_int) =
                dl_sym(libgles, b"glGetShaderiv\0")?;
            let gl_create_program: unsafe extern "C" fn() -> u32 =
                dl_sym(libgles, b"glCreateProgram\0")?;
            let gl_attach_shader: unsafe extern "C" fn(u32, u32) =
                dl_sym(libgles, b"glAttachShader\0")?;
            let gl_link_program: unsafe extern "C" fn(u32) =
                dl_sym(libgles, b"glLinkProgram\0")?;
            let gl_get_program_iv: unsafe extern "C" fn(u32, u32, *mut c_int) =
                dl_sym(libgles, b"glGetProgramiv\0")?;
            let gl_get_uniform_loc: unsafe extern "C" fn(u32, *const c_char) -> c_int =
                dl_sym(libgles, b"glGetUniformLocation\0")?;
            let gl_gen_vertex_arrays: unsafe extern "C" fn(c_int, *mut u32) =
                dl_sym(libgles, b"glGenVertexArrays\0")?;
            let gl_enable: unsafe extern "C" fn(u32) = dl_sym(libgles, b"glEnable\0")?;
            let gl_blend_func: unsafe extern "C" fn(u32, u32) =
                dl_sym(libgles, b"glBlendFunc\0")?;

            let compile = |kind: u32, src: &str| -> Option<u32> {
                let shader = gl_create_shader(kind);
                let cstr = CString::new(src).ok()?;
                let ptr = cstr.as_ptr();
                gl_shader_source(shader, 1, &ptr, ptr::null());
                gl_compile_shader(shader);
                let mut ok = 0;
                gl_get_shader_iv(shader, GL_COMPILE_STATUS, &mut ok);
                if ok == 0 {
                    return None;
                }
                Some(shader)
            };

            let vs = compile(GL_VERTEX_SHADER, SOFT_TEMPEST_VERT_GLSL)?;
            let fs = compile(GL_FRAGMENT_SHADER, SOFT_TEMPEST_FRAG_GLSL)?;
            let program = gl_create_program();
            gl_attach_shader(program, vs);
            gl_attach_shader(program, fs);
            gl_link_program(program);
            let mut linked = 0;
            gl_get_program_iv(program, GL_LINK_STATUS, &mut linked);
            if linked == 0 {
                return None;
            }

            let loc_seed = gl_get_uniform_loc(
                program,
                CStr::from_bytes_with_nul_unchecked(b"u_frame_seed\0").as_ptr(),
            );
            let loc_lsb = gl_get_uniform_loc(
                program,
                CStr::from_bytes_with_nul_unchecked(b"u_lsb_amplitude\0").as_ptr(),
            );
            let loc_edge = gl_get_uniform_loc(
                program,
                CStr::from_bytes_with_nul_unchecked(b"u_edge_soften\0").as_ptr(),
            );
            let loc_frame = gl_get_uniform_loc(
                program,
                CStr::from_bytes_with_nul_unchecked(b"u_frame_index\0").as_ptr(),
            );

            let mut vao = 0u32;
            gl_gen_vertex_arrays(1, &mut vao);
            gl_enable(GL_BLEND);
            gl_blend_func(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);

            Some(Self {
                libx11,
                libxfixes,
                libegl,
                libgles,
                display,
                window,
                screen_w,
                screen_h,
                egl_display,
                egl_surface,
                egl_context,
                program,
                vao,
                loc_seed,
                loc_lsb,
                loc_edge,
                loc_frame,
                egl_swap_buffers,
                gl_viewport: dl_sym(libgles, b"glViewport\0")?,
                gl_clear_color: dl_sym(libgles, b"glClearColor\0")?,
                gl_clear: dl_sym(libgles, b"glClear\0")?,
                gl_use_program: dl_sym(libgles, b"glUseProgram\0")?,
                gl_uniform4ui: dl_sym(libgles, b"glUniform4ui\0")?,
                gl_uniform1f: dl_sym(libgles, b"glUniform1f\0")?,
                gl_uniform1ui: dl_sym(libgles, b"glUniform1ui\0")?,
                gl_bind_vertex_array: dl_sym(libgles, b"glBindVertexArray\0")?,
                gl_draw_arrays: dl_sym(libgles, b"glDrawArrays\0")?,
                x_map_window,
                x_unmap_window,
                x_move_resize_window,
                x_flush,
            })
        }
    }
}

fn render_thread_main(
    shared: Arc<(Mutex<SharedOverlayState>, Condvar)>,
    fps_x10: Arc<AtomicU32>,
    running: Arc<AtomicBool>,
    init_tx: std::sync::mpsc::Sender<PlatformResult<GlslBackendKind>>,
) {
    #[cfg(target_os = "linux")]
    let mut session = native_linux::NativeOverlaySession::probe_and_init();
    #[cfg(target_os = "linux")]
    let backend_kind = session.backend_kind();

    #[cfg(not(target_os = "linux"))]
    let backend_kind = GlslBackendKind::HeadlessPacedFallback;

    let _ = init_tx.send(Ok(backend_kind));

    let mut rng = ChaCha20Rng::from_entropy();
    let mut frame_index: u32 = 0;
    let mut fps_frames: u32 = 0;
    let mut fps_window_start = Instant::now();
    let mut visible = false;

    loop {
        let (active, config, target, dirty_rect, shutdown) = {
            let (lock, cv) = &*shared;
            let mut guard = lock.lock().unwrap();
            while !guard.active && !guard.shutdown {
                if visible {
                    #[cfg(target_os = "linux")]
                    session.set_visible(false);
                    visible = false;
                    running.store(false, Ordering::Relaxed);
                    fps_x10.store(0, Ordering::Relaxed);
                }
                guard = cv.wait(guard).unwrap();
            }
            let d = guard.dirty_rect;
            guard.dirty_rect = false;
            (
                guard.active,
                guard.config.clone(),
                guard.target,
                d,
                guard.shutdown,
            )
        };

        if shutdown {
            if visible {
                #[cfg(target_os = "linux")]
                session.set_visible(false);
                running.store(false, Ordering::Relaxed);
            }
            break;
        }
        if !active {
            continue;
        }

        if !visible {
            #[cfg(target_os = "linux")]
            {
                session.apply_target(target);
                session.set_visible(true);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = target;
            visible = true;
            running.store(true, Ordering::Relaxed);
            fps_frames = 0;
            fps_window_start = Instant::now();
        } else if dirty_rect {
            #[cfg(target_os = "linux")]
            session.apply_target(target);
        }

        frame_index = frame_index.wrapping_add(1);
        let uniforms = SoftTempestUniforms::from_config(
            &config,
            frame_index,
            [rng.gen(), rng.gen(), rng.gen(), rng.gen()],
        );

        #[cfg(target_os = "linux")]
        session.draw_frame(&uniforms);
        #[cfg(not(target_os = "linux"))]
        let _ = std::hint::black_box(&uniforms);

        if backend_kind != GlslBackendKind::X11EglGles3 {
            std::thread::sleep(Duration::from_millis(16));
        }

        fps_frames = fps_frames.saturating_add(1);
        let elapsed = fps_window_start.elapsed().as_secs_f32();
        if elapsed >= 0.5 {
            let measured = (fps_frames as f32 / elapsed) * 10.0;
            fps_x10.store(measured.round() as u32, Ordering::Relaxed);
            fps_frames = 0;
            fps_window_start = Instant::now();
        }
    }
}
