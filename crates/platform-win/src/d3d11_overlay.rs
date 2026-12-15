use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use noisy_crap_core::{PlatformError, PlatformResult};
use noisy_crap_ipc::{EmShieldConfig, OverlayTarget, WindowRect};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const SOFT_TEMPEST_HLSL: &str = include_str!("shaders/soft_tempest.hlsl");

/// Constant buffer layout matching `cbuffer TempestParams : register(b0)` in `soft_tempest.hlsl`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoftTempestConstants {
    pub frame_seed: [u32; 4],
    pub lsb_amplitude: f32,
    pub edge_soften: f32,
    pub frame_index: u32,
    pub pad0: f32,
}

impl SoftTempestConstants {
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
            pad0: 0.0,
        }
    }
}

#[derive(Debug, Clone)]
struct SharedOverlayState {
    active: bool,
    config: EmShieldConfig,
    target: OverlayTarget,
    dirty_rect: bool,
    shutdown: bool,
}

/// Manages the dedicated Win32/D3D11 Soft TEMPEST click-through overlay thread.
pub struct D3D11OverlayEngine {
    shared: Arc<(Mutex<SharedOverlayState>, Condvar)>,
    fps_x10: Arc<AtomicU32>,
    running: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl D3D11OverlayEngine {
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

        let (init_tx, init_rx) = std::sync::mpsc::channel::<PlatformResult<()>>();
        let shared_bg = Arc::clone(&shared);
        let fps_bg = Arc::clone(&fps_x10);
        let run_bg = Arc::clone(&running);

        let worker = std::thread::Builder::new()
            .name("d3d11-soft-tempest".to_string())
            .spawn(move || {
                render_thread_main(shared_bg, fps_bg, run_bg, init_tx);
            })
            .map_err(|e| PlatformError::Internal(format!("failed to spawn D3D11 thread: {e}")))?;

        match init_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(Self {
                shared,
                fps_x10,
                running,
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
                    "timed out initializing D3D11 Soft TEMPEST overlay".to_string(),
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
}

impl Drop for D3D11OverlayEngine {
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

#[cfg(target_os = "windows")]
pub fn compile_soft_tempest_shaders() -> PlatformResult<(Vec<u8>, Vec<u8>)> {
    use std::ffi::c_void;
    use windows::core::{s, PCSTR};
    use windows::Win32::Graphics::Direct3D::Fxc::{D3DCompile, D3DCOMPILE_OPTIMIZATION_LEVEL3};
    use windows::Win32::Graphics::Direct3D::ID3DBlob;

    unsafe fn compile_stage(entry: PCSTR, target: PCSTR) -> PlatformResult<Vec<u8>> {
        let mut code: Option<ID3DBlob> = None;
        let mut errors: Option<ID3DBlob> = None;
        let hr = D3DCompile(
            SOFT_TEMPEST_HLSL.as_ptr() as *const c_void,
            SOFT_TEMPEST_HLSL.len(),
            s!("soft_tempest.hlsl"),
            None,
            None,
            entry,
            target,
            D3DCOMPILE_OPTIMIZATION_LEVEL3,
            0,
            &mut code,
            Some(&mut errors),
        );

        if let Err(err) = hr {
            let msg = errors
                .as_ref()
                .map(|blob| {
                    let bytes = std::slice::from_raw_parts(
                        blob.GetBufferPointer() as *const u8,
                        blob.GetBufferSize(),
                    );
                    String::from_utf8_lossy(bytes).trim().to_string()
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| err.to_string());
            return Err(PlatformError::DriverRejected(format!(
                "HLSL shader compilation failed: {msg}"
            )));
        }

        let blob = code.ok_or_else(|| {
            PlatformError::Internal("D3DCompile succeeded without output blob".to_string())
        })?;
        let slice = std::slice::from_raw_parts(
            blob.GetBufferPointer() as *const u8,
            blob.GetBufferSize(),
        );
        Ok(slice.to_vec())
    }

    // SAFETY: `SOFT_TEMPEST_HLSL` is valid static UTF-8/ASCII source; output blobs are copied before release.
    unsafe {
        let vs = compile_stage(s!("VSMain"), s!("vs_5_0"))?;
        let ps = compile_stage(s!("PSMain"), s!("ps_5_0"))?;
        Ok((vs, ps))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn compile_soft_tempest_shaders() -> PlatformResult<(Vec<u8>, Vec<u8>)> {
    Err(PlatformError::UnsupportedCapability(
        "D3D11 HLSL shaders are Windows-only".to_string(),
    ))
}

#[cfg(target_os = "windows")]
pub fn create_d3d11_device() -> PlatformResult<(
    windows::Win32::Graphics::Direct3D11::ID3D11Device,
    windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
    bool,
)> {
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::{
        D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP, D3D_FEATURE_LEVEL_10_0,
        D3D_FEATURE_LEVEL_11_0,
    };
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        D3D11_SDK_VERSION,
    };

    let feature_levels = [D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0];

    for (driver_type, is_warp) in [(D3D_DRIVER_TYPE_HARDWARE, false), (D3D_DRIVER_TYPE_WARP, true)]
    {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        // SAFETY: Output COM pointers and slice references are valid for the duration of the call.
        let res = unsafe {
            D3D11CreateDevice(
                None,
                driver_type,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&feature_levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        };
        if res.is_ok() {
            if let (Some(dev), Some(ctx)) = (device, context) {
                return Ok((dev, ctx, is_warp));
            }
        }
    }

    Err(PlatformError::HardwareUnavailable(
        "unable to initialize D3D11 Hardware or WARP device".to_string(),
    ))
}

#[cfg(target_os = "windows")]
fn render_thread_main(
    shared: Arc<(Mutex<SharedOverlayState>, Condvar)>,
    fps_x10: Arc<AtomicU32>,
    running: Arc<AtomicBool>,
    init_tx: std::sync::mpsc::Sender<PlatformResult<()>>,
) {
    use std::mem::size_of;
    use windows::core::{w, Interface};
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Direct3D::D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST;
    use windows::Win32::Graphics::Direct3D11::{
        ID3D11BlendState, ID3D11Buffer, ID3D11Device, ID3D11DeviceContext, ID3D11PixelShader,
        ID3D11RenderTargetView, ID3D11Texture2D, ID3D11VertexShader, D3D11_BIND_CONSTANT_BUFFER,
        D3D11_BLEND_DESC, D3D11_BLEND_INV_SRC_ALPHA, D3D11_BLEND_ONE, D3D11_BLEND_OP_ADD,
        D3D11_BUFFER_DESC, D3D11_COLOR_WRITE_ENABLE_ALL, D3D11_CPU_ACCESS_WRITE,
        D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_WRITE_DISCARD, D3D11_RENDER_TARGET_BLEND_DESC,
        D3D11_USAGE_DYNAMIC, D3D11_VIEWPORT,
    };
    use windows::Win32::Graphics::Dwm::DwmExtendFrameIntoClientArea;
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_ALPHA_MODE_UNSPECIFIED, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_UNKNOWN,
        DXGI_SAMPLE_DESC,
    };
    use windows::Win32::Graphics::Dxgi::{
        IDXGIDevice, IDXGIFactory2, IDXGISwapChain1, DXGI_PRESENT, DXGI_SCALING_STRETCH,
        DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG, DXGI_SWAP_EFFECT_DISCARD,
        DXGI_USAGE_RENDER_TARGET_OUTPUT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Controls::MARGINS;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, GetSystemMetrics, PeekMessageW,
        RegisterClassExW, SetLayeredWindowAttributes, SetWindowPos, ShowWindow, TranslateMessage,
        DispatchMessageW, HWND_TOPMOST, LWA_ALPHA, MSG, PM_REMOVE, SM_CXVIRTUALSCREEN,
        SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SW_HIDE,
        SW_SHOWNOACTIVATE, WNDCLASSEXW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };

    unsafe extern "system" fn overlay_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn resolve_rect(target: OverlayTarget) -> Option<WindowRect> {
        match target {
            OverlayTarget::Window { rect, .. } => {
                if rect.width == 0 || rect.height == 0 {
                    None
                } else {
                    Some(WindowRect {
                        x: rect.x,
                        y: rect.y,
                        width: rect.width.max(16),
                        height: rect.height.max(16),
                    })
                }
            }
            OverlayTarget::FullDisplay => {
                // SAFETY: GetSystemMetrics queries virtual desktop dimensions cleanly.
                unsafe {
                    let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    let w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(64) as u32;
                    let h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(64) as u32;
                    Some(WindowRect {
                        x,
                        y,
                        width: w,
                        height: h,
                    })
                }
            }
        }
    }

    fn create_rtv(
        device: &ID3D11Device,
        swap_chain: &IDXGISwapChain1,
    ) -> PlatformResult<ID3D11RenderTargetView> {
        // SAFETY: Backbuffer index 0 is valid for the created swapchain.
        unsafe {
            let backbuffer: ID3D11Texture2D = swap_chain.GetBuffer(0).map_err(|e| {
                PlatformError::DriverRejected(format!("GetBuffer(0) failed: {e}"))
            })?;
            let mut rtv: Option<ID3D11RenderTargetView> = None;
            device
                .CreateRenderTargetView(&backbuffer, None, Some(&mut rtv))
                .map_err(|e| {
                    PlatformError::DriverRejected(format!("CreateRenderTargetView failed: {e}"))
                })?;
            rtv.ok_or_else(|| {
                PlatformError::Internal("CreateRenderTargetView returned None".to_string())
            })
        }
    }

    struct Pipeline {
        hwnd: HWND,
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        swap_chain: IDXGISwapChain1,
        rtv: Option<ID3D11RenderTargetView>,
        vs: ID3D11VertexShader,
        ps: ID3D11PixelShader,
        cbuffer: ID3D11Buffer,
        blend: ID3D11BlendState,
        rect: WindowRect,
    }

    let init_result: PlatformResult<Pipeline> = (|| unsafe {
        let (vs_bytes, ps_bytes) = compile_soft_tempest_shaders()?;
        let (device, context, is_warp) = create_d3d11_device()?;
        tracing::info!(is_warp, "initialized D3D11 Soft TEMPEST pipeline");

        let hmodule = GetModuleHandleW(None)
            .map_err(|e| PlatformError::Internal(format!("GetModuleHandleW failed: {e}")))?;
        let class_name = w!("NoisyCrapSoftTempestOverlay");
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(overlay_wnd_proc),
            hInstance: hmodule.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassExW(&wc);

        let initial_rect = resolve_rect(OverlayTarget::FullDisplay).unwrap_or(WindowRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        });
        let ex_style = WS_EX_LAYERED
            | WS_EX_TRANSPARENT
            | WS_EX_TOPMOST
            | WS_EX_TOOLWINDOW
            | WS_EX_NOACTIVATE;
        let hwnd = CreateWindowExW(
            ex_style,
            class_name,
            w!("Noisy Crap Soft TEMPEST"),
            WS_POPUP,
            initial_rect.x,
            initial_rect.y,
            initial_rect.width as i32,
            initial_rect.height as i32,
            None,
            None,
            Some(hmodule.into()),
            None,
        )
        .map_err(|e| PlatformError::DriverRejected(format!("CreateWindowExW failed: {e}")))?;

        let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 255, LWA_ALPHA);
        let margins = MARGINS {
            cxLeftWidth: -1,
            cxRightWidth: -1,
            cyTopHeight: -1,
            cyBottomHeight: -1,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
        let _ = ShowWindow(hwnd, SW_HIDE);

        let dxgi_device: IDXGIDevice = device
            .cast()
            .map_err(|e| PlatformError::DriverRejected(format!("IDXGIDevice cast failed: {e}")))?;
        let adapter = dxgi_device
            .GetAdapter()
            .map_err(|e| PlatformError::DriverRejected(format!("GetAdapter failed: {e}")))?;
        let factory: IDXGIFactory2 = adapter
            .GetParent()
            .map_err(|e| PlatformError::DriverRejected(format!("GetParent factory failed: {e}")))?;

        let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
            Width: initial_rect.width,
            Height: initial_rect.height,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            Stereo: false.into(),
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: 2,
            Scaling: DXGI_SCALING_STRETCH,
            SwapEffect: DXGI_SWAP_EFFECT_DISCARD,
            AlphaMode: DXGI_ALPHA_MODE_UNSPECIFIED,
            Flags: 0,
        };
        let swap_chain = factory
            .CreateSwapChainForHwnd(&device, hwnd, &sc_desc, None, None)
            .map_err(|e| {
                PlatformError::DriverRejected(format!("CreateSwapChainForHwnd failed: {e}"))
            })?;

        let rtv = create_rtv(&device, &swap_chain)?;

        let mut vs: Option<ID3D11VertexShader> = None;
        device
            .CreateVertexShader(&vs_bytes, None, Some(&mut vs))
            .map_err(|e| PlatformError::DriverRejected(format!("CreateVertexShader: {e}")))?;
        let vs = vs.ok_or_else(|| PlatformError::Internal("VS was None".to_string()))?;

        let mut ps: Option<ID3D11PixelShader> = None;
        device
            .CreatePixelShader(&ps_bytes, None, Some(&mut ps))
            .map_err(|e| PlatformError::DriverRejected(format!("CreatePixelShader: {e}")))?;
        let ps = ps.ok_or_else(|| PlatformError::Internal("PS was None".to_string()))?;

        let cb_desc = D3D11_BUFFER_DESC {
            ByteWidth: size_of::<SoftTempestConstants>() as u32,
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            MiscFlags: 0,
            StructureByteStride: 0,
        };
        let mut cbuffer: Option<ID3D11Buffer> = None;
        device
            .CreateBuffer(&cb_desc, None, Some(&mut cbuffer))
            .map_err(|e| PlatformError::DriverRejected(format!("CreateBuffer failed: {e}")))?;
        let cbuffer = cbuffer.ok_or_else(|| PlatformError::Internal("CB was None".to_string()))?;

        let mut blend_desc = D3D11_BLEND_DESC::default();
        blend_desc.RenderTarget[0] = D3D11_RENDER_TARGET_BLEND_DESC {
            BlendEnable: true.into(),
            SrcBlend: D3D11_BLEND_ONE,
            DestBlend: D3D11_BLEND_INV_SRC_ALPHA,
            BlendOp: D3D11_BLEND_OP_ADD,
            SrcBlendAlpha: D3D11_BLEND_ONE,
            DestBlendAlpha: D3D11_BLEND_INV_SRC_ALPHA,
            BlendOpAlpha: D3D11_BLEND_OP_ADD,
            RenderTargetWriteMask: D3D11_COLOR_WRITE_ENABLE_ALL.0 as u8,
        };
        let mut blend: Option<ID3D11BlendState> = None;
        device
            .CreateBlendState(&blend_desc, Some(&mut blend))
            .map_err(|e| PlatformError::DriverRejected(format!("CreateBlendState: {e}")))?;
        let blend = blend.ok_or_else(|| PlatformError::Internal("Blend was None".to_string()))?;

        Ok(Pipeline {
            hwnd,
            device,
            context,
            swap_chain,
            rtv: Some(rtv),
            vs,
            ps,
            cbuffer,
            blend,
            rect: initial_rect,
        })
    })();

    let mut pipe = match init_result {
        Ok(p) => {
            running.store(true, Ordering::Relaxed);
            let _ = init_tx.send(Ok(()));
            p
        }
        Err(err) => {
            let _ = init_tx.send(Err(err));
            return;
        }
    };

    let mut rng = ChaCha20Rng::from_entropy();
    let mut frame_index: u32 = 0;
    let mut window_visible = false;
    let mut fps_window_start = Instant::now();
    let mut fps_frames: u32 = 0;

    loop {
        let mut hide_needed = false;
        let (active, config, target, dirty_rect, shutdown) = {
            let (lock, cv) = &*shared;
            let mut guard = lock.lock().unwrap();
            while !guard.active && !guard.shutdown {
                if window_visible {
                    hide_needed = true;
                    break;
                }
                guard = cv.wait(guard).unwrap();
            }
            if guard.shutdown {
                break;
            }
            let dirty = guard.dirty_rect;
            guard.dirty_rect = false;
            (
                guard.active,
                guard.config.clone(),
                guard.target,
                dirty,
                guard.shutdown,
            )
        };

        if hide_needed {
            // SAFETY: `pipe.hwnd` is owned by this thread; call `ShowWindow` outside the shared mutex.
            unsafe {
                let _ = ShowWindow(pipe.hwnd, SW_HIDE);
            }
            window_visible = false;
            continue;
        }

        if shutdown || !active {
            continue;
        }

        // SAFETY: All Win32 window and D3D11 immediate context calls stay pinned to this render thread.
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, Some(pipe.hwnd), 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if dirty_rect {
                match resolve_rect(target) {
                    None => {
                        if window_visible {
                            let _ = ShowWindow(pipe.hwnd, SW_HIDE);
                            window_visible = false;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    Some(next_rect) if next_rect != pipe.rect => {
                        let size_changed = next_rect.width != pipe.rect.width
                            || next_rect.height != pipe.rect.height;
                        let _ = SetWindowPos(
                            pipe.hwnd,
                            Some(HWND_TOPMOST),
                            next_rect.x,
                            next_rect.y,
                            next_rect.width as i32,
                            next_rect.height as i32,
                            SWP_NOACTIVATE,
                        );
                        if size_changed {
                            pipe.context.OMSetRenderTargets(None, None);
                            pipe.rtv = None;
                            if pipe
                                .swap_chain
                                .ResizeBuffers(
                                    0,
                                    next_rect.width,
                                    next_rect.height,
                                    DXGI_FORMAT_UNKNOWN,
                                    DXGI_SWAP_CHAIN_FLAG(0),
                                )
                                .is_ok()
                            {
                                if let Ok(new_rtv) = create_rtv(&pipe.device, &pipe.swap_chain) {
                                    pipe.rtv = Some(new_rtv);
                                    pipe.rect = next_rect;
                                } else {
                                    shared.0.lock().unwrap().dirty_rect = true;
                                }
                            } else {
                                shared.0.lock().unwrap().dirty_rect = true;
                            }
                        } else {
                            pipe.rect = next_rect;
                        }
                    }
                    _ => {}
                }
            }

            if pipe.rtv.is_none() {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }

            if !window_visible {
                let _ = ShowWindow(pipe.hwnd, SW_SHOWNOACTIVATE);
                window_visible = true;
                fps_window_start = Instant::now();
                fps_frames = 0;
            }

            let seed: [u32; 4] = rng.gen();
            frame_index = frame_index.wrapping_add(1);
            let constants = SoftTempestConstants::from_config(&config, frame_index, seed);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            if pipe
                .context
                .Map(&pipe.cbuffer, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped))
                .is_ok()
            {
                std::ptr::write(mapped.pData as *mut SoftTempestConstants, constants);
                pipe.context.Unmap(&pipe.cbuffer, 0);
            }

            if let Some(rtv) = pipe.rtv.as_ref() {
                let clear = [0.0f32, 0.0, 0.0, 0.0];
                pipe.context.ClearRenderTargetView(rtv, &clear);
                let rtvs = [Some(rtv.clone())];
                pipe.context.OMSetRenderTargets(Some(&rtvs), None);
                pipe.context.OMSetBlendState(&pipe.blend, None, 0xFFFF_FFFF);

                let vp = D3D11_VIEWPORT {
                    TopLeftX: 0.0,
                    TopLeftY: 0.0,
                    Width: pipe.rect.width as f32,
                    Height: pipe.rect.height as f32,
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                };
                pipe.context.RSSetViewports(Some(&[vp]));
                pipe.context
                    .IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
                pipe.context.VSSetShader(&pipe.vs, None);
                pipe.context.PSSetShader(&pipe.ps, None);
                let cbs = [Some(pipe.cbuffer.clone())];
                pipe.context.PSSetConstantBuffers(0, Some(&cbs));
                pipe.context.Draw(3, 0);
            }

            let present_hr = pipe.swap_chain.Present(1, DXGI_PRESENT(0));
            const DXGI_STATUS_OCCLUDED_HR: i32 = 0x087A_0001u32 as i32;
            const DXGI_ERROR_DEVICE_REMOVED_HR: i32 = 0x887A_0005u32 as i32;
            const DXGI_ERROR_DEVICE_RESET_HR: i32 = 0x887A_0007u32 as i32;
            if present_hr.0 == DXGI_STATUS_OCCLUDED_HR {
                // Sleep cleanly when screen is locked (Win+L) or UAC/RDP occludes DWM so we never busy-spin.
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            if present_hr.0 == DXGI_ERROR_DEVICE_REMOVED_HR
                || present_hr.0 == DXGI_ERROR_DEVICE_RESET_HR
            {
                break;
            }
            fps_frames += 1;
            let elapsed = fps_window_start.elapsed();
            if elapsed >= Duration::from_millis(250) {
                let fps = (fps_frames as f32 / elapsed.as_secs_f32()).clamp(0.0, 500.0);
                fps_x10.store((fps * 10.0) as u32, Ordering::Relaxed);
                fps_window_start = Instant::now();
                fps_frames = 0;
            }
        }
    }

    running.store(false, Ordering::Relaxed);
    // SAFETY: Destroy overlay HWND on thread exit.
    unsafe {
        let _ = DestroyWindow(pipe.hwnd);
    }
}

#[cfg(not(target_os = "windows"))]
fn render_thread_main(
    _shared: Arc<(Mutex<SharedOverlayState>, Condvar)>,
    _fps_x10: Arc<AtomicU32>,
    _running: Arc<AtomicBool>,
    init_tx: std::sync::mpsc::Sender<PlatformResult<()>>,
) {
    let _ = init_tx.send(Err(PlatformError::UnsupportedCapability(
        "D3D11 overlay is Windows-only".to_string(),
    )));
}
