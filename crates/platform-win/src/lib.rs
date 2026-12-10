pub mod bluetooth_guard;
pub mod bus_masking;
pub mod d3d11_overlay;
pub mod em_shield;
pub mod rf_controller;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_core::PlatformBackend;

pub use bluetooth_guard::WinBluetoothGuard;
pub use em_shield::WinEmShield;
pub use rf_controller::WinRfController;
pub use traffic_morpher::WinTrafficMorpher;
pub use window_watcher::WinWindowWatcher;

/// Construct the Windows Release 1 `PlatformBackend`.
pub fn build_windows_backend() -> PlatformBackend {
    PlatformBackend {
        os_name: "windows".to_string(),
        em_shield: Arc::new(WinEmShield::default()),
        rf_controller: Arc::new(WinRfController::default()),
        traffic_morpher: Arc::new(WinTrafficMorpher::default()),
        bluetooth_guard: Arc::new(WinBluetoothGuard::default()),
        window_watcher: Arc::new(WinWindowWatcher::default()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use noisy_crap_core::{EmShield, PlatformError};
    use noisy_crap_ipc::{
        BluetoothConfig, BluetoothRadioState, EmShieldConfig, OverlayTarget, PowerStep,
        TrafficMorphConfig, TxPowerGranularity, TxPowerTarget, WifiBandPreference, WindowRect,
    };

    #[tokio::test]
    async fn windows_stubs_update_state_and_advertise_capabilities() {
        let backend = build_windows_backend();
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "windows");
        assert_eq!(caps.em.backend_name, "windows-d3d11-hlsl");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::CoarseSteps);

        backend
            .rf_controller
            .set_band_preference(WifiBandPreference::Band5GhzOnly)
            .await
            .unwrap();
        let tx = backend
            .rf_controller
            .set_tx_power(TxPowerTarget::Step(PowerStep::Lowest))
            .await
            .unwrap();
        assert_eq!(tx.step, PowerStep::Lowest);
        assert!(matches!(
            backend.rf_controller.set_tx_power(TxPowerTarget::ExactDbm(5)).await,
            Err(PlatformError::UnsupportedCapability(_))
        ));

        backend
            .bluetooth_guard
            .apply_policy(BluetoothConfig::default())
            .await
            .unwrap();
        backend
            .bluetooth_guard
            .allow_temporary_pairing(30)
            .await
            .unwrap();
        assert_eq!(
            backend.bluetooth_guard.status().await.unwrap().radio_state,
            BluetoothRadioState::PairingWindowOpen
        );

        backend
            .traffic_morpher
            .apply_config(TrafficMorphConfig::default())
            .await
            .unwrap();
        backend.traffic_morpher.start().await.unwrap();
        assert!(backend.traffic_morpher.status().await.unwrap().active);
        backend.traffic_morpher.stop().await.unwrap();
        assert!(!backend.traffic_morpher.status().await.unwrap().active);

        let active = backend.window_watcher.active_window().await;
        assert!(active.is_ok());
        let rx = backend.window_watcher.subscribe().await;
        assert!(rx.is_ok());
    }

    #[test]
    fn bus_masking_thread_executes_csprng_bursts_and_parks_cleanly() {
        let engine = bus_masking::BusMaskingEngine::new_with_buffer_bytes(2 * 1024 * 1024);
        assert!(!engine.is_armed());
        assert_eq!(engine.burst_count(), 0);

        engine.set_policy(true, 0.85);
        std::thread::sleep(Duration::from_millis(160));
        let armed_bursts = engine.burst_count();
        assert!(armed_bursts > 0, "expected bus masking bursts while armed");
        assert!(engine.cpu_percent() <= 100.0);

        engine.set_policy(false, 0.25);
        std::thread::sleep(Duration::from_millis(60));
        let after_disarm = engine.burst_count();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            engine.burst_count(),
            after_disarm,
            "bus masking thread must park with zero bursts once disarmed"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn d3d11_hlsl_shaders_compile_and_create_pipeline() {
        use std::mem::size_of;
        use windows::Win32::Graphics::Direct3D11::{
            ID3D11Buffer, ID3D11PixelShader, ID3D11VertexShader, D3D11_BIND_CONSTANT_BUFFER,
            D3D11_BUFFER_DESC, D3D11_CPU_ACCESS_WRITE, D3D11_USAGE_DYNAMIC,
        };

        let (vs_bytes, ps_bytes) = d3d11_overlay::compile_soft_tempest_shaders()
            .expect("compile soft_tempest.hlsl");
        assert!(!vs_bytes.is_empty());
        assert!(!ps_bytes.is_empty());

        let (device, _ctx, _is_warp) =
            d3d11_overlay::create_d3d11_device().expect("create D3D11 device");

        unsafe {
            let mut vs: Option<ID3D11VertexShader> = None;
            device
                .CreateVertexShader(&vs_bytes, None, Some(&mut vs))
                .expect("create VS");
            assert!(vs.is_some());

            let mut ps: Option<ID3D11PixelShader> = None;
            device
                .CreatePixelShader(&ps_bytes, None, Some(&mut ps))
                .expect("create PS");
            assert!(ps.is_some());

            let cb_desc = D3D11_BUFFER_DESC {
                ByteWidth: size_of::<d3d11_overlay::SoftTempestConstants>() as u32,
                Usage: D3D11_USAGE_DYNAMIC,
                BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                MiscFlags: 0,
                StructureByteStride: 0,
            };
            let mut cb: Option<ID3D11Buffer> = None;
            device
                .CreateBuffer(&cb_desc, None, Some(&mut cb))
                .expect("create constant buffer");
            assert!(cb.is_some());
        }
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn d3d11_overlay_lifecycle_arm_retarget_disarm() {
        let em = WinEmShield::new();
        let mut cfg = EmShieldConfig::default();
        cfg.lsb_dithering_bits = 2;
        cfg.bus_masking_enabled = true;
        cfg.bus_masking_intensity = 0.5;

        em.apply_config(cfg).await.unwrap();
        em.set_target(OverlayTarget::Window {
            native_handle: 0,
            rect: WindowRect {
                x: 40,
                y: 40,
                width: 320,
                height: 240,
            },
        })
        .await
        .unwrap();

        em.set_active(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(280)).await;

        let active_status = em.status().await.unwrap();
        assert!(active_status.overlay_active);
        assert!(active_status.lsb_dithering_active);
        assert!(active_status.edge_softening_active);
        assert!(active_status.bus_masking_active);

        em.set_target(OverlayTarget::FullDisplay).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        em.set_active(false).await.unwrap();
        let idle_status = em.status().await.unwrap();
        assert!(!idle_status.overlay_active);
        assert!(!idle_status.bus_masking_active);
    }
}
