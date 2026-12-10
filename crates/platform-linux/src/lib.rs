pub mod bluetooth_guard;
pub mod bus_masking;
pub mod em_shield;
pub mod glsl_overlay;
pub mod rf_controller;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_core::PlatformBackend;

pub use bluetooth_guard::LinuxBluetoothGuard;
pub use em_shield::LinuxEmShield;
pub use rf_controller::LinuxRfController;
pub use traffic_morpher::LinuxTrafficMorpher;
pub use window_watcher::LinuxWindowWatcher;

/// Construct the Linux Release 2 `PlatformBackend`.
pub fn build_linux_backend() -> PlatformBackend {
    PlatformBackend {
        os_name: "linux".to_string(),
        em_shield: Arc::new(LinuxEmShield::default()),
        rf_controller: Arc::new(LinuxRfController),
        traffic_morpher: Arc::new(LinuxTrafficMorpher),
        bluetooth_guard: Arc::new(LinuxBluetoothGuard),
        window_watcher: Arc::new(LinuxWindowWatcher::default()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::bus_masking::{select_bus_masking_cpu, LinuxBusMaskingEngine};
    use crate::glsl_overlay::{
        compute_layer_margins, SoftTempestUniforms, WaylandLayerConfig, SOFT_TEMPEST_FRAG_GLSL,
        SOFT_TEMPEST_VERT_GLSL,
    };
    use noisy_crap_core::PlatformError;
    use noisy_crap_ipc::{
        EmShieldConfig, OverlayTarget, TxPowerGranularity, TxPowerTarget, WindowRect,
    };

    #[tokio::test]
    async fn linux_em_lifecycle_and_remaining_stubs_report_capabilities() {
        let backend = build_linux_backend();
        let caps = backend.capabilities();
        assert_eq!(caps.os_name, "linux");
        assert_eq!(caps.em.backend_name, "linux-wayland-x11-glsl");
        assert_eq!(caps.rf.tx_power_granularity, TxPowerGranularity::ExactDbm);
        assert_eq!(caps.rf.min_dbm, Some(1));
        assert_eq!(caps.rf.max_dbm, Some(20));

        // Remaining RF stub returns UnsupportedCapability until Stage 2.3
        assert!(matches!(
            backend
                .rf_controller
                .set_tx_power(TxPowerTarget::ExactDbm(10))
                .await,
            Err(PlatformError::UnsupportedCapability(_))
        ));

        // Stage 2.2 EM Shield lifecycle works end-to-end
        let cfg = EmShieldConfig {
            lsb_dithering_bits: 2,
            lsb_intensity: 0.8,
            edge_softening_enabled: true,
            edge_softening_strength: 0.4,
            bus_masking_enabled: true,
            bus_masking_intensity: 0.2,
            ..EmShieldConfig::default()
        };
        backend.em_shield.apply_config(cfg).await.unwrap();
        backend
            .em_shield
            .set_target(OverlayTarget::Window {
                native_handle: 0x3a00007,
                rect: WindowRect {
                    x: 100,
                    y: 50,
                    width: 800,
                    height: 600,
                },
            })
            .await
            .unwrap();
        backend.em_shield.set_active(true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let armed = backend.em_shield.status().await.unwrap();
        assert!(armed.overlay_active);
        assert!(armed.lsb_dithering_active);
        assert!(armed.edge_softening_active);
        assert!(armed.bus_masking_active);

        backend.em_shield.set_active(false).await.unwrap();
        let disarmed = backend.em_shield.status().await.unwrap();
        assert!(!disarmed.overlay_active);
        assert!(!disarmed.bus_masking_active);
    }

    #[test]
    fn glsl_shaders_uniforms_and_layer_margins_match_tempest_spec() {
        assert!(SOFT_TEMPEST_VERT_GLSL.contains("#version 300 es"));
        assert!(SOFT_TEMPEST_VERT_GLSL.contains("gl_VertexID"));
        assert!(SOFT_TEMPEST_FRAG_GLSL.contains("pcg_hash"));
        assert!(SOFT_TEMPEST_FRAG_GLSL.contains("0.035"));

        let cfg = EmShieldConfig {
            lsb_dithering_enabled: true,
            lsb_dithering_bits: 2,
            lsb_intensity: 0.5,
            edge_softening_enabled: true,
            edge_softening_strength: 0.75,
            ..EmShieldConfig::default()
        };
        let uniforms = SoftTempestUniforms::from_config(&cfg, 7, [1, 2, 3, 4]);
        assert!((uniforms.lsb_amplitude - (1.0 / 255.0)).abs() < 1e-6);
        assert!((uniforms.edge_soften - 0.75).abs() < 1e-6);
        assert_eq!(uniforms.frame_index, 7);

        let wl_cfg = WaylandLayerConfig::default();
        assert_eq!(wl_cfg.layer, 3);
        assert_eq!(wl_cfg.exclusive_zone, -1);
        assert_eq!(wl_cfg.keyboard_interactivity, 0);
        assert!(wl_cfg.click_through_input_region);

        assert_eq!(
            compute_layer_margins(OverlayTarget::FullDisplay, 1920, 1080),
            (0, 0, 0, 0)
        );
        assert_eq!(
            compute_layer_margins(
                OverlayTarget::Window {
                    native_handle: 1,
                    rect: WindowRect {
                        x: 100,
                        y: 50,
                        width: 800,
                        height: 600,
                    },
                },
                1920,
                1080
            ),
            (50, 1020, 430, 100)
        );
    }

    #[test]
    fn linux_bus_masking_cpu_selection_and_burst_lifecycle() {
        assert_eq!(select_bus_masking_cpu(1), 0);
        assert_eq!(select_bus_masking_cpu(2), 1);
        assert_eq!(select_bus_masking_cpu(16), 15);

        let engine = LinuxBusMaskingEngine::new_with_buffer_bytes(256 * 1024);
        assert!(!engine.is_armed());
        assert_eq!(engine.burst_count(), 0);

        engine.set_policy(true, 0.2);
        std::thread::sleep(Duration::from_millis(120));
        assert!(engine.is_armed());
        assert!(engine.burst_count() >= 1);
        assert!(engine.cpu_percent() < 10.0);

        engine.set_policy(false, 0.2);
        assert!(!engine.is_armed());
        assert_eq!(engine.cpu_percent(), 0.0);
    }
}
