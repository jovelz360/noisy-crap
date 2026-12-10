pub mod bluetooth_guard;
pub mod em_shield;
pub mod rf_controller;
pub mod traffic_morpher;
pub mod window_watcher;

use std::sync::Arc;

use noisy_crap_ipc::PlatformCapabilities;

pub use bluetooth_guard::BluetoothGuard;
pub use em_shield::EmShield;
pub use rf_controller::RfController;
pub use traffic_morpher::TrafficMorpher;
pub use window_watcher::WindowWatcher;

/// Composite OS backend injected into the shared Policy Engine.
#[derive(Clone)]
pub struct PlatformBackend {
    pub os_name: String,
    pub em_shield: Arc<dyn EmShield>,
    pub rf_controller: Arc<dyn RfController>,
    pub traffic_morpher: Arc<dyn TrafficMorpher>,
    pub bluetooth_guard: Arc<dyn BluetoothGuard>,
    pub window_watcher: Arc<dyn WindowWatcher>,
}

impl PlatformBackend {
    /// Collect advertised OS capabilities across all defensive subsystems.
    pub fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            os_name: self.os_name.clone(),
            em: self.em_shield.capabilities(),
            rf: self.rf_controller.capabilities(),
            traffic: self.traffic_morpher.capabilities(),
            bluetooth: self.bluetooth_guard.capabilities(),
        }
    }
}
