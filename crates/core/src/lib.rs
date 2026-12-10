pub mod error;
pub mod traits;

pub use error::{PlatformError, PlatformResult};
pub use traits::{
    BluetoothGuard, EmShield, PlatformBackend, RfController, TrafficMorpher, WindowWatcher,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn _assert_object_safe(
        _em: &dyn EmShield,
        _rf: &dyn RfController,
        _tm: &dyn TrafficMorpher,
        _bt: &dyn BluetoothGuard,
        _ww: &dyn WindowWatcher,
    ) {
    }

    #[test]
    fn trait_objects_are_send_sync() {
        fn assert_send_sync<T: Send + Sync + ?Sized>() {}
        assert_send_sync::<dyn EmShield>();
        assert_send_sync::<dyn RfController>();
        assert_send_sync::<dyn TrafficMorpher>();
        assert_send_sync::<dyn BluetoothGuard>();
        assert_send_sync::<dyn WindowWatcher>();
    }
}
