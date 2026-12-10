/// Linux `<linux/if_tun.h>` flags: `IFF_TUN | IFF_NO_PI`.
pub const IFF_TUN: u16 = 0x0001;
pub const IFF_NO_PI: u16 = 0x1000;
/// Linux `TUNSETIFF` ioctl request number (`_IOW('T', 202, int)`).
pub const TUNSETIFF: u64 = 0x4004_54CA;

/// Build a 40-byte `struct ifreq` buffer configured with `name` and `IFF_TUN | IFF_NO_PI`.
pub fn build_tun_ifreq(name: &str) -> [u8; 40] {
    let mut req = [0u8; 40];
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(15); // IFNAMSIZ - 1 (null-terminated)
    req[..copy_len].copy_from_slice(&bytes[..copy_len]);
    let flags = (IFF_TUN | IFF_NO_PI).to_ne_bytes();
    req[16] = flags[0];
    req[17] = flags[1];
    req
}

#[cfg(target_os = "linux")]
pub mod live {
    use std::ffi::{c_int, c_void, CString};
    use std::os::fd::RawFd;
    use std::process::Command;

    use noisy_crap_core::{PlatformError, PlatformResult};

    use super::{build_tun_ifreq, TUNSETIFF};

    /// Native Linux `/dev/net/tun` interface managed via `TUNSETIFF`.
    pub struct LinuxTunDevice {
        fd: RawFd,
        ifname: String,
    }

    impl LinuxTunDevice {
        pub fn open(ifname: &str, client_cidr: &str) -> PlatformResult<Self> {
            let path = CString::new("/dev/net/tun").unwrap();
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(PlatformError::PermissionDenied(format!(
                    "failed to open /dev/net/tun: {err}"
                )));
            }

            let mut ifr = build_tun_ifreq(ifname);
            let rc = unsafe {
                libc::ioctl(
                    fd,
                    TUNSETIFF as libc::Ioctl,
                    ifr.as_mut_ptr() as *mut c_void,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(PlatformError::DriverRejected(format!(
                    "TUNSETIFF on /dev/net/tun ({ifname}) failed: {err}"
                )));
            }

            let actual_name = std::str::from_utf8(&ifr[..16])
                .unwrap_or(ifname)
                .trim_end_matches('\0')
                .to_string();

            let _ = Command::new("ip")
                .args(["addr", "replace", client_cidr, "dev", &actual_name])
                .output();
            let _ = Command::new("ip")
                .args(["link", "set", "dev", &actual_name, "mtu", "1420", "up"])
                .output();

            Ok(Self {
                fd,
                ifname: actual_name,
            })
        }

        pub fn ifname(&self) -> &str {
            &self.ifname
        }

        pub fn read_packet(&self, timeout_ms: i32) -> Option<Vec<u8>> {
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms as c_int) };
            if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                return None;
            }
            let mut buf = vec![0u8; 4096];
            let n = unsafe {
                libc::read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len())
            };
            if n > 0 {
                buf.truncate(n as usize);
                Some(buf)
            } else {
                None
            }
        }

        pub fn write_packet(&self, pkt: &[u8]) -> Result<(), String> {
            let n = unsafe {
                libc::write(self.fd, pkt.as_ptr() as *const c_void, pkt.len())
            };
            if n < 0 {
                Err(std::io::Error::last_os_error().to_string())
            } else {
                Ok(())
            }
        }
    }

    impl Drop for LinuxTunDevice {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }
}
