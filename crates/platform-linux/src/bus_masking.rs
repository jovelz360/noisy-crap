use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const DEFAULT_ARENA_BYTES: usize = 16 * 1024 * 1024; // 16 MiB > typical per-slice L3 cache
const CACHE_LINE_U64_STRIDE: usize = 8; // 8 * 8B = 64B cache line

/// Choose the last available logical core for background DRAM/L3 bus masking so primary
/// interactive threads on CPU 0 experience minimal scheduler contention.
pub fn select_bus_masking_cpu(logical_cpus: usize) -> usize {
    if logical_cpus >= 2 {
        logical_cpus - 1
    } else {
        0
    }
}

#[derive(Debug)]
struct BusState {
    armed: bool,
    intensity: f32,
    shutdown: bool,
}

#[derive(Debug)]
struct BusMaskingControl {
    state: Mutex<BusState>,
    cv: Condvar,
    burst_count: AtomicU64,
    cpu_percent_x100: AtomicU32,
    pinned_cpu: AtomicI32,
}

/// Linux Reverse-AirHopper CSPRNG DRAM and L3 cache bus-masking engine tuned for Linux
/// CFS/EEVDF via `sched_setaffinity`, `SCHED_BATCH`, `setpriority(PRIO_PROCESS, 0, 15)`,
/// and `madvise(MADV_RANDOM | MADV_NOHUGEPAGE)`.
pub struct LinuxBusMaskingEngine {
    control: Arc<BusMaskingControl>,
    worker: Option<JoinHandle<()>>,
}

impl LinuxBusMaskingEngine {
    pub fn new() -> Self {
        Self::new_with_buffer_bytes(DEFAULT_ARENA_BYTES)
    }

    pub fn new_with_buffer_bytes(buffer_bytes: usize) -> Self {
        let u64_len = (buffer_bytes / std::mem::size_of::<u64>()).max(CACHE_LINE_U64_STRIDE * 16);
        let control = Arc::new(BusMaskingControl {
            state: Mutex::new(BusState {
                armed: false,
                intensity: 0.25,
                shutdown: false,
            }),
            cv: Condvar::new(),
            burst_count: AtomicU64::new(0),
            cpu_percent_x100: AtomicU32::new(0),
            pinned_cpu: AtomicI32::new(-1),
        });

        let ctrl_bg = Arc::clone(&control);
        let worker = std::thread::Builder::new()
            .name("linux-reverse-airhopper".to_string())
            .spawn(move || worker_loop(ctrl_bg, u64_len))
            .ok();

        Self { control, worker }
    }

    pub fn set_policy(&self, armed: bool, intensity: f32) {
        let clamped = intensity.clamp(0.05, 1.0);
        let mut guard = self.control.state.lock().unwrap();
        guard.armed = armed;
        guard.intensity = clamped;
        if !armed {
            self.control.cpu_percent_x100.store(0, Ordering::Relaxed);
        }
        self.control.cv.notify_all();
    }

    pub fn is_armed(&self) -> bool {
        self.control.state.lock().unwrap().armed
    }

    pub fn burst_count(&self) -> u64 {
        self.control.burst_count.load(Ordering::Relaxed)
    }

    pub fn cpu_percent(&self) -> f32 {
        self.control.cpu_percent_x100.load(Ordering::Relaxed) as f32 / 100.0
    }

    pub fn pinned_cpu(&self) -> Option<usize> {
        let raw = self.control.pinned_cpu.load(Ordering::Relaxed);
        usize::try_from(raw).ok()
    }
}

impl Default for LinuxBusMaskingEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LinuxBusMaskingEngine {
    fn drop(&mut self) {
        {
            let mut guard = self.control.state.lock().unwrap();
            guard.shutdown = true;
            guard.armed = false;
        }
        self.control.cv.notify_all();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn configure_linux_scheduler(target_cpu: usize, pinned_out: &AtomicI32) {
    // SAFETY: Standard POSIX/Linux process & affinity calls with valid stack arguments.
    unsafe {
        let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 15);
        let param = libc::sched_param { sched_priority: 0 };
        let _ = libc::sched_setscheduler(0, libc::SCHED_BATCH, &param);

        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        let cpu = target_cpu % (libc::CPU_SETSIZE as usize);
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0 {
            pinned_out.store(cpu as i32, Ordering::Relaxed);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_linux_scheduler(_target_cpu: usize, _pinned_out: &AtomicI32) {}

#[cfg(target_os = "linux")]
fn advise_dram_arena(buf: &[u64]) {
    // SAFETY: `sysconf(_SC_PAGESIZE)` returns positive page size; pointer aligned up cleanly inside `buf`.
    unsafe {
        let page_size = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
        let start = buf.as_ptr() as usize;
        let byte_len = buf.len() * std::mem::size_of::<u64>();
        let aligned = (start + page_size - 1) & !(page_size - 1);
        let offset = aligned.saturating_sub(start);
        if offset < byte_len {
            let aligned_len = (byte_len - offset) & !(page_size - 1);
            if aligned_len >= page_size {
                let ptr = aligned as *mut libc::c_void;
                let _ = libc::madvise(ptr, aligned_len, libc::MADV_RANDOM);
                let _ = libc::madvise(ptr, aligned_len, libc::MADV_NOHUGEPAGE);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn advise_dram_arena(_buf: &[u64]) {}

fn worker_loop(control: Arc<BusMaskingControl>, u64_len: usize) {
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    let target_cpu = select_bus_masking_cpu(logical_cpus);
    configure_linux_scheduler(target_cpu, &control.pinned_cpu);

    let mut arena: Option<Vec<u64>> = None;
    let mut rng = ChaCha20Rng::from_entropy();

    loop {
        let intensity = {
            let mut guard = control.state.lock().unwrap();
            while !guard.armed && !guard.shutdown {
                guard = control.cv.wait(guard).unwrap();
            }
            if guard.shutdown {
                break;
            }
            guard.intensity
        };

        let buf = arena.get_or_insert_with(|| {
            let b = vec![0x5A5A_A5A5_5A5A_A5A5u64; u64_len];
            advise_dram_arena(&b);
            b
        });
        let num_lines = buf.len() / CACHE_LINE_U64_STRIDE;

        let core_scale = (4.0 / (logical_cpus as f32)).max(1.0);
        let max_burst_us = (1_000.0 + intensity * 5_000.0) as u64;
        let burst_us = rng.gen_range(800..=max_burst_us.max(800));
        let min_sleep_ms = ((45.0 - intensity * 35.0).clamp(10.0, 45.0) * core_scale) as u64;
        let sleep_ms = rng.gen_range(min_sleep_ms..=(min_sleep_ms + 10));

        let cycle_start = Instant::now();
        let burst_start = cycle_start;
        let burst_budget = Duration::from_micros(burst_us);
        let mut salt = rng.gen::<u64>();

        while burst_start.elapsed() < burst_budget {
            let base_line = rng.gen_range(0..num_lines);
            for step in 0..8usize {
                let line =
                    (base_line.wrapping_add(step * 131) ^ ((salt as usize) & 0x3FF)) % num_lines;
                let idx = line * CACHE_LINE_U64_STRIDE;
                // SAFETY: `idx < buf.len()` guaranteed by `% num_lines`.
                unsafe {
                    let ptr = buf.as_mut_ptr().add(idx);
                    let cur = std::ptr::read_volatile(ptr);
                    salt = cur.rotate_left(13) ^ salt.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    std::ptr::write_volatile(ptr, salt);
                }
            }
        }

        let elapsed_burst = burst_start.elapsed();
        control.burst_count.fetch_add(1, Ordering::Relaxed);

        let sleep_deadline = Instant::now() + Duration::from_millis(sleep_ms);
        {
            let mut guard = control.state.lock().unwrap();
            if !guard.armed || guard.shutdown {
                control.cpu_percent_x100.store(0, Ordering::Relaxed);
                if guard.shutdown {
                    break;
                }
                continue;
            }
            while guard.armed && !guard.shutdown {
                let now = Instant::now();
                if now >= sleep_deadline {
                    break;
                }
                let (next_guard, _) = control
                    .cv
                    .wait_timeout(guard, sleep_deadline.saturating_duration_since(now))
                    .unwrap();
                guard = next_guard;
            }
            if !guard.armed || guard.shutdown {
                control.cpu_percent_x100.store(0, Ordering::Relaxed);
                if guard.shutdown {
                    break;
                }
                continue;
            }
        }

        let total_cycle_secs = cycle_start.elapsed().as_secs_f32();
        let instant_cpu_pct = if total_cycle_secs > 0.0 {
            ((elapsed_burst.as_secs_f32() / total_cycle_secs) / (logical_cpus as f32)) * 100.0
        } else {
            0.0
        };
        let prev = control.cpu_percent_x100.load(Ordering::Relaxed) as f32 / 100.0;
        let smoothed = if prev == 0.0 {
            instant_cpu_pct
        } else {
            prev * 0.7 + instant_cpu_pct * 0.3
        };
        control
            .cpu_percent_x100
            .store((smoothed * 100.0).round() as u32, Ordering::Relaxed);
    }
}
