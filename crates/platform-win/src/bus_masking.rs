use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const DEFAULT_ARENA_BYTES: usize = 16 * 1024 * 1024; // 16 MiB > typical per-slice L3 cache
const CACHE_LINE_U64_STRIDE: usize = 8; // 8 * 8B = 64B cache line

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
}

/// Reverse-AirHopper CSPRNG DRAM and L3 cache bus-masking engine.
///
/// Parks completely on a `Condvar` (0% CPU) when disarmed; when armed during Level 2,
/// executes low-priority, cryptographically randomized cache-line bursts with randomized
/// inter-burst jitter to elevate the local 1–3 m VHF/UHF noise floor without exceeding
/// the < 10% CPU overhead target.
pub struct BusMaskingEngine {
    control: Arc<BusMaskingControl>,
    worker: Option<JoinHandle<()>>,
}

impl BusMaskingEngine {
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
        });

        let ctrl_bg = Arc::clone(&control);
        let worker = std::thread::Builder::new()
            .name("reverse-airhopper-emi".to_string())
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
}

impl Default for BusMaskingEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for BusMaskingEngine {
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

fn worker_loop(control: Arc<BusMaskingControl>, u64_len: usize) {
    lower_thread_priority();

    let mut arena: Option<Vec<u64>> = None;
    let mut rng = ChaCha20Rng::from_entropy();
    let logical_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f32)
        .unwrap_or(1.0)
        .max(1.0);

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

        let buf = arena.get_or_insert_with(|| vec![0x5A5A_A5A5_5A5A_A5A5u64; u64_len]);
        let num_lines = buf.len() / CACHE_LINE_U64_STRIDE;

        // Randomized burst duration (0.8..=6 ms) and core-scaled sleep jitter so total
        // system CPU stays comfortably below the < 10% budget even on 1–2 core systems.
        let core_scale = (4.0 / logical_cpus).max(1.0);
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
            // Unrolled 8-line randomized strided read/write XOR sweep across DRAM/L3
            for step in 0..8usize {
                let line = (base_line.wrapping_add(step * 131) ^ ((salt as usize) & 0x3FF)) % num_lines;
                let idx = line * CACHE_LINE_U64_STRIDE;
                // SAFETY: `idx < buf.len()` is guaranteed by `% num_lines`.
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
            ((elapsed_burst.as_secs_f32() / total_cycle_secs) / logical_cpus) * 100.0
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
            .store((smoothed * 100.0).clamp(0.0, 10000.0) as u32, Ordering::Relaxed);
    }
}

#[cfg(target_os = "windows")]
fn lower_thread_priority() {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };
    // SAFETY: GetCurrentThread() returns pseudo-handle to current thread.
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

#[cfg(not(target_os = "windows"))]
fn lower_thread_priority() {}
