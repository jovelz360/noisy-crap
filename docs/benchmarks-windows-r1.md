# Zero-Silhouette (Noisy Crap) — Windows Release 1 Benchmarks

Measured on Windows with `noisy-crap-bench` (`crates/daemon/src/bin/profile_levels.rs`), built in `--release` profile (`stable-x86_64-pc-windows-gnullvm`).

- **Hardware / Concurrency:** 12 logical CPUs
- **Measurement Window:** 2,500 ms steady-state sampling per security level (300 ms warmup settle) via Win32 `GetProcessTimes` and `GetProcessMemoryInfo`
- **Backend Configuration:** Live `WinEmShield` (D3D11 HLSL Soft TEMPEST overlay + Reverse-AirHopper DRAM/L3 cache bus masking) and `WinWindowWatcher`, paired with test-safe `WinRfController::new_test_safe()`, `WinBluetoothGuard::new_test_safe()`, and `WinTrafficMorpher::new_test_safe(Some(loopback_sink))` so host Wi-Fi/Bluetooth links are not disrupted.

## Steady-State Overhead by Security Level

| Security Level | Measured CPU (%) | Target CPU Budget | Working Set RAM (MB) | Overlay Active (FPS) | Bus Masking Active (Worker CPU) | Loopback Chaff Pkts | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Level 0 (Dormant) | 0.000% | `< 0.5%` | 12.87 MB | `false` (0.0 FPS) | `false` (0.00%) | 0 | PASS |
| Level 1 (Public Shield) | 0.103% | `~1%` | 13.03 MB | `false` (0.0 FPS) | `false` (0.00%) | 0 | PASS |
| Level 2 (Phantom Mode) | 1.593% | `< 10%` | 76.34 MB | `true` (107.9 FPS) | `true` (0.25%) | 85 | PASS |

## Cryptographic & Framing Micro-Benchmarks (10,000 iterations each)

| Operation | Total Time (ms) | Mean Latency (us/op) |
| --- | --- | --- |
| Mode A Chaff Encode+Decode (`[512, 1360]` B buckets, `ChaCha20Rng`) | 4.45 ms | 0.45 us/op |
| Mode B RFC 7685 TLS ClientHello Padding (`512` B target record) | 2.08 ms | 0.21 us/op |
| IPC Envelope Encode+Decode (`GetSnapshot`) | 7.22 ms | 0.72 us/op |

## Reproduction

```powershell
$llvmBin = Join-Path $env:LOCALAPPDATA 'Programs\llvm-mingw\bin'
$env:PATH = "$llvmBin;" + (($env:PATH -split ';' | Where-Object { $_ -notlike 'F:\*' }) -join ';')
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-gnullvm'
cargo build --release -p noisy-crap-daemon --bin noisy-crap-bench
.\target\release\noisy-crap-bench.exe
```
