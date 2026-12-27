# MachDive v3.2.4 ("Sentinel Velocity") Benchmarks

Self-measured, device-agnostic benchmark suites. All measurements are **not** independent third-party audits.

## 1. Paired A/B Release-Gate Harness (`benchmarks/bench_v322_gate.py`)

Mechanically verified by [`scripts/verify_perf_gate.py`](../scripts/verify_perf_gate.py) in CI, `MachDive Release`, and `scripts/build_release.ps1`:
- Binds evidence cryptographically to `code_tree_sha256` (CRLF-normalized SHA-256 across all 47 runtime source files in `Cargo.toml`, `Cargo.lock`, `crates/`, `python/`, `bridges/`).
- Independently recomputes all **10 required `>= 4.0x` gates** and sustained reliability invariants from raw measurements.
- Fails closed on version mismatch, stale `code_tree_sha256`, `< 30` samples, `< 600s` sustained run, disabled security flags, `errors > 0`, `peak_audio_queue_depth > 512`, or personal/device path leakage.

Compares untouched `v3.2.1` against `v3.2.4` on the **exact same host, OS, resolution, backend, workload, and security configuration**:

- **Manifest:** `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`
- **Code Tree SHA-256:** `6691b21c3ea05a0ad478c6ca085238dcdf7f16e91a803abd9b26fd0b47a98498` (`47` runtime files)
- **Raw JSON:** [`benchmarks/results/v3.2.4-release-gate-benchmark.json`](../benchmarks/results/v3.2.4-release-gate-benchmark.json)
- **Report:** [`benchmarks/results/V3_2_4_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_4_BENCHMARK_REPORT.md)

| Metric | v3.2.1 p50 | v3.2.4 p50 | v3.2.4 p95 | v3.2.4 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.471 ms | 0.088 ms | 0.142 ms | 0.186 ms | 28.11x | 3.6% | PASS |
| `B_tool_dispatch_start_ms` | 3.539 ms | 0.041 ms | 0.074 ms | 0.109 ms | 87.39x | 1.1% | PASS |
| `C_tool_round_trip_ms` | 3.672 ms | 0.470 ms | 0.625 ms | 0.694 ms | 7.81x | 12.8% | PASS |
| `D_observe_to_decision_ms` | 21.080 ms | 3.966 ms | 4.543 ms | 4.794 ms | 5.32x | 18.8% | PASS |
| `E_e2e_request_to_action_ms` | 20.079 ms | 4.345 ms | 5.202 ms | 5.503 ms | 4.62x | 21.6% | PASS |
| `F_barge_in_stop_ms` | 3.829 ms | 0.031 ms | 0.051 ms | 0.113 ms | 125.14x | 0.8% | PASS |
| `G_stream_encode_ms` | 11.563 ms | 2.241 ms | 3.619 ms | 4.737 ms | 5.16x | 19.4% | PASS |
| `G_frame_age_ms` | 18.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 6.00x | 16.7% | PASS |
| `H_loop_lag_p99_ms` (tail) | 5.020 ms (p99) | 0.140 ms | 0.599 ms | 1.020 ms | 4.92x | 20.3% | PASS |
| `H_agent_cycles_per_sec` (`600s`) | 120.191/s | 721.833/s | - | - | 6.01x | - | PASS |

### Sustained 600s Diagnostic & Reliability Summary
- **Streamed FPS (60 Hz VSync ceiling):** `42.97 -> 58.46 FPS` (`35,080` frames, `1.36x`).
- **Dropped Frames:** `1,187 -> 4`.
- **Errors:** **`0`**.
- **Peak Audio Queue Depth:** **`512`** (bounded cap).
- **Loop Lag p50 (idle sub-200 µs probe):** `0.125 ms -> 0.140 ms` (stall elimination is measured at tail `p99`: `5.020 -> 1.020 ms`, **`4.92x`**).

### Verify Locally
```bash
python scripts/verify_perf_gate.py --version 3.2.4
python scripts/verify_perf_gate.py --version 3.2.4 --live-runner-check --binary <path-to-machdive.exe>
```

## 2. Historical & Single-Version Suites
- `v3.2.2` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_2_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_2_BENCHMARK_REPORT.md)
- Single-version diagnostic suite (`N = 5` trials): [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)
