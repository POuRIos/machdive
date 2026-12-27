# MachDive v3.2.4 ("Sentinel Velocity") Benchmarks

Self-measured, device-agnostic benchmark suites. All measurements are **not** independent third-party audits.

## 1. Paired A/B Release-Gate Harness (`benchmarks/bench_v322_gate.py`)

Mechanically verified by [`scripts/verify_perf_gate.py`](../scripts/verify_perf_gate.py) in CI, `MachDive Release`, and `scripts/build_release.ps1`:
- Binds evidence cryptographically to `code_tree_sha256` (CRLF-normalized SHA-256 across all 47 runtime source files in `Cargo.toml`, `Cargo.lock`, `crates/`, `python/`, `bridges/`).
- Independently recomputes all **10 required `>= 4.0x` gates** and sustained reliability invariants from raw measurements.
- Fails closed on version mismatch, stale `code_tree_sha256`, `< 30` samples, `< 600s` sustained run, disabled security flags, `errors > 0`, `peak_audio_queue_depth > 512`, or personal/device path leakage.

Compares untouched `v3.2.1` against `v3.2.4` on the **exact same host, OS, resolution, backend, workload, and security configuration**:

- **Manifest:** `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`
- **Code Tree SHA-256:** `86e33a14b57182802d24000ee59f61b44423b4acedefd5592fcf5c00183be2b1` (`47` runtime files)
- **Raw JSON:** [`benchmarks/results/v3.2.4-release-gate-benchmark.json`](../benchmarks/results/v3.2.4-release-gate-benchmark.json)
- **Report:** [`benchmarks/results/V3_2_4_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_4_BENCHMARK_REPORT.md)

| Metric | v3.2.1 p50 | v3.2.4 p50 | v3.2.4 p95 | v3.2.4 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.347 ms | 0.071 ms | 0.116 ms | 0.148 ms | 33.05x | 3.0% | PASS |
| `B_tool_dispatch_start_ms` | 3.390 ms | 0.038 ms | 0.063 ms | 0.077 ms | 89.68x | 1.1% | PASS |
| `C_tool_round_trip_ms` | 3.641 ms | 0.494 ms | 0.577 ms | 0.651 ms | 7.38x | 13.6% | PASS |
| `D_observe_to_decision_ms` | 20.436 ms | 4.248 ms | 4.731 ms | 5.180 ms | 4.81x | 20.8% | PASS |
| `E_e2e_request_to_action_ms` | 18.203 ms | 4.141 ms | 4.860 ms | 5.567 ms | 4.40x | 22.8% | PASS |
| `F_barge_in_stop_ms` | 3.740 ms | 0.035 ms | 0.059 ms | 0.084 ms | 107.47x | 0.9% | PASS |
| `G_stream_encode_ms` | 11.424 ms | 2.503 ms | 4.621 ms | 7.019 ms | 4.56x | 21.9% | PASS |
| `G_frame_age_ms` | 18.000 ms | 3.000 ms | 21.000 ms | 22.000 ms | 6.00x | 16.7% | PASS |
| `H_loop_lag_p99_ms` (tail) | 5.282 ms (p99) | 0.140 ms | 0.723 ms | 1.239 ms | 4.26x | 23.4% | PASS |
| `H_agent_cycles_per_sec` (`600s`) | 120.191/s | 692.811/s | - | - | 5.76x | - | PASS |

### Sustained 600s Diagnostic & Reliability Summary
- **Streamed FPS (60 Hz VSync ceiling):** `42.61 -> 58.45 FPS` (`35,071` frames, `1.37x`).
- **Dropped Frames:** `1,201 -> 18`.
- **Errors:** **`0`**.
- **Peak Audio Queue Depth:** **`512`** (bounded cap).
- **Loop Lag p50 (idle sub-200 µs probe):** `0.131 ms -> 0.140 ms` (stall elimination is measured at tail `p99`: `5.282 -> 1.239 ms`, **`4.26x`**).

### Verify Locally
```bash
python scripts/verify_perf_gate.py --version 3.2.4
python scripts/verify_perf_gate.py --version 3.2.4 --live-runner-check --binary <path-to-machdive.exe>
```

## 2. Historical & Single-Version Suites
- `v3.2.2` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_2_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_2_BENCHMARK_REPORT.md)
- Single-version diagnostic suite (`N = 5` trials): [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)
