# MachDive v3.2.4 ("Sentinel Velocity") Benchmarks

Self-measured, device-agnostic benchmark suites. All measurements are **not** independent third-party audits.

## 1. Paired A/B Release-Gate Harness (`benchmarks/bench_v322_gate.py`)

Mechanically verified by [`scripts/verify_perf_gate.py`](../scripts/verify_perf_gate.py) in CI, `MachDive Release`, and `scripts/build_release.ps1`:
- Binds evidence cryptographically to `code_tree_sha256` (CRLF-normalized SHA-256 across all 47 runtime source files in `Cargo.toml`, `Cargo.lock`, `crates/`, `python/`, `bridges/`).
- Independently recomputes all **10 required `>= 4.0x` gates** and sustained reliability invariants from raw measurements.
- Fails closed on version mismatch, stale `code_tree_sha256`, `< 30` samples, `< 600s` sustained run, disabled security flags, `errors > 0`, `peak_audio_queue_depth > 512`, or personal/device path leakage.

Compares untouched `v3.2.1` against `v3.2.4` on the **exact same host, OS, resolution, backend, workload, and security configuration**:

- **Manifest:** `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`
- **Code Tree SHA-256:** `edb0b251827595f23236772293b076b85a1cc83faf0836f56becc487a60792c4` (`47` runtime files)
- **Raw JSON:** [`benchmarks/results/v3.2.4-release-gate-benchmark.json`](../benchmarks/results/v3.2.4-release-gate-benchmark.json)
- **Report:** [`benchmarks/results/V3_2_4_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_4_BENCHMARK_REPORT.md)

| Metric | v3.2.1 p50 | v3.2.4 p50 | v3.2.4 p95 | v3.2.4 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.338 ms | 0.077 ms | 0.127 ms | 0.156 ms | 30.40x | 3.3% | PASS |
| `B_tool_dispatch_start_ms` | 3.477 ms | 0.039 ms | 0.062 ms | 0.073 ms | 88.69x | 1.1% | PASS |
| `C_tool_round_trip_ms` | 3.552 ms | 0.479 ms | 0.555 ms | 0.599 ms | 7.42x | 13.5% | PASS |
| `D_observe_to_decision_ms` | 21.171 ms | 4.349 ms | 4.977 ms | 5.494 ms | 4.87x | 20.5% | PASS |
| `E_e2e_request_to_action_ms` | 19.395 ms | 4.780 ms | 11.766 ms | 24.641 ms | 4.06x | 24.6% | PASS |
| `F_barge_in_stop_ms` | 3.675 ms | 0.030 ms | 0.047 ms | 0.055 ms | 122.48x | 0.8% | PASS |
| `G_stream_encode_ms` | 14.376 ms | 2.299 ms | 3.701 ms | 4.780 ms | 6.25x | 16.0% | PASS |
| `G_frame_age_ms` | 20.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 6.67x | 15.0% | PASS |
| `H_loop_lag_p99_ms` (tail) | 10.578 ms (p99) | 0.138 ms | 0.578 ms | 0.953 ms | 11.10x | 9.0% | PASS |
| `H_agent_cycles_per_sec` (`600s`) | 120.184/s | 723.422/s | - | - | 6.02x | - | PASS |

### Sustained 600s Diagnostic & Reliability Summary
- **Streamed FPS (60 Hz VSync ceiling):** `43.95 -> 58.41 FPS` (`35,050` frames, `1.33x`).
- **Dropped Frames:** `2,844 -> 3`.
- **Errors:** **`0`**.
- **Peak Audio Queue Depth:** **`512`** (bounded cap).
- **Loop Lag p50 (idle sub-200 µs probe):** `0.131 ms -> 0.138 ms` (stall elimination is measured at tail `p99`: `10.578 -> 0.953 ms`, **`11.10x`**).

### Verify Locally
```bash
python scripts/verify_perf_gate.py --version 3.2.4
python scripts/verify_perf_gate.py --version 3.2.4 --live-runner-check --binary <path-to-machdive.exe>
```

## 2. Historical & Single-Version Suites
- `v3.2.2` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_2_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_2_BENCHMARK_REPORT.md)
- Single-version diagnostic suite (`N = 5` trials): [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)
