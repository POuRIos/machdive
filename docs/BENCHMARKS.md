# MachDive v3.2.5 ("Sentinel Velocity") Benchmarks

Self-measured, device-agnostic benchmark suites. All measurements are **not** independent third-party audits.

## 1. Paired A/B Release-Gate Harness (`benchmarks/bench_v322_gate.py`)

Mechanically verified by [`scripts/verify_perf_gate.py`](../scripts/verify_perf_gate.py) in CI, `MachDive Release`, and `scripts/build_release.ps1`:
- Binds evidence cryptographically to `code_tree_sha256` (CRLF-normalized SHA-256 across all 48 runtime source files in `Cargo.toml`, `Cargo.lock`, `crates/`, `python/`, `bridges/`).
- Independently recomputes all **11 required `>= 4.0x` gates** and sustained reliability invariants from raw measurements (strictly separating `H_observe_throughput_per_sec` from closed-loop `H_real_agent_cycle_ms` and clarifying `A_ttfa_bridge_ms` is local bridge-only excluding LLM/network TTFA).
- Fails closed on version mismatch, stale `code_tree_sha256`, `< 30` samples, `< 600s` sustained run, disabled security flags, `errors > 0`, `peak_audio_queue_depth > 512`, or personal/device path leakage.

Compares untouched `v3.2.1` against `v3.2.5` on the **exact same host, OS, resolution, backend, workload, and security configuration**:

- **Manifest:** `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`
- **Code Tree SHA-256:** `9c6901601bc238d13fc55a91d11826d7565c5b8be33630e2ac463659cc0a28d0` (`48` runtime files)
- **Raw JSON:** [`benchmarks/results/v3.2.5-release-gate-benchmark.json`](../benchmarks/results/v3.2.5-release-gate-benchmark.json)
- **Report:** [`benchmarks/results/V3_2_5_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_5_BENCHMARK_REPORT.md)

| Metric | v3.2.1 p50 | v3.2.5 p50 | v3.2.5 p95 | v3.2.5 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` *(local bridge only)* | 2.294 ms | 0.089 ms | 0.149 ms | 0.217 ms | 25.69x | 3.9% | PASS |
| `B_tool_dispatch_start_ms` | 3.415 ms | 0.042 ms | 0.076 ms | 0.077 ms | 81.13x | 1.2% | PASS |
| `C_tool_round_trip_ms` | 3.421 ms | 0.496 ms | 0.581 ms | 0.800 ms | 6.90x | 14.5% | PASS |
| `D_observe_to_decision_ms` | 19.960 ms | 4.030 ms | 4.799 ms | 5.242 ms | 4.95x | 20.2% | PASS |
| `E_e2e_request_to_action_ms` | 19.696 ms | 3.762 ms | 4.587 ms | 4.768 ms | 5.24x | 19.1% | PASS |
| `F_barge_in_stop_ms` | 3.781 ms | 0.025 ms | 0.055 ms | 0.079 ms | 151.24x | 0.7% | PASS |
| `G_stream_encode_ms` | 11.184 ms | 2.236 ms | 3.625 ms | 4.597 ms | 5.00x | 20.0% | PASS |
| `G_frame_age_ms` | 17.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 5.67x | 17.6% | PASS |
| `H_loop_lag_p99_ms` (tail) | 4.247 ms (p99) | 0.140 ms (p50) | 0.575 ms | 1.013 ms | 4.19x | 23.9% | PASS |
| `H_observe_throughput_per_sec` *(observe-only)* | 118.217/s | 728.129/s | - | - | 6.16x | - | PASS |
| `H_real_agent_cycle_ms` *(observe->decide->act)* | 4.166 ms | 0.913 ms | 1.599 ms | 2.742 ms | 4.56x | - | PASS |

### Sustained 600s Diagnostic & Reliability Summary
- **Streamed FPS (60 Hz VSync ceiling):** `42.59 -> 58.21 FPS` (`35,052` frames, `1.37x`).
- **Real Agent Cycles (`observe(delta_patch) -> decide -> act([hud_clear])`):** `905 -> 3,988` (dedicated child process eliminating client GIL bias).
- **Dropped Frames:** `877 -> 7`.
- **Errors:** **`0`** (vs `267,957`).
- **Peak Audio Queue Depth:** **`512`** (bounded cap).
- **WinMM Hardware Reset (`warmup(3)`):** cold wake `5.36 ms`; 10-cycle warm `[9.70, 9.62, 9.97, 10.05, 10.11, 9.07, 10.02, 10.09, 9.95, 9.49] ms`.
- **Loop Lag p50 (idle sub-200 µs probe):** `0.113 ms -> 0.140 ms` (stall elimination is measured at tail `p99`: `4.247 -> 1.013 ms`, **`4.19x`**).

### Verify Locally
```bash
python scripts/verify_perf_gate.py --version 3.2.5
python scripts/verify_perf_gate.py --version 3.2.5 --live-runner-check --binary <path-to-machdive.exe>
```

## 2. Historical & Single-Version Suites
- `v3.2.4` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_4_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_4_BENCHMARK_REPORT.md)
- `v3.2.2` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_2_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_2_BENCHMARK_REPORT.md)
- Single-version diagnostic suite (`N = 5` trials): [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)
