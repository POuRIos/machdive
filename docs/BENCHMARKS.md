# MachDive v3.2.5 ("Sentinel Velocity") Benchmarks

Self-measured, device-agnostic benchmark suites. All measurements are **not** independent third-party audits.

## 1. Paired A/B Release-Gate Harness (`benchmarks/bench_v322_gate.py`)

Mechanically verified by [`scripts/verify_perf_gate.py`](../scripts/verify_perf_gate.py) in CI, `MachDive Release`, and `scripts/build_release.ps1`:
- Binds evidence cryptographically to `code_tree_sha256` (CRLF-normalized SHA-256 across all 48 runtime source files in `Cargo.toml`, `Cargo.lock`, `crates/`, `python/`, `bridges/`).
- Independently recomputes all **11 required `>= 4.0x` gates** and sustained reliability invariants from raw measurements (strictly separating `H_observe_throughput_per_sec` from closed-loop `H_real_agent_cycle_ms` and clarifying `A_ttfa_bridge_ms` is local bridge-only excluding LLM/network TTFA).
- Fails closed on version mismatch, stale `code_tree_sha256`, `< 30` samples, `< 600s` sustained run, disabled security flags, `errors > 0`, `peak_audio_queue_depth > 512`, or personal/device path leakage.

Compares untouched `v3.2.1` against `v3.2.5` on the **exact same host, OS, resolution, backend, workload, and security configuration**:

- **Manifest:** `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`
- **Code Tree SHA-256:** `c5dfb00a38011086d70f4d8ebf0d8dccd8285e27a621da986925637e6f0db75a` (`48` runtime files)
- **Raw JSON:** [`benchmarks/results/v3.2.5-release-gate-benchmark.json`](../benchmarks/results/v3.2.5-release-gate-benchmark.json)
- **Report:** [`benchmarks/results/V3_2_5_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_5_BENCHMARK_REPORT.md)

| Metric | v3.2.1 p50 | v3.2.5 p50 | v3.2.5 p95 | v3.2.5 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` *(local bridge only)* | 2.242 ms | 0.081 ms | 0.127 ms | 0.170 ms | 27.71x | 3.6% | PASS |
| `B_tool_dispatch_start_ms` | 3.499 ms | 0.044 ms | 0.072 ms | 0.078 ms | 79.89x | 1.2% | PASS |
| `C_tool_round_trip_ms` | 3.350 ms | 0.524 ms | 0.677 ms | 0.718 ms | 6.40x | 15.6% | PASS |
| `D_observe_to_decision_ms` | 22.672 ms | 4.011 ms | 4.815 ms | 5.106 ms | 5.65x | 17.7% | PASS |
| `E_e2e_request_to_action_ms` | 18.663 ms | 4.210 ms | 5.296 ms | 5.476 ms | 4.43x | 22.6% | PASS |
| `F_barge_in_stop_ms` | 3.740 ms | 0.025 ms | 0.042 ms | 0.060 ms | 147.82x | 0.7% | PASS |
| `G_stream_encode_ms` | 11.304 ms | 2.251 ms | 3.701 ms | 4.745 ms | 5.02x | 19.9% | PASS |
| `G_frame_age_ms` | 17.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 5.67x | 17.6% | PASS |
| `H_loop_lag_p99_ms` (tail) | 4.239 ms (p99) | 0.136 ms (p50) | 0.561 ms | 1.004 ms | 4.22x | 23.7% | PASS |
| `H_observe_throughput_per_sec` *(observe-only)* | 118.153/s | 730.502/s | - | - | 6.18x | - | PASS |
| `H_real_agent_cycle_ms` *(observe->decide->act)* | 4.151 ms | 0.897 ms | 1.662 ms | 2.875 ms | 4.63x | - | PASS |

### Sustained 600s Diagnostic & Reliability Summary
- **Streamed FPS (60 Hz VSync ceiling):** `42.92 -> 58.29 FPS` (`35,099` frames, `1.36x`).
- **Real Agent Cycles (`observe(delta_patch) -> decide -> act([hud_clear])`):** `959 -> 3,988` (dedicated child process eliminating client GIL bias).
- **Dropped Frames:** `1,011 -> 1`.
- **Errors:** **`0`** (vs `274,103`).
- **Peak Audio Queue Depth:** **`512`** (bounded cap).
- **WinMM Hardware Reset (`warmup(3)`):** cold wake `12.52 ms`; 10-cycle warm `[9.74, 10.07, 10.15, 9.20, 10.19, 9.92, 10.20, 9.57, 9.51, 9.93] ms`.
- **Loop Lag p50 (idle sub-200 µs probe):** `0.119 ms -> 0.136 ms` (stall elimination is measured at tail `p99`: `4.239 -> 1.004 ms`, **`4.22x`**).

### Verify Locally
```bash
python scripts/verify_perf_gate.py --version 3.2.5
python scripts/verify_perf_gate.py --version 3.2.5 --live-runner-check --binary <path-to-machdive.exe>
```

## 2. Historical & Single-Version Suites
- `v3.2.4` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_4_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_4_BENCHMARK_REPORT.md)
- `v3.2.2` vs `v3.2.1` (600s): [`benchmarks/results/V3_2_2_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_2_BENCHMARK_REPORT.md)
- Single-version diagnostic suite (`N = 5` trials): [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)
