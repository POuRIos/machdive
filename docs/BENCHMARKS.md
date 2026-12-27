# MachDive v3.2.3 ("Sentinel Velocity") Benchmarks

Self-measured, device-agnostic benchmark suites. All measurements are **not** independent third-party audits.

## 1. Paired A/B Release-Gate Harness (`benchmarks/bench_v322_gate.py`)

Compares untouched `v3.2.1` against `v3.2.2` on the **exact same host, OS, resolution, backend, workload, and security configuration**, with ALL RBAC, ingress privacy redaction, hardware hooks, host/origin guard, and strict schema validation enabled on BOTH runs.

- **Manifest:** `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`
- **Methodology:** `warmup = 5`, `samples = 35` per latency scenario, `sustained_load_seconds = 600` (10 minutes) running concurrent WebSocket video, voice bridge (audio + transcripts + ~11 Hz live tools), 4 foveal agent workers, a 4 ms `call_soon_threadsafe` event-loop lag probe, RSS memory, and CPU tracking.
- **Native capture** is benchmarked before starting the daemon so memory budgets do not contend.
- **Raw JSON:** [`benchmarks/results/v3.2.2-release-gate-benchmark.json`](../benchmarks/results/v3.2.2-release-gate-benchmark.json)
- **Report:** [`benchmarks/results/V3_2_2_BENCHMARK_REPORT.md`](../benchmarks/results/V3_2_2_BENCHMARK_REPORT.md)

| Metric | v3.2.1 p50 | v3.2.2 p50 | v3.2.2 p95 | v3.2.2 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.388 ms | 0.093 ms | 0.150 ms | 0.160 ms | 25.54x | 3.9% | PASS |
| `B_tool_dispatch_start_ms` | 3.162 ms | 0.048 ms | 0.097 ms | 0.138 ms | 66.15x | 1.5% | PASS |
| `C_tool_round_trip_ms` | 3.518 ms | 0.493 ms | 0.622 ms | 0.666 ms | 7.13x | 14.0% | PASS |
| `D_observe_to_decision_ms` | 19.484 ms | 3.763 ms | 4.548 ms | 5.591 ms | 5.18x | 19.3% | PASS |
| `E_e2e_request_to_action_ms` | 17.872 ms | 3.724 ms | 4.626 ms | 4.807 ms | 4.80x | 20.8% | PASS |
| `F_barge_in_stop_ms` | 3.781 ms | 0.027 ms | 0.055 ms | 0.075 ms | 141.10x | 0.7% | PASS |
| `G_stream_encode_ms` | 10.336 ms | 1.910 ms | 2.908 ms | 3.351 ms | 5.41x | 18.5% | PASS |
| `G_frame_age_ms` | 14.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 4.67x | 21.4% | PASS |
| `H_agent_cycles_per_sec` (`600s`) | 120.194/s | 728.759/s | — | — | 6.06x | — | PASS |
| `H_loop_lag_ms` (`600s`) | 0.140 ms (p99: 4.016) | 0.159 ms | 0.578 ms | 0.946 ms | 0.88x (p50) | 23.6% (p99) | 4.25x (p99) |

### Sustained 600s Resource & Reliability Summary
- **Streamed FPS:** `39.55 -> 45.23 FPS` (`1.14x`) — physically bounded by the 60 Hz display/WGC VSync ceiling.
- **Dropped Frames:** `177 -> 5` (`35.4x` fewer drops over 10 minutes).
- **Errors:** `269,773 -> 0` (`437,269` completed agent cycles on `v3.2.2` with zero errors).
- **Peak Audio Queue Depth:** `32,407 -> 512` (bounded queue vs `v3.2.1` unbounded growth).
- **WinMM Hardware Reset (`waveOutReset`):** `[3.6126, 8.5242, 10.3314, 9.468, 10.0327] ms`.
- **RSS Memory (before -> after):** `v3.2.1: 138.2 -> 532.2 MB` | `v3.2.2: 235.9 -> 542.8 MB` (bounded ~512 MB ring budget, zero leak).
- **CPU (single-core equiv):** `138.9% -> 125.4%`.

### Honest Notes on Physical Ceilings & Idle Medians
- `H_loop_lag_ms` median (`p50`) is ~`0.14–0.16 ms` on both versions because idle probe ticks between 15 ms voice events are already sub-200 µs; blocking-stall elimination appears at tail latency (`p95`: `2.057 -> 0.578 ms`, `p99`: `4.016 -> 0.946 ms` = `4.25x`).
- `streamed_fps` is physically capped by the 60 Hz display/WGC VSync cadence (`avg_capture_ms p50 = 16.05 ms` on `v3.2.1`, `16.31 ms` on `v3.2.2`).

Run locally:
```bash
python benchmarks/bench_v322_gate.py --baseline <path-to-v3.2.1-bin> --candidate <path-to-v3.2.2-bin> --warmup 5 --samples 35 --sustained-seconds 600
```

## 2. Single-Version Diagnostic Suite (`benchmarks/bench_suite.py`)

Multi-run diagnostic suite (`N = 5` trials with mean, stdev, min, max, p50, p95, p99) separating:
- Native frame capture latency (`wgc_gpu_60fps`)
- Processing latency (ingress privacy redaction + 16x16 tile diff)
- RAM-cached observation read latency (vs fresh on-demand CPU JPEG encode)
- Cold idle-to-active wake latency and active vs idle ring-buffer RAM
- Live binary WebSocket video throughput (**single 2.5 s sample**, distinct from the `N = 5` multi-run trials), `frame_age_ms`, and `dropped_frames`
- Multi-trial E2E live GUI task latency and measured success rate

Raw results: [`benchmarks/results/windows-live-benchmark.json`](../benchmarks/results/windows-live-benchmark.json)
Report: [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)

Run locally:
```bash
python benchmarks/bench_suite.py
```
