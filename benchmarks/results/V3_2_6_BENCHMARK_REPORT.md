# MachDive v3.2.6 vs v3.2.5 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `98d11996b89c0985548dff669e44adec55fff1c63c6a44cea056c8e036bfa49e` (`48` runtime files)
- **Candidate Binary SHA-256:** `566015b1643a6d146471c79565dafe82e2bef1d3fb92706059ef14f712dd6db7`
- **Baseline Binary SHA-256:** `dfd8865af03706af3c4421a5b2f4ddca01478c899f5b208922623ebd00c4d5c7`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on BOTH runs.

## Release-Gate Metrics (Regression vs v3.2.5 + Absolute p99/Error/Memory Budgets)

| Metric | v3.2.5 p50 | v3.2.6 p50 | v3.2.6 p95 | v3.2.6 p99 | p99 Budget | % of v3.2.5 | Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 0.086 ms | 0.071 ms | 0.160 ms | 0.244 ms | <= 5.0 ms | 82.7% | PASS |
| `B_tool_dispatch_start_ms` | 0.042 ms | 0.041 ms | 0.062 ms | 0.078 ms | <= 5.0 ms | 96.9% | PASS |
| `C_tool_round_trip_ms` | 0.600 ms | 0.523 ms | 0.668 ms | 0.732 ms | <= 50.0 ms | 87.2% | PASS |
| `D_observe_to_decision_ms` | 4.255 ms | 4.416 ms | 5.140 ms | 5.882 ms | <= 120.0 ms | 103.8% | PASS |
| `E_e2e_request_to_action_ms` | 4.290 ms | 5.031 ms | 5.934 ms | 6.874 ms | <= 150.0 ms | 117.2% | PASS |
| `F_barge_in_stop_ms` | 0.025 ms | 0.033 ms | 0.073 ms | 0.086 ms | <= 15.0 ms | 130.3% | PASS |
| `G_stream_encode_ms` | 2.481 ms | 2.403 ms | 4.013 ms | 5.197 ms | <= 30.0 ms | 96.9% | PASS |
| `G_frame_age_ms` | 3.000 ms | 3.000 ms | 21.000 ms | 22.000 ms | <= 80.0 ms | 100.0% | PASS |
| `H_loop_lag_p99_ms` (tail) | 1.032 ms | 0.138 ms | 0.592 ms | 1.052 ms | <= 25.0 ms | 102.0% | PASS |
| `H_observe_throughput_per_sec` (observe-only) | 723.486/s | 716.413/s | - | - | >= 0.80x | 99.0% | PASS |
| `H_real_agent_cycle_ms` (observe->decide->act) | 0.895 ms | 2.264 ms | 4.334 ms | 5.878 ms | <= 150.0 ms | - | PASS |

> Note: Historical `4.19x–151.24x vs v3.2.1` speedups are archived in `V3_2_5_BENCHMARK_REPORT.md` as reported data; starting in `v3.2.6`, the release gate checks regression vs the previous release plus absolute p99/error/memory budgets.

> Note: `A_ttfa_bridge_ms` measures **local bridge event-to-audio queue latency only** (excludes external LLM inference and network TTFA). `H_observe_throughput_per_sec` (4-worker observe-only) is strictly separated from `H_real_agent_cycle_ms` (closed-loop observe->decide->act).

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.5 `58.20` -> v3.2.6 `58.22` (`1.00x`)
- **Real Agent Cycles (observe->decide->act):** v3.2.5 `3989` -> v3.2.6 `3988`
- **Loop Lag p50 (idle sub-200us probe):** v3.2.5 `0.141 ms` -> v3.2.6 `0.138 ms` (`1.03x`)
- **Dropped Frames:** v3.2.5 `4` -> v3.2.6 `0`
- **Errors:** v3.2.5 `0` -> v3.2.6 `0`
- **Peak Audio Queue Depth:** v3.2.5 `512` -> v3.2.6 `512`
- **WinMM Cold Wake Reset (ms):** v3.2.6 `12.627`
- **WinMM Warm Hardware Reset (ms):** v3.2.6 `[10.4096, 9.8712, 9.8302, 9.2458, 10.0321, 9.959, 9.5562, 9.9977, 9.7518, 10.1535]`
- **RSS Memory (before -> after, peak):** v3.2.5 `181.9 -> 544.4 MB (peak 547.3 MB)` | v3.2.6 `173.1 -> 549.0 MB (peak 553.7 MB)`
- **CPU (single-core equiv):** v3.2.5 `122.4%` -> v3.2.6 `128.8%`
