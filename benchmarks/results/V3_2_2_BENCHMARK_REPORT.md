# MachDive v3.2.2 vs v3.2.1 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, and schema validation enabled on BOTH runs.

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
| `H_loop_lag_ms` | 0.140 ms | 0.159 ms | 0.578 ms | 0.946 ms | 0.88x | 113.6% | FAIL |

## Sustained Load Summary
- **Streamed FPS:** v3.2.1 `39.55` -> v3.2.2 `45.23` (`1.14x`)
- **Agent Cycles/sec:** v3.2.1 `120.194` -> v3.2.2 `728.759` (`6.06x`, `PASS`)
- **Dropped Frames:** v3.2.1 `177` -> v3.2.2 `5`
- **Errors:** v3.2.1 `269773` -> v3.2.2 `0`
- **Loop Lag (p50/p95/p99):** v3.2.1 `0.140/2.057/4.016 ms` -> v3.2.2 `0.159/0.578/0.946 ms` (p99 `4.25x`)
- **Peak Audio Queue Depth:** v3.2.1 `32407` -> v3.2.2 `512`
- **WinMM Hardware Reset (ms):** v3.2.2 `[3.6126, 8.5242, 10.3314, 9.468, 10.0327]`
- **RSS Memory (before -> after):** v3.2.1 `138.2 -> 532.2 MB` | v3.2.2 `235.9 -> 542.8 MB`
- **CPU (single-core equiv):** v3.2.1 `138.9%` -> v3.2.2 `125.4%`
