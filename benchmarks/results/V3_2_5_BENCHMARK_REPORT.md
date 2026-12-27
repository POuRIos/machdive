# MachDive v3.2.5 vs v3.2.1 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `9c6901601bc238d13fc55a91d11826d7565c5b8be33630e2ac463659cc0a28d0` (`48` runtime files)
- **Candidate Binary SHA-256:** `6c15de2c1a020f89cea9dec92539da3066d159a67b6536b7747a97177c472b66`
- **Baseline Binary SHA-256:** `a9efce1bcb9c3920744fcb18aefc95e47c7698e9f3017d66ba63ccac642efe36`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on BOTH runs.

## Required Release-Gate Metrics (>= 4.0x Speedup)

| Metric | v3.2.1 p50 | v3.2.5 p50 | v3.2.5 p95 | v3.2.5 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.294 ms | 0.089 ms | 0.149 ms | 0.217 ms | 25.69x | 3.9% | PASS |
| `B_tool_dispatch_start_ms` | 3.415 ms | 0.042 ms | 0.076 ms | 0.077 ms | 81.13x | 1.2% | PASS |
| `C_tool_round_trip_ms` | 3.421 ms | 0.496 ms | 0.581 ms | 0.800 ms | 6.90x | 14.5% | PASS |
| `D_observe_to_decision_ms` | 19.960 ms | 4.030 ms | 4.799 ms | 5.242 ms | 4.95x | 20.2% | PASS |
| `E_e2e_request_to_action_ms` | 19.696 ms | 3.762 ms | 4.587 ms | 4.768 ms | 5.24x | 19.1% | PASS |
| `F_barge_in_stop_ms` | 3.781 ms | 0.025 ms | 0.055 ms | 0.079 ms | 151.24x | 0.7% | PASS |
| `G_stream_encode_ms` | 11.184 ms | 2.236 ms | 3.625 ms | 4.597 ms | 5.00x | 20.0% | PASS |
| `G_frame_age_ms` | 17.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 5.67x | 17.6% | PASS |
| `H_loop_lag_p99_ms` (tail) | 4.247 ms | 0.140 ms | 0.575 ms | 1.013 ms | 4.19x | 23.9% | PASS |
| `H_observe_throughput_per_sec` (observe-only) | 118.217/s | 728.129/s | - | - | 6.16x | - | PASS |
| `H_real_agent_cycle_ms` (observe->decide->act) | 4.166 ms | 0.913 ms | 1.599 ms | 2.742 ms | 4.56x | - | PASS |

> Note: `A_ttfa_bridge_ms` measures **local bridge event-to-audio queue latency only** (excludes external LLM inference and network TTFA). `H_observe_throughput_per_sec` (4-worker observe-only) is strictly separated from `H_real_agent_cycle_ms` (closed-loop observe->decide->act).

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.1 `42.59` -> v3.2.5 `58.21` (`1.37x`)
- **Real Agent Cycles (observe->decide->act):** v3.2.1 `905` -> v3.2.5 `3988`
- **Loop Lag p50 (idle sub-200us probe):** v3.2.1 `0.113 ms` -> v3.2.5 `0.140 ms` (`0.81x`)
- **Dropped Frames:** v3.2.1 `877` -> v3.2.5 `7`
- **Errors:** v3.2.1 `267957` -> v3.2.5 `0`
- **Peak Audio Queue Depth:** v3.2.1 `32347` -> v3.2.5 `512`
- **WinMM Cold Wake Reset (ms):** v3.2.5 `5.3565`
- **WinMM Warm Hardware Reset (ms):** v3.2.5 `[9.7048, 9.6235, 9.972, 10.0467, 10.1142, 9.0658, 10.0159, 10.0891, 9.9544, 9.4883]`
- **RSS Memory (before -> after):** v3.2.1 `34.2 -> 532.3 MB` | v3.2.5 `181.0 -> 543.1 MB`
- **CPU (single-core equiv):** v3.2.1 `137.8%` -> v3.2.5 `118.1%`
