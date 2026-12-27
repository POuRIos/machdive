# MachDive v3.2.5 vs v3.2.1 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `c5dfb00a38011086d70f4d8ebf0d8dccd8285e27a621da986925637e6f0db75a` (`48` runtime files)
- **Candidate Binary SHA-256:** `6ff964d29efaa236c4dcbdc12fc936ea8d7c71375333b6e2e8def580a8a34072`
- **Baseline Binary SHA-256:** `a9efce1bcb9c3920744fcb18aefc95e47c7698e9f3017d66ba63ccac642efe36`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on BOTH runs.

## Required Release-Gate Metrics (>= 4.0x Speedup)

| Metric | v3.2.1 p50 | v3.2.5 p50 | v3.2.5 p95 | v3.2.5 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.242 ms | 0.081 ms | 0.127 ms | 0.170 ms | 27.71x | 3.6% | PASS |
| `B_tool_dispatch_start_ms` | 3.499 ms | 0.044 ms | 0.072 ms | 0.078 ms | 79.89x | 1.2% | PASS |
| `C_tool_round_trip_ms` | 3.350 ms | 0.524 ms | 0.677 ms | 0.718 ms | 6.40x | 15.6% | PASS |
| `D_observe_to_decision_ms` | 22.672 ms | 4.011 ms | 4.815 ms | 5.106 ms | 5.65x | 17.7% | PASS |
| `E_e2e_request_to_action_ms` | 18.663 ms | 4.210 ms | 5.296 ms | 5.476 ms | 4.43x | 22.6% | PASS |
| `F_barge_in_stop_ms` | 3.740 ms | 0.025 ms | 0.042 ms | 0.060 ms | 147.82x | 0.7% | PASS |
| `G_stream_encode_ms` | 11.304 ms | 2.251 ms | 3.701 ms | 4.745 ms | 5.02x | 19.9% | PASS |
| `G_frame_age_ms` | 17.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 5.67x | 17.6% | PASS |
| `H_loop_lag_p99_ms` (tail) | 4.239 ms | 0.136 ms | 0.561 ms | 1.004 ms | 4.22x | 23.7% | PASS |
| `H_observe_throughput_per_sec` (observe-only) | 118.153/s | 730.502/s | - | - | 6.18x | - | PASS |
| `H_real_agent_cycle_ms` (observe->decide->act) | 4.151 ms | 0.897 ms | 1.662 ms | 2.875 ms | 4.63x | - | PASS |

> Note: `A_ttfa_bridge_ms` measures **local bridge event-to-audio queue latency only** (excludes external LLM inference and network TTFA). `H_observe_throughput_per_sec` (4-worker observe-only) is strictly separated from `H_real_agent_cycle_ms` (closed-loop observe->decide->act).

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.1 `42.92` -> v3.2.5 `58.29` (`1.36x`)
- **Real Agent Cycles (observe->decide->act):** v3.2.1 `959` -> v3.2.5 `3988`
- **Loop Lag p50 (idle sub-200us probe):** v3.2.1 `0.119 ms` -> v3.2.5 `0.136 ms` (`0.87x`)
- **Dropped Frames:** v3.2.1 `1011` -> v3.2.5 `1`
- **Errors:** v3.2.1 `274103` -> v3.2.5 `0`
- **Peak Audio Queue Depth:** v3.2.1 `32372` -> v3.2.5 `512`
- **WinMM Cold Wake Reset (ms):** v3.2.5 `12.5203`
- **WinMM Warm Hardware Reset (ms):** v3.2.5 `[9.739, 10.0738, 10.1497, 9.196, 10.1878, 9.915, 10.1985, 9.5673, 9.506, 9.9335]`
- **RSS Memory (before -> after):** v3.2.1 `312.4 -> 532.0 MB` | v3.2.5 `172.7 -> 543.3 MB`
- **CPU (single-core equiv):** v3.2.1 `139.7%` -> v3.2.5 `117.2%`
