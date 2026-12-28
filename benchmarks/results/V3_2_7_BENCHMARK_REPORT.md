# MachDive v3.2.7 vs v3.2.6 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples/run:** `35` | **Independent runs:** `3 x 200s = 600s` aggregate per side
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `8a95f0e75cc07668f71aee9fd5c03a2fd1b06ff6f975cd933155bf72fb58e5cd` (`48` runtime files)
- **Candidate Binary SHA-256:** `efdd8a1e90d0ba81677b37ac9ad1ca5054d4ae9821b2d49ae2829fe30fbc74e0`
- **Baseline Binary SHA-256:** `8f4e485bec020d4e83f6c7455f1fc9c6c25aeb59ade187a6699c72886662cd10`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on ALL runs.

## Release-Gate Metrics (Variance-Derived Regression vs v3.2.6 + Absolute p99/Ceiling/Error/Memory Budgets)

| Metric | v3.2.6 med (sd) | v3.2.7 med [min..max] | v3.2.7 p99 | Allowed Max | p99 Budget | Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` *(local bridge only)* | 0.077 (0.007) ms | 0.076 [0.072..0.084] ms | 0.147 ms | <= 0.327 ms | <= 5.0 ms | PASS |
| `B_tool_dispatch_start_ms` | 0.036 (0.005) ms | 0.041 [0.036..0.042] ms | 0.099 ms | <= 0.286 ms | <= 5.0 ms | PASS |
| `C_tool_round_trip_ms` | 0.553 (0.014) ms | 0.544 [0.533..0.565] ms | 0.727 ms | <= 0.803 ms | <= 50.0 ms | PASS |
| `D_observe_to_decision_ms` | 4.234 (0.144) ms | 4.164 [4.001..4.240] ms | 5.507 ms | <= 5.081 ms | <= 120.0 ms | PASS |
| `E_e2e_request_to_action_ms` | 4.950 (0.260) ms | 4.166 [4.070..4.591] ms | 5.340 ms | <= 5.939 ms | <= 150.0 ms | PASS |
| `F_barge_in_stop_ms` | 0.026 (0.004) ms | 0.025 [0.024..0.027] ms | 0.076 ms | <= 0.276 ms | <= 15.0 ms | PASS |
| `G_stream_encode_ms` | 2.106 (0.005) ms | 2.152 [2.140..2.201] ms | 4.337 ms | <= 2.527 ms | <= 30.0 ms | PASS |
| `G_frame_age_ms` | 3.000 (0.000) ms | 3.000 [3.000..3.000] ms | 21.000 ms | <= 3.600 ms | <= 80.0 ms | PASS |
| `H_loop_lag_p99_ms` (tail) | 1.363 ms | 0.171 (p95 0.739) ms | 1.320 ms | - | <= 25.0 ms | PASS |
| `H_observe_throughput_per_sec` (observe-only) | 684.948/s | 691.749/s | - | >= 0.80x | - | PASS |
| `H_real_agent_cycle_ms` (observe->decide->act) | 3.550 (0.019) ms | 1.228 [1.191..1.836] ms | 3.708 ms | <= min(4.259, 1.600) ms | <= 25.0 ms | PASS |

> Regression bound per metric: `median(v3.2.6) + max(3 * stdev, 0.20 * median, 0.25 ms)`. `H_real_agent_cycle_ms` additionally enforces an absolute `p50 <= 1.60 ms` and `p99 <= 25.0 ms` ceiling.

> Note: `A_ttfa_bridge_ms` measures **local bridge event-to-audio queue latency only** (excludes external LLM inference and network TTFA). `H_observe_throughput_per_sec` (4-worker observe-only) is strictly separated from `H_real_agent_cycle_ms` (closed-loop observe->decide->act).

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.6 `58.28` -> v3.2.7 `58.28` (`1.00x`)
- **Real Agent Cycles (observe->decide->act):** v3.2.6 `3989` -> v3.2.7 `3990`
- **Loop Lag p50 (idle sub-200us probe):** v3.2.6 `0.173 ms` -> v3.2.7 `0.171 ms` (`1.01x`)
- **Dropped Frames:** v3.2.6 `1` -> v3.2.7 `1`
- **Errors:** v3.2.6 `0` -> v3.2.7 `0`
- **Peak Audio Queue Depth:** v3.2.6 `512` -> v3.2.7 `512`
- **WinMM Cold Wake Reset (ms):** v3.2.7 `2.3894`
- **WinMM Warm Hardware Reset (ms):** v3.2.7 `[10.0915, 15.7048, 4.9824, 10.5335, 8.9125, 11.2377, 8.847, 11.1286, 8.3987, 11.0162]`
- **RSS Memory (before -> after, peak):** v3.2.6 `191.9 -> 547.1 MB (peak 551.5 MB)` | v3.2.7 `192.7 -> 549.3 MB (peak 559.4 MB)`
- **CPU (single-core equiv):** v3.2.6 `134.3%` -> v3.2.7 `135.5%`
