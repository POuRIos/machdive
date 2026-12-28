# MachDive v3.2.7 vs v3.2.6 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples/run:** `35` | **Independent runs:** `3 x 200s = 600s` aggregate per side
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `714083cbbe698f10222c71679137fc84972e2088282272bcb2bf9b4267c99523` (`48` runtime files)
- **Candidate Binary SHA-256:** `cd334fdfe2e93456e41bf1c6a4566feda4443d46f15fe793351f37036b12de66`
- **Baseline Binary SHA-256:** `81ce6b96a2170e6aa18c1ca664085e63393c05ae3132ea015c6b01124d7a5eb2`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on ALL runs.

## Release-Gate Metrics (Variance-Derived Regression vs v3.2.6 + Absolute p99/Ceiling/Error/Memory Budgets)

| Metric | v3.2.6 med (sd) | v3.2.7 med [min..max] | v3.2.7 p99 | Allowed Max | p99 Budget | Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` *(local bridge only)* | 0.081 (0.003) ms | 0.079 [0.073..0.084] ms | 0.195 ms | <= 0.331 ms | <= 5.0 ms | PASS |
| `B_tool_dispatch_start_ms` | 0.041 (0.003) ms | 0.041 [0.040..0.041] ms | 0.098 ms | <= 0.291 ms | <= 5.0 ms | PASS |
| `C_tool_round_trip_ms` | 0.532 (0.008) ms | 0.548 [0.548..0.584] ms | 0.733 ms | <= 0.782 ms | <= 50.0 ms | PASS |
| `D_observe_to_decision_ms` | 4.065 (0.115) ms | 4.267 [4.059..4.276] ms | 5.086 ms | <= 4.878 ms | <= 120.0 ms | PASS |
| `E_e2e_request_to_action_ms` | 5.043 (0.182) ms | 4.304 [4.086..4.461] ms | 5.738 ms | <= 6.051 ms | <= 150.0 ms | PASS |
| `F_barge_in_stop_ms` | 0.027 (0.003) ms | 0.029 [0.025..0.029] ms | 0.061 ms | <= 0.277 ms | <= 15.0 ms | PASS |
| `G_stream_encode_ms` | 2.094 (0.007) ms | 2.146 [2.119..2.177] ms | 4.391 ms | <= 2.513 ms | <= 30.0 ms | PASS |
| `G_frame_age_ms` | 3.000 (0.000) ms | 3.000 [3.000..3.000] ms | 21.000 ms | <= 3.600 ms | <= 80.0 ms | PASS |
| `H_loop_lag_p99_ms` (tail) | 1.329 ms | 0.170 (p95 0.734) ms | 1.297 ms | - | <= 25.0 ms | PASS |
| `H_observe_throughput_per_sec` (observe-only) | 688.711/s | 693.375/s | - | >= 0.80x | - | PASS |
| `H_real_agent_cycle_ms` (observe->decide->act) | 3.444 (0.007) ms | 1.188 [1.161..1.665] ms | 3.913 ms | <= min(4.133, 1.600) ms | <= 25.0 ms | PASS |

> Regression bound per metric: `median(v3.2.6) + max(3 * stdev, 0.20 * median, 0.25 ms)`. `H_real_agent_cycle_ms` additionally enforces an absolute `p50 <= 1.60 ms` and `p99 <= 25.0 ms` ceiling.

> Note: `A_ttfa_bridge_ms` measures **local bridge event-to-audio queue latency only** (excludes external LLM inference and network TTFA). `H_observe_throughput_per_sec` (4-worker observe-only) is strictly separated from `H_real_agent_cycle_ms` (closed-loop observe->decide->act).

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.6 `58.30` -> v3.2.7 `58.21` (`1.00x`)
- **Real Agent Cycles (observe->decide->act):** v3.2.6 `3990` -> v3.2.7 `3989`
- **Loop Lag p50 (idle sub-200us probe):** v3.2.6 `0.173 ms` -> v3.2.7 `0.170 ms` (`1.02x`)
- **Dropped Frames:** v3.2.6 `1` -> v3.2.7 `2`
- **Errors:** v3.2.6 `0` -> v3.2.7 `0`
- **Peak Audio Queue Depth:** v3.2.6 `512` -> v3.2.7 `512`
- **WinMM Cold Wake Reset (ms):** v3.2.7 `2.4358`
- **WinMM Warm Hardware Reset (ms):** v3.2.7 `[9.5514, 21.0858, 10.4776, 10.0076, 9.8738, 9.3354, 9.8937, 9.6303, 9.688, 9.3604]`
- **RSS Memory (before -> after, peak):** v3.2.6 `189.3 -> 543.2 MB (peak 548.5 MB)` | v3.2.7 `187.8 -> 545.3 MB (peak 558.1 MB)`
- **CPU (single-core equiv):** v3.2.6 `134.8%` -> v3.2.7 `133.3%`
