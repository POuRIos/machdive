# MachDive v3.2.4 vs v3.2.1 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `86e33a14b57182802d24000ee59f61b44423b4acedefd5592fcf5c00183be2b1` (`47` runtime files)
- **Candidate Binary SHA-256:** `9f03d233b9f1c53536c6684a38280b03a84708abc56777483152b0c36c66a885`
- **Baseline Binary SHA-256:** `a9efce1bcb9c3920744fcb18aefc95e47c7698e9f3017d66ba63ccac642efe36`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on BOTH runs.

## Required Release-Gate Metrics (>= 4.0x Speedup)

| Metric | v3.2.1 p50 | v3.2.4 p50 | v3.2.4 p95 | v3.2.4 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.347 ms | 0.071 ms | 0.116 ms | 0.148 ms | 33.05x | 3.0% | PASS |
| `B_tool_dispatch_start_ms` | 3.390 ms | 0.038 ms | 0.063 ms | 0.077 ms | 89.68x | 1.1% | PASS |
| `C_tool_round_trip_ms` | 3.641 ms | 0.493 ms | 0.577 ms | 0.651 ms | 7.38x | 13.6% | PASS |
| `D_observe_to_decision_ms` | 20.436 ms | 4.248 ms | 4.731 ms | 5.180 ms | 4.81x | 20.8% | PASS |
| `E_e2e_request_to_action_ms` | 18.203 ms | 4.141 ms | 4.860 ms | 5.567 ms | 4.40x | 22.8% | PASS |
| `F_barge_in_stop_ms` | 3.740 ms | 0.035 ms | 0.059 ms | 0.084 ms | 107.47x | 0.9% | PASS |
| `G_stream_encode_ms` | 11.424 ms | 2.503 ms | 4.621 ms | 7.019 ms | 4.56x | 21.9% | PASS |
| `G_frame_age_ms` | 18.000 ms | 3.000 ms | 21.000 ms | 22.000 ms | 6.00x | 16.7% | PASS |
| `H_loop_lag_p99_ms` (tail) | 5.282 ms | 0.140 ms | 0.723 ms | 1.239 ms | 4.26x | 23.4% | PASS |
| `H_agent_cycles_per_sec` | 120.191/s | 692.811/s | - | - | 5.76x | - | PASS |

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.1 `42.61` -> v3.2.4 `58.45` (`1.37x`)
- **Loop Lag p50 (idle sub-200us probe):** v3.2.1 `0.131 ms` -> v3.2.4 `0.140 ms` (`0.94x`)
- **Dropped Frames:** v3.2.1 `1201` -> v3.2.4 `18`
- **Errors:** v3.2.1 `257839` -> v3.2.4 `0`
- **Peak Audio Queue Depth:** v3.2.1 `31953` -> v3.2.4 `512`
- **WinMM Hardware Reset (ms):** v3.2.4 `[6.4131, 10.7578, 9.3314, 10.8086, 8.4054]`
- **RSS Memory (before -> after):** v3.2.1 `34.2 -> 532.3 MB` | v3.2.4 `267.9 -> 543.9 MB`
- **CPU (single-core equiv):** v3.2.1 `150.4%` -> v3.2.4 `126.5%`
