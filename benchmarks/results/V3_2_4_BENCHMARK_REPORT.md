# MachDive v3.2.4 vs v3.2.1 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `6691b21c3ea05a0ad478c6ca085238dcdf7f16e91a803abd9b26fd0b47a98498` (`47` runtime files)
- **Candidate Binary SHA-256:** `66889bec2acd255e15663454f68fb2c10f2742db3e42c10e1445fa8a32146279`
- **Baseline Binary SHA-256:** `a9efce1bcb9c3920744fcb18aefc95e47c7698e9f3017d66ba63ccac642efe36`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on BOTH runs.

## Required Release-Gate Metrics (>= 4.0x Speedup)

| Metric | v3.2.1 p50 | v3.2.4 p50 | v3.2.4 p95 | v3.2.4 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.471 ms | 0.088 ms | 0.142 ms | 0.186 ms | 28.11x | 3.6% | PASS |
| `B_tool_dispatch_start_ms` | 3.539 ms | 0.041 ms | 0.074 ms | 0.109 ms | 87.39x | 1.1% | PASS |
| `C_tool_round_trip_ms` | 3.672 ms | 0.470 ms | 0.625 ms | 0.694 ms | 7.81x | 12.8% | PASS |
| `D_observe_to_decision_ms` | 21.080 ms | 3.966 ms | 4.543 ms | 4.794 ms | 5.32x | 18.8% | PASS |
| `E_e2e_request_to_action_ms` | 20.079 ms | 4.345 ms | 5.202 ms | 5.503 ms | 4.62x | 21.6% | PASS |
| `F_barge_in_stop_ms` | 3.829 ms | 0.031 ms | 0.051 ms | 0.113 ms | 125.14x | 0.8% | PASS |
| `G_stream_encode_ms` | 11.562 ms | 2.241 ms | 3.619 ms | 4.737 ms | 5.16x | 19.4% | PASS |
| `G_frame_age_ms` | 18.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 6.00x | 16.7% | PASS |
| `H_loop_lag_p99_ms` (tail) | 5.020 ms | 0.140 ms | 0.599 ms | 1.020 ms | 4.92x | 20.3% | PASS |
| `H_agent_cycles_per_sec` | 120.191/s | 721.833/s | - | - | 6.01x | - | PASS |

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.1 `42.97` -> v3.2.4 `58.46` (`1.36x`)
- **Loop Lag p50 (idle sub-200us probe):** v3.2.1 `0.125 ms` -> v3.2.4 `0.140 ms` (`0.89x`)
- **Dropped Frames:** v3.2.1 `1187` -> v3.2.4 `4`
- **Errors:** v3.2.1 `254566` -> v3.2.4 `0`
- **Peak Audio Queue Depth:** v3.2.1 `31993` -> v3.2.4 `512`
- **WinMM Hardware Reset (ms):** v3.2.4 `[148.8343, 4.75, 10.4986, 10.2071, 9.0481]`
- **RSS Memory (before -> after):** v3.2.1 `34.2 -> 532.5 MB` | v3.2.4 `243.8 -> 542.4 MB`
- **CPU (single-core equiv):** v3.2.1 `153.1%` -> v3.2.4 `121.2%`
