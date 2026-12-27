# MachDive v3.2.4 vs v3.2.1 Paired A/B Benchmark Report

- **OS / Arch / CPUs:** `windows` / `AMD64` / `8` logical CPUs
- **Python:** `3.13.7` | **Warm-up:** `5` | **Samples:** `35` | **Sustained run:** `600s`
- **Resolution:** `1920x1080` | **Backend:** `wgc_gpu_60fps`
- **Code Tree SHA-256:** `edb0b251827595f23236772293b076b85a1cc83faf0836f56becc487a60792c4` (`47` runtime files)
- **Candidate Binary SHA-256:** `1667fcb1e69f3ebb8a48a5bcbafee5664abed377f8780d1070b992413f344d83`
- **Baseline Binary SHA-256:** `a9efce1bcb9c3920744fcb18aefc95e47c7698e9f3017d66ba63ccac642efe36`
- **Security/Privacy:** All RBAC, ingress redaction, hardware hooks, host/origin guard, and schema validation enabled on BOTH runs.

## Required Release-Gate Metrics (>= 4.0x Speedup)

| Metric | v3.2.1 p50 | v3.2.4 p50 | v3.2.4 p95 | v3.2.4 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.338 ms | 0.077 ms | 0.127 ms | 0.156 ms | 30.40x | 3.3% | PASS |
| `B_tool_dispatch_start_ms` | 3.477 ms | 0.039 ms | 0.062 ms | 0.073 ms | 88.69x | 1.1% | PASS |
| `C_tool_round_trip_ms` | 3.552 ms | 0.478 ms | 0.555 ms | 0.599 ms | 7.42x | 13.5% | PASS |
| `D_observe_to_decision_ms` | 21.171 ms | 4.349 ms | 4.977 ms | 5.494 ms | 4.87x | 20.5% | PASS |
| `E_e2e_request_to_action_ms` | 19.395 ms | 4.780 ms | 11.766 ms | 24.641 ms | 4.06x | 24.6% | PASS |
| `F_barge_in_stop_ms` | 3.675 ms | 0.030 ms | 0.046 ms | 0.055 ms | 122.48x | 0.8% | PASS |
| `G_stream_encode_ms` | 14.376 ms | 2.299 ms | 3.700 ms | 4.780 ms | 6.25x | 16.0% | PASS |
| `G_frame_age_ms` | 20.000 ms | 3.000 ms | 20.000 ms | 21.000 ms | 6.67x | 15.0% | PASS |
| `H_loop_lag_p99_ms` (tail) | 10.578 ms | 0.138 ms | 0.578 ms | 0.953 ms | 11.10x | 9.0% | PASS |
| `H_agent_cycles_per_sec` | 120.184/s | 723.422/s | - | - | 6.02x | - | PASS |

## Diagnostic & Sustained Load Summary
- **Streamed FPS (60 Hz VSync ceiling):** v3.2.1 `43.95` -> v3.2.4 `58.41` (`1.33x`)
- **Loop Lag p50 (idle sub-200us probe):** v3.2.1 `0.131 ms` -> v3.2.4 `0.138 ms` (`0.94x`)
- **Dropped Frames:** v3.2.1 `2844` -> v3.2.4 `3`
- **Errors:** v3.2.1 `127043` -> v3.2.4 `0`
- **Peak Audio Queue Depth:** v3.2.1 `30187` -> v3.2.4 `512`
- **WinMM Hardware Reset (ms):** v3.2.4 `[383.3972, 15.0666, 10.7485, 9.3804, 9.8378]`
- **RSS Memory (before -> after):** v3.2.1 `138.8 -> 532.5 MB` | v3.2.4 `236.7 -> 542.8 MB`
- **CPU (single-core equiv):** v3.2.1 `273.8%` -> v3.2.4 `123.7%`
