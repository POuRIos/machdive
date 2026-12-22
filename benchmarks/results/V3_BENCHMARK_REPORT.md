# MachDive v3.0.0 ("Sentinel") Multi-Run Benchmark Report

All metrics below were collected by `python benchmarks/bench_suite.py` (`N = 5` trials per multi-run suite; raw JSON: [`windows-live-benchmark.json`](windows-live-benchmark.json)). No host device names, hardware models, OS build numbers, or local user paths are recorded.

## Pipeline Parameters
- **Resolution:** `1920x1080`
- **Capture Backend:** `wgc_gpu_60fps` (Windows.Graphics.Capture)
- **Ring Buffer:** `60` frames max (`245.21 MB` active full ring; `0.0 MB` parked idle)
- **Hardware Hooks Active:** `true` (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`)
- **JPEG Settings:** cache `q=78`, stream `0.5x q=68`, foveal overview `0.55x`

## 1. Native Capture & Processing (`5 x 60` frames)

| Metric | n | Mean | Stdev | Min | Max | p50 | p95 | p99 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Capture (`wgc_gpu_60fps`) | 5 | `16.28 ms` | `0.05 ms` | `16.20 ms` | `16.33 ms` | `16.29 ms` | `16.33 ms` | `16.33 ms` |
| 16x16 Tile Diff | 5 | `0.21 ms` | `0.004 ms` | `0.20 ms` | `0.21 ms` | `0.21 ms` | `0.21 ms` | `0.21 ms` |
| Processing (Redaction + Diff) | 5 | `0.25 ms` | `0.002 ms` | `0.24 ms` | `0.25 ms` | `0.25 ms` | `0.25 ms` | `0.25 ms` |

*Note:* Native capture rate (`~60 FPS`) reflects the capture loop only, **not** end-to-end WebSocket or CPU JPEG encoding throughput.

## 2. Lazy / Idle Wake Lifecycle (`5` cycles)

| Metric | n | Mean | Stdev | Min | Max | p50 | p95 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Cold Wake (wall MCP round-trip) | 5 | `235.49 ms` | `19.37 ms` | `218.03 ms` | `268.09 ms` | `229.60 ms` | `268.09 ms` |
| Cold Wake (backend init + frame #1) | 5 | `232.68 ms` | `19.44 ms` | `215.30 ms` | `265.42 ms` | `226.85 ms` | `265.42 ms` |
| Idle Ring Memory (zeroized) | 5 | `0.00 MB` | `0.00 MB` | `0.00 MB` | `0.00 MB` | `0.00 MB` | `0.00 MB` |
| Active Ring Memory (first frame) | 5 | `7.91 MB` | `0.00 MB` | `7.91 MB` | `7.91 MB` | `7.91 MB` | `7.91 MB` |

## 3. Observation Latency Breakdown (Cached vs Fresh Encode)

| Mode | n | Mean | Stdev | Min | Max | p50 | p95 | Avg Payload |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `telemetry_only` (warm IPC) | 30 | `2.36 ms` | `0.69 ms` | `1.79 ms` | `5.10 ms` | `2.14 ms` | `4.00 ms` | `0 B` |
| `delta_patch` (default `q=78`) | 30 | `5.98 ms` | `3.69 ms` | `2.16 ms` | `19.20 ms` | `5.04 ms` | `17.77 ms` | `8,915 B` |
| `delta_patch` (fresh `q=82`) | 10 | `4.99 ms` | `0.42 ms` | `4.43 ms` | `5.62 ms` | `5.09 ms` | `5.62 ms` | `8,915 B` |
| `foveal` (default `q=78`, `5/30` hits) | 30 | `34.27 ms` | `14.60 ms` | `2.89 ms` | `57.62 ms` | `38.85 ms` | `48.75 ms` | `105,879 B` |
| `foveal` (fresh `q=82`) | 10 | `38.67 ms` | `2.46 ms` | `34.89 ms` | `43.01 ms` | `37.87 ms` | `43.01 ms` | `105,879 B` |
| `full` (`1.0x`, `q=85` fresh JPEG) | 5 | `98.11 ms` | `4.68 ms` | `94.13 ms` | `105.37 ms` | `96.15 ms` | `105.37 ms` | `338,478 B` |

## 4. Live Binary WebSocket Video (`/ws/live?frames=1`)
- **Duration:** `2.50 s`
- **Binary JPEG Frames Delivered:** `77` (`30.76 FPS` streamed, `82,516 B` mean)
- **Telemetry Messages Delivered:** `118`
- **Frame Age:** `48.12 ms` mean (`p50 50.0 ms`, `p95 65.0 ms`, `min 6.0 ms`, `max 72.0 ms`)
- **Stream Encode Time:** `27.17 ms` mean (`stdev 2.43 ms`)
- **Dropped Frames:** `24` (expected under 60 FPS capture with ~27 ms CPU JPEG encode)

## 5. Multi-Trial End-to-End GUI Task (`5` trials)
Workflow per trial: spawn Notepad -> single-shot `window_appear` reflex bound to `process_name="notepad.exe"` -> focus -> paste unique text -> record & `ffprobe`-verify H.264 clip (`960x540`, `h264_nvenc`) -> clean close via out-of-band Admin role.

| Metric | Successes | Mean | Stdev | Min | Max | p50 | p95 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Total E2E Task | **5/5 (`100.0%`)** | `1,221.78 ms` | `841.44 ms` | `826.27 ms` | `2,726.60 ms` | `846.15 ms` | `2,726.60 ms` |
| Reflex Wait | 5/5 | `192.61 ms` | `21.64 ms` | `175.80 ms` | `230.43 ms` | `185.94 ms` | `230.43 ms` |
| Reflex Reaction | 5/5 | `119.86 ms` | `27.77 ms` | `94.94 ms` | `165.04 ms` | `110.28 ms` | `165.04 ms` |
| Clip Encode (`h264_nvenc`, `960x540`) | 5/5 | `381.88 ms` | `12.17 ms` | `365.11 ms` | `394.99 ms` | `380.01 ms` | `394.99 ms` |
