# MachDive Benchmarks

All measurements are produced reproducibly by [`benchmarks/bench_suite.py`](../benchmarks/bench_suite.py) and stored in [`benchmarks/results/windows-live-benchmark.json`](../benchmarks/results/windows-live-benchmark.json).

## Methodology
1. **Native 60-Frame Capture & Diff:** Runs `machdive bench --frames 60` and records per-frame capture time, 16x16 tile diff time, and foveal JPEG encode time.
2. **Warm Observation Latency:** Measures 20 iterations of `observe(mode="telemetry_only")` and `observe(mode="foveal")` against the running daemon, compared against 5 iterations of `agent-desktop screenshot --screen 0` and `PIL.ImageGrab.grab()`.
3. **Dispatch Overhead:** Measures 15 iterations of warm `status` and `windows` IPC calls vs 5 cold CLI invocations of `agent-desktop`.
4. **End-to-End Workflow:** Launches Notepad, waits for visual settle via `ReflexBus`, focuses, pastes multiline text, verifies visual change, exports an H.264 MP4 micro-clip from the RAM ring buffer (verified with `ffprobe`), and cleanly closes Notepad.

See [`benchmarks/results/BENCHMARK_REPORT.md`](../benchmarks/results/BENCHMARK_REPORT.md) for the latest run summary.
