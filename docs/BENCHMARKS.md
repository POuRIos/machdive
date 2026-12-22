# MachDive v3.1.0 Benchmarks

Self-measured, device-agnostic multi-run benchmark suite (`N = 5` trials with mean, stdev, min, max, p50, p95, p99).
All measurements are **not** independent third-party audits and separate:
- Native frame capture latency (`wgc_gpu_60fps`)
- Processing latency (ingress privacy redaction + 16x16 tile diff)
- RAM-cached observation read latency (vs fresh on-demand CPU JPEG encode)
- Cold idle-to-active wake latency and active vs idle ring-buffer RAM
- Live binary WebSocket video throughput (**single 2.5 s sample**, distinct from the `N = 5` multi-run trials), `frame_age_ms`, and `dropped_frames`
- Multi-trial E2E live GUI task latency and measured success rate

Raw results: [`benchmarks/results/windows-live-benchmark.json`](../benchmarks/results/windows-live-benchmark.json)
Report: [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)

Run locally:
```bash
python benchmarks/bench_suite.py
```
