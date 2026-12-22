# MachDive v3.0.0 Benchmarks

Reproducible, device-agnostic multi-run benchmark suite (`N = 5` trials with mean, stdev, min, max, p50, p95, p99).
All measurements separate:
- Native frame capture latency (`wgc_gpu_60fps`)
- Processing latency (ingress privacy redaction + 16x16 tile diff)
- RAM-cached observation read latency (vs fresh on-demand CPU JPEG encode)
- Cold idle-to-active wake latency and active vs idle ring-buffer RAM
- Live binary WebSocket video throughput, `frame_age_ms`, and `dropped_frames`
- Multi-trial E2E live GUI task latency and measured success rate

Raw results: [`benchmarks/results/windows-live-benchmark.json`](../benchmarks/results/windows-live-benchmark.json)
Report: [`benchmarks/results/V3_BENCHMARK_REPORT.md`](../benchmarks/results/V3_BENCHMARK_REPORT.md)

Run locally:
```bash
python benchmarks/bench_suite.py
```
