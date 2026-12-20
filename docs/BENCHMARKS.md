# MachDive Benchmarks

Reproducible live Windows proof suite:
- Baseline (`v1.0.0`): [`benchmarks/results/v1.0.0-baseline.json`](../benchmarks/results/v1.0.0-baseline.json)
- Current (`v2.0.0`): [`benchmarks/results/windows-live-benchmark.json`](../benchmarks/results/windows-live-benchmark.json)
- Side-by-side proof table: [`benchmarks/results/V1_VS_V2_PROOF.md`](../benchmarks/results/V1_VS_V2_PROOF.md)

Run locally:
```bash
python benchmarks/bench_suite.py
python benchmarks/compare_v1_vs_v2.py
```
