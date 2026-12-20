"""Compares MachDive v1.0.0 baseline vs v2.0.0 HyperLive live benchmark results."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V1_PATH = ROOT / "benchmarks" / "results" / "v1.0.0-baseline.json"
V2_PATH = ROOT / "benchmarks" / "results" / "windows-live-benchmark.json"
OUT_MD = ROOT / "benchmarks" / "results" / "V1_VS_V2_PROOF.md"


def speedup_pct(v1: float, v2: float) -> tuple[float, float]:
    factor = v1 / max(0.001, v2)
    pct = (factor - 1.0) * 100.0
    return round(factor, 2), round(pct, 1)


def main() -> int:
    v1 = json.loads(V1_PATH.read_text(encoding="utf-8"))
    v2 = json.loads(V2_PATH.read_text(encoding="utf-8"))

    rows = [
        ("Native Frame Capture (60f avg)", v1["suites"]["native_capture_60frames"]["avg_capture_ms"], v2["suites"]["native_capture_60frames"]["avg_capture_ms"], "ms"),
        ("Telemetry Observe (warm IPC)", v1["suites"]["capture_and_observe"]["machdive_telemetry_ms_mean"], v2["suites"]["capture_and_observe"]["machdive_telemetry_ms_mean"], "ms"),
        ("Foveal Observe (RAM cache)", v1["suites"]["capture_and_observe"]["machdive_foveal_ms_mean"], v2["suites"]["capture_and_observe"]["machdive_foveal_ms_mean"], "ms"),
        ("DeltaPatch Observe (1:1 crop)", v1["suites"]["capture_and_observe"]["machdive_foveal_ms_mean"], v2["suites"]["capture_and_observe"]["machdive_delta_patch_ms_mean"], "ms"),
        ("Status Dispatch (TCP_NODELAY)", v1["suites"]["dispatch_overhead"]["machdive_status_ms_mean"], v2["suites"]["dispatch_overhead"]["machdive_status_ms_mean"], "ms"),
        ("Windows List (WindowCache)", v1["suites"]["dispatch_overhead"]["machdive_windows_ms_mean"], v2["suites"]["dispatch_overhead"]["machdive_windows_ms_mean"], "ms"),
        ("H.264 NVENC Clip Encode", v1["suites"]["e2e_live_workflow"]["clip_encode_ms"], v2["suites"]["e2e_live_workflow"]["clip_encode_ms"], "ms"),
        ("E2E Live Notepad + MP4 Clip", v1["suites"]["e2e_live_workflow"]["total_e2e_ms"], v2["suites"]["e2e_live_workflow"]["total_e2e_ms"], "ms"),
    ]

    md_lines = [
        "# MachDive v1.0.0 vs v2.0.0 (HyperLive) Proof Benchmark",
        "",
        f"- **v1.0.0 Backend:** `{v1['suites']['native_capture_60frames']['backend']}`",
        f"- **v2.0.0 Backend:** `{v2['suites']['native_capture_60frames']['backend']}`",
        f"- **Live Binary WebSocket Video (`/ws/live?frames=1`):** **`{v2['suites']['ws_live_video']['streamed_fps']} FPS`** ({v2['suites']['ws_live_video']['binary_video_frames']} live frames in {v2['suites']['ws_live_video']['duration_s']}s)",
        f"- **Closed-Loop Visual Reflex (`window_appear` -> focus + paste):** **`{v2['suites']['e2e_live_workflow']['reflex_reaction_ms']} ms`** reaction",
        f"- **DeltaPatch Payload:** **`{v2['suites']['payload_compression']['delta_patch_bytes']:,} bytes`** (**-{v2['suites']['payload_compression']['delta_patch_reduction_percent']}%** vs full PNG)",
        "",
        "| Metric | v1.0.0 | v2.0.0 (HyperLive) | Speedup Factor | Improvement % |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]

    print("Metric | v1.0.0 | v2.0.0 | Factor | Improvement %")
    print("-" * 78)
    for name, a, b, unit in rows:
        factor, pct = speedup_pct(a, b)
        md_lines.append(f"| **{name}** | `{a:.2f} {unit}` | **`{b:.2f} {unit}`** | **{factor}x** | **+{pct}%** |")
        print(f"{name:32s} | {a:8.2f} {unit} | {b:8.2f} {unit} | {factor:5.2f}x | +{pct:6.1f}%")

    OUT_MD.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"\nSaved proof report -> {OUT_MD}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
