# MachDive Live Windows Benchmark Report

All MachDive and `agent-desktop` numbers below were **measured live** on this Windows host (`1920x1080`, `Python 3.13`, `Rust 1.100`).

## 1. Frame Capture & Motion Diffing
- **16x16 Tile Motion Diff (1920x1080):** `0.193 ms` average across 60 frames
- **Warm Ring-Buffer Telemetry (`mode="telemetry_only"`):** `29.009 ms` (p95 `40.998 ms`)
- **Warm Foveal Observation (`mode="foveal"`):** `62.08 ms` (p95 `89.375 ms`)
- **`agent-desktop screenshot` (CLI):** `598.295 ms`
- **Live Telemetry Speedup vs `agent-desktop screenshot`:** **20.6x**

## 2. Dispatch Overhead (Warm IPC vs Cold CLI Spawn)
- **MachDive `status`:** `20.638 ms`
- **MachDive `windows`:** `27.861 ms`
- **`agent-desktop status`:** `61.381 ms`

## 3. Payload & Vision-Token Reduction
- **MachDive Foveal Frame:** `120,501 bytes`
- **Full-Screen Baseline:** `350,941 bytes`
- **Payload Reduction:** **65.66%**

## 4. End-to-End Live Notepad ReflexBus + H.264 MP4 Clip
- **Total Wall-Clock Time (Launch + Settle + Focus + Paste + Verify + H.264 MP4 Clip + Clean Close):** `2712.86 ms`
- **Live MP4 Encoder:** `h264_nvenc` (`184355 bytes` in `1942.58 ms`, `ffprobe` verified: `True`)
