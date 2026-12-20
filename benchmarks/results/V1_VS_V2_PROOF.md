# MachDive v1.0.0 vs v2.1.0 — Verified Benchmark Report

## Pipeline & Encoder Configuration (Device-Agnostic)
- **Platform Family:** `windows`
- **Display Resolution:** `1920x1080`
- **v1.0.0 Backend:** `gdi_bitblt_dib`
- **v2.1.0 Backend:** `wgc_gpu_60fps` (ingress privacy redaction enabled on every frame)
- **Ring Buffer Budget:** `60 frames` (`245.21 MB` live)
- **JPEG Stream Settings:** `scale=0.5`, `quality=68`
- **H.264 Clip Encoder:** `h264_nvenc` at **`960x540`** (downscaled from `1920x1080`)
- **Cross-Device Portability:** Automatically selects the best available capture backend (`WGC -> DXGI -> GDI` on Windows; native macOS/Linux backends) and H.264 encoder (`NVENC -> QSV -> libx264`).

## Honest Pipeline Breakdown (Capture vs Processing vs Encoding vs WebSocket)
Capture FPS is NOT end-to-end streaming FPS. Each stage is measured separately:

- **Capture Latency (60f avg):** `16.12 ms`
- **Processing Latency (redact + 16x16 tile diff):** `0.24 ms`
- **Fresh On-Demand Foveal Encode (cache bypassed, q=82):** mean `41.01 ms` (p95 `50.33 ms`)
- **Fresh On-Demand DeltaPatch Encode (cache bypassed, q=82):** mean `5.31 ms` (p95 `5.73 ms`)
- **RAM-Cached Foveal Read (matching q=78):** mean `36.45 ms` (p95 `46.12 ms`, frame age p50 `7.0 ms`)
- **Live Binary WebSocket (`/ws/live?frames=1`):** **`30.61 FPS`** (77 frames in 2.52s, dropped `24`, frame age p50 `50.0 ms` / p95 `63.0 ms`, encode mean `27.09 ms`)
- **Closed-Loop Visual Reflex (`window_appear` -> focus + paste):** `95.81 ms` reaction
- **DeltaPatch Payload:** `11,852 bytes` (**-96.54%** vs full PNG)

## Apples-to-Apples Comparison vs v1.0.0
| Metric | v1.0.0 | v2.1.0 | Speedup | Change | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Native Frame Capture (60f avg)** | `33.04 ms` | **`16.12 ms`** | **2.05x** | **+105.0%** | WGC GPU pool + ingress redact vs GDI |
| **Telemetry Observe (warm IPC)** | `29.01 ms` | **`2.10 ms`** | **13.83x** | **+1282.7%** | TCP_NODELAY keep-alive |
| **Foveal Observe (fresh encode)** | `62.08 ms` | **`41.01 ms`** | **1.51x** | **+51.4%** | Cache bypassed (q=82) |
| **Foveal Observe (RAM cache read)** | `62.08 ms` | **`36.45 ms`** | **1.7x** | **+70.3%** | Frame age p50=7.0ms |
| **Status Dispatch (TCP_NODELAY)** | `20.64 ms` | **`1.68 ms`** | **12.26x** | **+1126.3%** | RBAC Bearer auth |
| **Windows List (WindowCache)** | `27.86 ms` | **`1.86 ms`** | **14.96x** | **+1396.3%** | Metadata redacted |
| **H.264 Clip Encode** | `1942.58 ms` | **`393.30 ms`** | **4.94x** | **+393.9%** | h264_nvenc 960x540 |
| **E2E Live Notepad + MP4 Clip** | `2712.86 ms` | **`820.98 ms`** | **3.3x** | **+230.4%** | Reflex + clip + gated close |
