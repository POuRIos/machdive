# MachDive v1.0.0 vs v2.0.0 (HyperLive) Proof Benchmark

- **v1.0.0 Backend:** `gdi_bitblt_dib`
- **v2.0.0 Backend:** `wgc_gpu_60fps`
- **Live Binary WebSocket Video (`/ws/live?frames=1`):** **`7.79 FPS`** (92 live frames in 11.81s)
- **Closed-Loop Visual Reflex (`window_appear` -> focus + paste):** **`94.11 ms`** reaction
- **DeltaPatch Payload:** **`17,788 bytes`** (**-94.58%** vs full PNG)

| Metric | v1.0.0 | v2.0.0 (HyperLive) | Speedup Factor | Improvement % |
| :--- | :---: | :---: | :---: | :---: |
| **Native Frame Capture (60f avg)** | `33.04 ms` | **`16.35 ms`** | **2.02x** | **+102.1%** |
| **Telemetry Observe (warm IPC)** | `29.01 ms` | **`1.94 ms`** | **14.92x** | **+1392.2%** |
| **Foveal Observe (RAM cache)** | `62.08 ms` | **`2.72 ms`** | **22.79x** | **+2179.0%** |
| **DeltaPatch Observe (1:1 crop)** | `62.08 ms` | **`2.15 ms`** | **28.93x** | **+2792.8%** |
| **Status Dispatch (TCP_NODELAY)** | `20.64 ms` | **`1.86 ms`** | **11.11x** | **+1010.8%** |
| **Windows List (WindowCache)** | `27.86 ms` | **`1.74 ms`** | **15.98x** | **+1498.5%** |
| **H.264 NVENC Clip Encode** | `1942.58 ms` | **`543.12 ms`** | **3.58x** | **+257.7%** |
| **E2E Live Notepad + MP4 Clip** | `2712.86 ms` | **`958.17 ms`** | **2.83x** | **+183.1%** |
