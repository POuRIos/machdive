# MachDive v2.0 (HyperLive) Architecture

1. **Capture Layer:** Persistent `Windows.Graphics.Capture` free-threaded 60 FPS GPU pool (`wgc_gpu_60fps`) → DXGI Desktop Duplication fallback → persistent GDI `BitBlt` `DIBSection` fallback.
2. **Ring Buffer & Event Bus:** 180-frame RAM ring buffer (`Arc<Vec<u8>>`), `0.22 ms` 16x16 tile luminance/edge-hash differ, 256-entry `EventTimeline`, and `tokio::sync::Notify` wake-up signal on every new GPU frame.
3. **Background Caches:**
   - `WindowCache`: refreshed every 250 ms or instantly on `GetForegroundWindow()` change (`1.74 ms` mean latency).
   - `LiveFrameCache`: pre-encodes `delta_patch`, `foveal`, and `stream` JPEGs in RAM once per dirty frame (`2.15–2.72 ms` cached observe latency).
4. **Closed-Loop `ReflexEngine`:** Evaluates `motion`, `settle`, `region_change`, `popup`, and `window_appear` triggers directly inside the 60 FPS daemon loop with zero LLM round-trip.
5. **Streaming & Clips:** True binary JPEG WebSocket (`/ws/live?frames=1`), zero-reencode MJPEG (`/stream/mjpeg`), and 2x-downscaled `h264_nvenc` / `h264_qsv` / `libx264` MP4 export (`video_clip.rs`).
