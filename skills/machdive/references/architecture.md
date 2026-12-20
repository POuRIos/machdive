# MachDive v2.0 (HyperLive) Architecture

1. **FoveaStream (Persistent 60 FPS GPU Capture)**
   - **Windows:** `Windows.Graphics.Capture` (WGC) free-threaded frame pool (`wgc_gpu_60fps`) → DXGI Desktop Duplication fallback → persistent GDI `BitBlt` `DIBSection` fallback. Per-monitor DPI awareness (`DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`).
   - **macOS / Linux:** Native ScreenCapture / Wayland (`grim`) / X11 (`scrot`) backends.
   - **Ring Buffer:** 180-frame RAM ring buffer with microsecond timestamps and zero disk I/O.

2. **Background Caches & Optical Event Timeline**
   - **16x16 Tile Motion Differ (`0.19 ms` on 1080p):** Emits `dirty_tiles`, `changed_ratio`, `dirty_bbox`, `quiet_ms`, and `motion_state`.
   - **EventTimeline:** Continuous 256-entry ring buffer emitting `window_focus_changed`, `popup_appeared`, `region_mutated`, `motion_started`, `ui_settled`, and `reflex_fired`.
   - **WindowCache:** Background 250 ms refresh + instant `0.002 ms` `GetForegroundWindow()` invalidation.
   - **LiveFrameCache:** Background encoder thread pre-encodes `delta_patch`, `foveal`, and `stream` JPEGs + base64 once per dirty frame so `/observe`, `/stream/mjpeg`, and `/ws/live?frames=1` serve bytes directly from RAM.

3. **Closed-Loop `ReflexEngine` & Live Streaming**
   - **`POST /reflex` (`machdive_reflex`):** Awaits `frame_notify` inside the 60 FPS GPU loop and executes `then_steps` in milliseconds with zero LLM round-trip.
   - **`GET /ws/live?frames=1&fps=30&mode=stream|delta`:** True live binary JPEG WebSocket stream paired with JSON optical events.
   - **Fast Video Clips (`video_clip.rs`):** 2x downscales frames >1280px wide before piping straight into FFmpeg (`h264_nvenc` → `h264_qsv` → `libx264`).
