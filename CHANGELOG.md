# Changelog

## [2.0.0] - 2026-12-20 ("HyperLive")
### Added
- **Persistent `Windows.Graphics.Capture` (`wgc_gpu_60fps`) Backend:** Native 60 FPS GPU capture (`16.35 ms` avg) on dual-GPU Optimus laptops where DXGI `DuplicateOutput` returns `DXGI_ERROR_UNSUPPORTED`.
- **Background `LiveFrameCache` & `WindowCache`:** Pre-encodes `delta_patch`, `foveal`, and `stream` JPEGs off the request thread (`2.72 ms` foveal, `1.74 ms` windows list).
- **`delta_patch` Observe Mode:** 1:1 native-resolution crop of changed pixels only (`2.15 ms`, `17.8 KB`, `-94.6%` payload vs 1080p PNG).
- **Live Optical `EventTimeline` (`GET /events` & `machdive_events`):** Tracks `window_focus_changed`, `popup_appeared`, `region_mutated`, `motion_started`, `ui_settled`, and `reflex_fired`.
- **Closed-Loop `ReflexEngine` (`POST /reflex` & `machdive_reflex`):** `tokio::sync::Notify`-driven visual triggers executing `then_steps` immediately inside the daemon with zero LLM round-trip.
- **True Live Binary Video WebSocket (`/ws/live?frames=1`) + HTML5 `<canvas>` Cockpit:** Streams real binary JPEG video frames alongside JSON optical events.
- **Fast 2x-Downscaled H.264 MP4 Clips:** Cuts `h264_nvenc` clip encode time from `1,942.6 ms` to `543.1 ms` (**+257.7%**).
- **HTTP/1.1 Keep-Alive + `TCP_NODELAY` Python Client & Warm Native CLI:** Drops IPC overhead from `~25 ms` to `1.7–1.9 ms`.

## [1.0.0] - 2026-12-15
### Added
- Initial public release with `FoveaStream`, 16x16 tile differ, `ReflexBus`, `MachHUD`, 8 MCP tools, Python SDK, and universal `SKILL.md`.
