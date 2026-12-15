# MachDive Architecture

## 1. FoveaStream (`crates/machdive-engine/src/platform/` + `crates/machdive-core/src/ring_buffer.rs`)
- **Capture Backends:**
  - **Windows:** Attempts DXGI Desktop Duplication (`IDXGIOutputDuplication` + D3D11 staging texture) per display adapter, falling back automatically to a zero-allocation persistent GDI `BitBlt` `DIBSection` if DXGI is unavailable or loses access.
  - **macOS / Linux:** Native platform capture backends (`screencapture` / `grim` / `scrot` / `import`).
- **Rolling RAM Ring Buffer:** Holds up to 180 BGRA frames in memory (`Arc<Vec<u8>>`) with microsecond timestamps, sequence IDs, EMA capture FPS, and monotonic quiet-time tracking.

## 2. 16x16 Tile Motion Engine (`crates/machdive-core/src/diff.rs`)
Each incoming frame is divided into a 16x16 grid (256 tiles). Using stride-sampled integer Rec.601 luminance (`(r*77 + g*150 + b*29) >> 8`) and FNV-1a edge hashes, `diff_frames` computes:
- `dirty_tiles` and `changed_ratio`
- Tight padded `dirty_bbox` (`+24 px`, clamped to screen dimensions)
- `motion_state` (`idle`, `animating`, `settled`, `popup_detected`)

## 3. Compositor & Delivery Modes (`crates/machdive-core/src/compositor.rs`)
- **`foveal`:** Compact peripheral overview + 1:1 native-resolution crop of `dirty_bbox` (or cursor neighborhood when idle) with coordinate origin badge.
- **`filmstrip`:** 2–6 evenly spaced keyframes across the requested time window stitched horizontally with `T-ms` / `LIVE` tags.
- **`annotated`:** Overview with Set-of-Mark `[1]`, `[2]` UIA bounding boxes, dirty-region highlight, and cursor crosshair.
- **`full` / `telemetry_only`:** Full-frame scaled JPEG/PNG or zero-image motion metrics.
- **`/stream/mjpeg` & `/ws/live`:** Continuous live MJPEG HTTP stream and WebSocket telemetry stream.
- **`video_clip.rs`:** Pipes raw BGRA frames directly into `ffmpeg` stdin (`h264_nvenc` → `h264_qsv` → `libx264`) for zero-temp-file MP4 export.

## 4. ReflexBus & MachHUD (`crates/machdive-engine/src/daemon.rs`)
- Single localhost HTTP/WS/MCP daemon (`127.0.0.1:17420`) authenticated via 256-bit ephemeral bearer token in `~/.machdive/session.json`.
- Executes up to 64 `ActionStep` operations per call, including GPU-synchronized `wait_motion`, `wait_settle`, and `wait_region_change`.
- `WindowsHud` renders click-through transparent Win32 overlays (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_NOACTIVATE`) without stealing focus.
