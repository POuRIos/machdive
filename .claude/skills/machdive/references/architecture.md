# MachDive Architecture

MachDive is a three-layer real-time desktop vision and actuation architecture:

1. **FoveaStream (Native 60 FPS GPU Ring Buffer)**
   - **Windows:** DXGI Desktop Duplication (`IDXGIOutputDuplication` + D3D11 staging texture) with automatic Optimus adapter enumeration and seamless GDI `BitBlt` `DIBSection` fallback. Per-monitor DPI awareness (`DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`).
   - **macOS:** ScreenCaptureKit / `screencapture` + CoreGraphics / AppleScript + `pbcopy`/`pbpaste`.
   - **Linux:** Wayland (`grim` / `ydotool`) and X11 (`scrot` / `xdotool` / `xclip`).
   - **Ring Buffer:** Stores up to 180 raw BGRA frames in RAM with microsecond timestamps and zero disk I/O.

2. **16x16 Tile Motion Differ & Compositor (`machdive-core`)**
   - Computes mean Rec.601 luminance + sampled edge hash across 256 tiles in under 0.5 ms on 1080p frames.
   - Emits `changed_ratio`, padded `dirty_bbox`, `quiet_ms`, and `motion_state` (`idle`, `animating`, `settled`, `popup_detected`).
   - Renders `foveal` (compact peripheral overview + 1:1 native-resolution crop of the dirty region), `filmstrip` (4-6 temporal keyframes), `annotated` (Set-of-Mark + dirty box + cursor crosshair), or `full` frames.

3. **ReflexBus & MachHUD (`machdive-engine`)**
   - Persistent localhost-only (`127.0.0.1:17420`) daemon secured by a 256-bit bearer token in `~/.machdive/session.json`.
   - Exposes REST (`/status`, `/observe`, `/watch`, `/act`, `/clip`, `/windows`, `/elements`, `/hud`, `/safety`), live MJPEG (`/stream/mjpeg`), live WebSocket (`/ws/live`), Streamable HTTP MCP (`/mcp`), stdio MCP (`machdive mcp`), and the embedded Live Web Cockpit (`GET /`).
   - Native click-through transparent desktop overlay (`MachHUD`) draws vector target boxes and click ripples without stealing window focus.
