# Changelog

## [1.0.0] - 2026-12-15
### Added
- **FoveaStream:** Live 180-frame RAM video ring buffer with Windows DXGI Desktop Duplication + persistent GDI DIBSection fallback, macOS ScreenCapture, and Linux Wayland/X11 backends.
- **16x16 Tile Motion Differ:** Sub-millisecond (`0.19 ms` on 1080p) dirty-tile tracking, padded bounding boxes, quietness timer, and motion-state classification.
- **5 Observation Modes:** `foveal`, `filmstrip`, `annotated` (UIA + Set-of-Mark), `full`, and `telemetry_only`.
- **Live Streaming & Clips:** Continuous `/stream/mjpeg`, `/ws/live` WebSocket telemetry, and zero-disk `h264_nvenc` / `h264_qsv` / `libx264` MP4 micro-clips via `/clip`.
- **ReflexBus:** Persistent localhost daemon executing up to 64 atomic window, pointer, keyboard, UTF-16 clipboard `paste`, and GPU-driven `wait_motion` / `wait_settle` steps.
- **Human-First Safety & MachHUD:** Hardware mouse/ESC preemption, destructive combo guard, RAM privacy redaction, transparent click-through Win32 HUD, and embedded Live Web Cockpit.
- **Universal Agent Support:** Native `stdio` & HTTP `/mcp` server (8 tools), Python SDK + fallback daemon, Gemini Live & OpenAI Realtime bridges, `SKILL.md` + mirrors for Claude Code, Codex, Antigravity, Cursor, Windsurf, Cline, Gemini CLI, and OpenCode.
