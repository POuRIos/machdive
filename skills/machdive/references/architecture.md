# MachDive v3.0.0 ("Sentinel") Architecture Reference

## Capture & Redaction Pipeline
- **Windows (`Production`):** Lazy on-demand `Windows.Graphics.Capture` free-threaded 60 FPS GPU pool (`wgc_gpu_60fps`) with automatic DXGI Desktop Duplication and GDI `DIBSection` fallbacks. Supports `--idle-stop-secs` (default `20` in `mcp` mode) and `--wgc-border hide|show`.
- **Linux (`Experimental`):** Non-60-FPS stdout-pipe capture (`grim -t png -` / `import -window root png:-`) with private `0600` zero-wiped temp fallback for `scrot`.
- **macOS (`Experimental`):** Non-60-FPS capture via unique `0600` zero-wiped temp file inside `~/.machdive/tmp`.
- **Ingress Privacy Redaction:** Runs in RAM before frames enter `VideoRingBuffer`, `TileGrid`, `DeltaPatch`, WebSocket streams, or MP4 clips. Supports expanded 27-keyword default blocklist and opt-in `--privacy-mode allowlist` with `16 px` drag-safe mask padding and a `250 ms` trail.

## Background Threads
1. `machdive-foveastream` — On-demand capture, synchronous privacy refresh on wake, auto-idle stop (`clear_and_zeroize()`).
2. `machdive-wincache` — Display/window refresher (`50 ms` active, `250 ms` idle) and clip retention cleanup.
3. `machdive-stream-enc` — Dedicated WebSocket/MJPEG JPEG encoder active only with live subscribers.
4. `machdive-observe-enc` — On-demand Foveal and DeltaPatch pre-encoder.
5. `machdive-safety-watch` — Always-on watchdog (`200 Hz` active batch, `20 Hz` idle) monitoring physical `ESC`, `Ctrl+Alt+Shift+R`, mouse divergence, and workstation lock state.
6. `machdive-ll-hooks` (Windows) — Low-level `WH_KEYBOARD_LL` and `WH_MOUSE_LL` message-pump thread.
