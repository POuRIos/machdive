# MachDive v3.2.2 ("Sentinel Velocity") Architecture Reference

## Capture, Encoding, IPC & Redaction Pipeline
- **Windows (`Production`):** Lazy on-demand `Windows.Graphics.Capture` free-threaded 60 FPS GPU pool (`wgc_gpu_60fps`) with automatic DXGI Desktop Duplication and GDI `DIBSection` fallbacks. Supports `--idle-stop-secs` (default `20` in `mcp` mode) and `--wgc-border hide|show`.
- **8-Core Parallel Encoding:** `StripPool` + thread-local `STRIP_SCRATCH` + ITU-T T.81 `DRI`/`RST` Baseline JPEG stitching (`encode_bgra_jpeg_parallel`, `encode_bgra_scaled_jpeg_parallel`) and fused direct-BGRA `render_foveal_bgra_fast` (bit-exact `max_diff == 0`).
- **Owner-Only Local IPC:** `\\.\pipe\machdive-<port>` (Windows SDDL `D:P(A;;GA;;;<USER_SID>)`, `reject_remote_clients(true)`) and `~/.machdive/machdive-<port>.sock` (Unix `0600`, symlink-rejected) run the exact same Axum `Router` (all middleware, RBAC, rate limits, privacy, and WAL intact) with transparent TCP loopback fallback.
- **Linux (`Experimental`):** Non-60-FPS stdout-pipe capture (`grim -t png -` / `import -window root png:-`) with private `0600` zero-wiped temp fallback for `scrot`.
- **macOS (`Experimental`):** Non-60-FPS capture via unique `0600` zero-wiped temp file inside `~/.machdive/tmp`.
- **Ingress Privacy Redaction:** Runs in RAM before frames enter `VideoRingBuffer`, `TileGrid`, `DeltaPatch`, `/ws/live` v2 streams, or MP4 clips. Expanded 27-keyword default blocklist and opt-in `--privacy-mode allowlist` with `16 px` drag-safe mask padding, `250 ms` trail, and atomic `policy_epoch` invalidation.

## Background Threads
1. `machdive-foveastream` — On-demand capture, synchronous privacy refresh on wake, auto-idle stop (`clear_and_zeroize()`).
2. `machdive-wincache` — Display/window refresher (`50 ms` active, `250 ms` idle) and clip retention cleanup.
3. `machdive-stream-enc` — Dedicated `/ws/live` v2 & MJPEG parallel-JPEG encoder active only with live subscribers.
4. `machdive-observe-enc` — On-demand Foveal and DeltaPatch pre-encoder.
5. `machdive-safety-watch` — Always-on watchdog (`200 Hz` active batch, `20 Hz` idle) monitoring physical `ESC`, `Ctrl+Alt+Shift+R`, mouse divergence, and workstation lock state.
6. `machdive-ll-hooks` (Windows) — Low-level `WH_KEYBOARD_LL` and `WH_MOUSE_LL` message-pump thread.
