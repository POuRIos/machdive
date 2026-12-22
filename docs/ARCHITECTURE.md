# MachDive v3.0.0 ("Sentinel") Architecture

## Modular Workspace Layout
- `crates/machdive-core`:
  - `security.rs` — Out-of-band Admin isolation, `zeroize` secret handling, sliding TTL & non-admin refresh tokens, SHA-256-bound single-use `ApprovalStore`, per-client `TokenBucketLimiter`, canonical `LaunchPolicy`, canonical `validate_clip_path`.
  - `safety.rs` — `SafetyGuard` with expanded 27-keyword default blocklist, opt-in `PrivacyMode::Allowlist`, drag-safe `16 px` padded mask history, canonical & multi-step destructive combo detection, hardware-only resume.
  - `audit.rs` — Bounded 512-entry `AuditLog` with optional owner-only JSONL sink.
  - `compositor.rs` — In-RAM privacy masking (`apply_privacy_masks`, `apply_allowlist_mask`), Foveal/DeltaPatch/Filmstrip compositing, JPEG/PNG encoding.
  - `ring_buffer.rs` — Memory-budgeted `VideoRingBuffer` with recycled zeroized BGRA pool and `clear_and_zeroize()` idle release.
  - `mcp.rs` — Canonical 11-tool MCP schema (zero `allow_destructive` exposed to agents; includes `machdive_audit`).
- `crates/machdive-engine`:
  - `platform/windows/` — `hooks.rs` (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`, `MACHDIVE_INPUT_MAGIC`, `OpenInputDesktop` lock detection), `capture.rs` (`WGC -> DXGI -> GDI` with optional `SetIsBorderRequired(false)`), `input.rs` (checked `SendInput`), `a11y.rs` (Win32/UIA), `hud.rs` (`WDA_EXCLUDEFROMCAPTURE`).
  - `platform/linux.rs` — Experimental non-60-FPS RAM-pipe capture (`grim -t png -` / `import png:-`).
  - `platform/macos.rs` — Experimental non-60-FPS capture via unique `0600` zero-wiped temp file.
  - `daemon/` — `mod.rs`, `session.rs`, `pipeline.rs`, `handlers.rs`, `actions.rs`, `reflex.rs`, `mcp_dispatch.rs`.

## Background Pipeline Threads
1. `machdive-foveastream` — Lazy/on-demand capture loop with synchronous privacy-cache refresh on wake and auto-idle stop (`clear_and_zeroize()`).
2. `machdive-wincache` — Display/window metadata refresher (`50 ms` active, `250 ms` idle) + clip retention cleanup.
3. `machdive-stream-enc` — Dedicated WebSocket/MJPEG encoder active only with live subscribers.
4. `machdive-observe-enc` — On-demand Foveal & DeltaPatch pre-encoder.
5. `machdive-safety-watch` — Always-on watchdog (`200 Hz` active batch, `20 Hz` idle) monitoring physical `ESC`, `Ctrl+Alt+Shift+R` resume, mouse divergence, and workstation lock state.
6. `machdive-ll-hooks` (Windows) — Dedicated message-pump thread for `WH_KEYBOARD_LL` and `WH_MOUSE_LL`.
