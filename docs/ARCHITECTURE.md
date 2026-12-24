# MachDive v3.2.0 ("Sentinel Live") Architecture

## Modular Workspace Layout
- `crates/machdive-core`:
  - `security.rs` — Out-of-band Admin isolation, shared `restrict_owner_only` / `verify_owner_only_acl` ACL helpers, `zeroize` secret handling, `sha256_hex`, sliding TTL & non-admin refresh tokens, SHA-256-bound single-use `ApprovalStore` (read-only `verify_unconsumed` / `can_decide` + fail-closed truncated-preview rejection), per-client `TokenBucketLimiter`, canonical `LaunchPolicy`, `symlink_metadata`-based `validate_clip_path`.
  - `safety.rs` — `SafetyGuard` with expanded 27-keyword default blocklist, opt-in `PrivacyMode::Allowlist`, drag-safe `16 px` padded mask history with `250 ms` trail, canonical & multi-step destructive combo detection, hardware-only resume.
  - `audit.rs` — Durable write-ahead transactional `AuditLog` (`INTENT -> mutate -> COMMITTED|FAILED` with `flush()` + `sync_data()`, owner-only ACL enforcement/verification, deterministic fault-injection modes, and startup crash recovery of unresolved `INTENT` records).
  - `voice.rs` — First experimental real-time voice layer, provider-agnostic by design: shared `ConversationStore` and deterministic natural-language desktop intent parser unifying typed and voice interaction on the same session, RBAC, approval, and safety engine.
  - `compositor.rs` — Multi-monitor origin-aligned in-RAM privacy masking (`apply_privacy_masks_in_frame`, `apply_allowlist_mask_in_frame`), UIA/cursor localization, Foveal/DeltaPatch/Filmstrip compositing, JPEG/PNG encoding.
  - `ring_buffer.rs` — Memory-budgeted `VideoRingBuffer` with recycled zeroized BGRA pool and `clear_and_zeroize()` idle release.
  - `mcp.rs` — Canonical 12-tool MCP schema (zero `allow_destructive` exposed to agents; includes `machdive_audit` and `machdive_interact`).
- `crates/machdive-engine`:
  - `platform/windows/` — `hooks.rs` (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`, `MACHDIVE_INPUT_MAGIC`, bounded 3x retry + degraded posture, fail-closed `DesktopLockState`), `capture.rs` (`WGC -> DXGI -> GDI` with live `GetMonitorInfoW` origin/topology refresh and optional `SetIsBorderRequired(false)`), `input.rs` (checked `SendInput`), `a11y.rs` (checked `try_list_windows()` + real `GetDpiForMonitor` per-monitor scaling), `hud.rs` (`WDA_EXCLUDEFROMCAPTURE`).
  - `platform/linux.rs` — Experimental non-60-FPS RAM-pipe capture (`grim -t png -` / `import png:-`).
  - `platform/macos.rs` — Experimental non-60-FPS capture via unique `0600` zero-wiped temp file.
  - `daemon/` — `mod.rs`, `session.rs` (reuses core ACL helpers + atomic `MoveFileExW` replace), `pipeline.rs` (fail-closed privacy frame zeroization/suppression), `handlers.rs` (serialized WAL strict-audit gating + `/interact`, `/conversation`, `/voice/*`, `/ws/voice`), `actions.rs` (WAL-protected sensitive batches), `reflex.rs`, `voice.rs` (unified typed+voice execution runtime), `mcp_dispatch.rs`.

## Background Pipeline Threads
1. `machdive-foveastream` — Lazy/on-demand capture loop with synchronous privacy-cache refresh on wake and auto-idle stop (`clear_and_zeroize()`).
2. `machdive-wincache` — Display/window metadata refresher (`50 ms` active, `250 ms` idle) + clip retention cleanup.
3. `machdive-stream-enc` — Dedicated WebSocket/MJPEG encoder active only with live subscribers.
4. `machdive-observe-enc` — On-demand Foveal & DeltaPatch pre-encoder.
5. `machdive-safety-watch` — Always-on watchdog (`200 Hz` active batch, `20 Hz` idle) monitoring physical `ESC`, `Ctrl+Alt+Shift+R` resume, mouse divergence, and workstation lock state.
6. `machdive-ll-hooks` (Windows) — Dedicated message-pump thread for `WH_KEYBOARD_LL` and `WH_MOUSE_LL`.
