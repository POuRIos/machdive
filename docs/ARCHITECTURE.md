# MachDive v3.2.1 ("Sentinel Live") Architecture

## Modular Workspace Layout
- `crates/machdive-core`:
  - `security.rs` — Out-of-band Admin isolation, cached Windows identity + safe parent-dir ACL helpers (`is_forbidden_root_or_system_dir`, `verify_parent_dir_acl`), `zeroize` secret handling, `sha256_hex`, sliding TTL & non-admin refresh tokens, SHA-256-bound single-use `ApprovalStore` (read-only `verify_unconsumed` / `can_decide` + fail-closed truncated-preview rejection), per-client `TokenBucketLimiter`, canonical `LaunchPolicy`, `symlink_metadata`-based `validate_clip_path`.
  - `safety.rs` — `SafetyGuard` with expanded 27-keyword default blocklist, opt-in `PrivacyMode::Allowlist`, monotonic `policy_epoch` bumped on every policy mutation, drag-safe `16 px` padded mask history with `250 ms` trail, canonical & multi-step destructive combo detection, hardware-only resume.
  - `audit.rs` — Durable write-ahead transactional `AuditLog` (`INTENT -> mutate -> COMMITTED|FAILED|RECONCILED` with `flush()` + `sync_data()`), full startup WAL state reconstruction, monotonic `next_id`/`next_tx_seq` across restarts, unified degraded predicate blocking sensitive ops on any unresolved or integrity-failed WAL, Admin-only `reconcile_transaction()`, and deterministic fault-injection modes.
  - `voice.rs` — First experimental real-time voice layer, provider-agnostic by design: shared `ConversationStore` with Observer-safe secret redaction, UTF-8/punctuation-safe intent parser (`strip_ascii_prefix_ci`), Push-to-Talk default, and Operator voice role cap unifying typed and voice interaction on the same session, RBAC, approval, and safety engine.
  - `compositor.rs` — Multi-monitor origin-aligned in-RAM privacy masking (`apply_privacy_masks_in_frame`, `apply_allowlist_mask_in_frame`), UIA/cursor localization, Foveal/DeltaPatch/Filmstrip compositing, JPEG/PNG encoding.
  - `ring_buffer.rs` — Memory-budgeted `VideoRingBuffer` with `policy_epoch`-stamped `FrameSlot`s, `latest_for_epoch()` / `window_seconds_for_epoch()`, recycled zeroized BGRA pool, and `clear_and_zeroize()` idle release.
  - `mcp.rs` — Canonical 12-tool MCP schema (zero `allow_destructive` exposed to agents; includes `machdive_audit`, `machdive_interact`, and `set_allowlist`/`set_privacy_mode` on `machdive_safety`).
- `crates/machdive-engine`:
  - `platform/windows/` — `hooks.rs` (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`, `MACHDIVE_INPUT_MAGIC`, bounded 3x retry + degraded posture, fail-closed `DesktopLockState`), `capture.rs` (`WGC -> DXGI -> GDI` with live `GetMonitorInfoW` origin/topology refresh and optional `SetIsBorderRequired(false)`), `input.rs` (checked `SendInput`), `a11y.rs` (checked `try_list_windows()` + real `GetDpiForMonitor` per-monitor scaling), `hud.rs` (`WDA_EXCLUDEFROMCAPTURE`).
  - `platform/linux.rs` — Experimental non-60-FPS RAM-pipe capture (`grim -t png -` / `import png:-`).
  - `platform/macos.rs` — Experimental non-60-FPS capture via unique `0600` zero-wiped temp file.
  - `daemon/` — `mod.rs`, `session.rs` (reuses core ACL helpers + atomic `MoveFileExW` replace), `pipeline.rs` (`transition_privacy_policy()`, topology-shift invalidation, fail-closed privacy frame zeroization/suppression), `handlers.rs` (shared `execute_safety_action()` WAL strict-audit gating, hashed `Authorization` rate-limit buckets, `POST /audit/reconcile`, `/interact`, `/conversation`, `/voice/*`, `/ws/voice`), `actions.rs` (WAL-protected sensitive batches), `reflex.rs`, `voice.rs` (`POST /voice/turn`, `POST /voice/tool-call`, `POST /voice/provider/ephemeral` using `curl --config -` over stdin, metadata-only `approval_request` on `/interact` & `/ws/voice`), `mcp_dispatch.rs`.
- `bridges/`:
  - `provider_common.py` — Shared secret scrubbing, tool validation, and MachDive action routing.
  - `openai_realtime_bridge.py` — OpenAI Realtime GA bidirectional PCM16 24 kHz WebSocket bridge (no `OpenAI-Beta` header, `session.type = "realtime"`, nested `audio.input`/`audio.output`, barge-in cancellation, `response.function_call_arguments.done` -> `/voice/tool-call`).
  - `gemini_live_bridge.py` — Gemini Live `BidiGenerateContent` bidirectional audio bridge (`x-goog-api-key` header, zero `?key=` URL query strings, `realtimeInput.audio`/`video`, `models/gemini-2.5-flash-native-audio-preview-12-2025`, barge-in, `toolCall` -> `/voice/tool-call`).

## Background Pipeline Threads
1. `machdive-foveastream` — Lazy/on-demand capture loop with synchronous privacy-cache refresh on wake and auto-idle stop (`clear_and_zeroize()`).
2. `machdive-wincache` — Display/window metadata refresher (`50 ms` active, `250 ms` idle) + clip retention cleanup.
3. `machdive-stream-enc` — Dedicated WebSocket/MJPEG encoder active only with live subscribers.
4. `machdive-observe-enc` — On-demand Foveal & DeltaPatch pre-encoder.
5. `machdive-safety-watch` — Always-on watchdog (`200 Hz` active batch, `20 Hz` idle) monitoring physical `ESC`, `Ctrl+Alt+Shift+R` resume, mouse divergence, and workstation lock state.
6. `machdive-ll-hooks` (Windows) — Dedicated message-pump thread for `WH_KEYBOARD_LL` and `WH_MOUSE_LL`.
