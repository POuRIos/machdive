# MachDive Architecture & Technical Decisions Context

> **Current Version:** `v3.2.6` (codename pending developer review)
> **Repository:** `POuRIos/machdive` (public GitHub repository, Immutable Releases enabled)
> **Scope:** Complete architectural decisions, module ownership, security boundaries, lazy capture lifecycle, parallel JPEG & local IPC fast path, voice provider architecture, and data flows accumulated across `v2.1` -> `v3.0` -> `v3.1` -> `v3.2.0` -> `v3.2.1` -> `v3.2.2`.

---

## 1. Workspace & Module Boundaries

MachDive is split into a **two-crate Rust workspace** plus a Python SDK, MCP server, and voice provider bridges:

### `crates/machdive-core` (Platform-agnostic contracts, security, privacy, audit, voice, framing)
- **`security.rs`**
  - Out-of-band `Admin` isolation (`admin_token` is never written to `~/.machdive/session.json`).
  - Secret handling via the `zeroize` crate (`Zeroizing<String>`) and constant-time comparison (`ct_eq`).
  - Cached Windows identity (`OnceLock`) for ACL verification without spawning repeated subprocesses.
  - Safe parent-directory ACL helpers: `is_forbidden_root_or_system_dir()` and `verify_parent_dir_acl()` (allows `SYSTEM`, `Administrators`, and `OWNER RIGHTS` on pre-existing parent dirs; never rewrites pre-existing parent dir ACLs).
  - Sliding-window session TTL (`observer`, `operator`, `refresh_token`) plus non-admin `POST /session/refresh` recovery after idle expiry (within `--max-session-secs`, default 7 days).
  - Single-use SHA-256-bound `ApprovalStore` with read-only `verify_unconsumed()` / `can_decide()`, 60-second expiry, and fail-closed rejection (`422`) when any preview payload has `truncated: true`.
  - Per-client `TokenBucketLimiter` keyed on hashed `Authorization` tokens (not spoofable client headers).
  - `LaunchPolicy`: canonical full-path resolution, rejects embedded arguments/whitespace, expanded shell/LOLBin blocklist (`cmd`, `powershell`, `pwsh`, `python`, `node`, `wsl`, `certutil`, `msiexec`, `curl`, `bash`, etc.), matches `--launch-allowlist` strictly by canonical full path (never basename-only).
  - `validate_clip_path()`: rejects UNC (`\\`), extended (`\\?\`), ADS (`:`), NUL, `..`, non-`.mp4`, Windows reparse points, and both live and **broken/dangling symlinks** via `symlink_metadata`.
- **`safety.rs`**
  - `SafetyGuard` with expanded 27-keyword default blocklist and opt-in `PrivacyMode::Allowlist`.
  - Monotonic `policy_epoch` bumped atomically on every policy mutation (`add_blocklist`, `set_blocklist`, `set_allowlist`, `set_privacy_mode`).
  - Drag-safe `16 px` padded mask history with `250 ms` trail.
  - Canonical & multi-step destructive key combo detection.
  - Hardware-only emergency resume (`Ctrl+Alt+Shift+R`) or out-of-band `Admin`.
- **`audit.rs`**
  - Explicit **4-tier audit model** (never conflate ordinary JSONL with tamper-proof storage):
    1. **Tier 1 — In-Memory Ring Audit** (default, bounded 512 entries, `persisted: false`).
    2. **Tier 2 — Persistent JSONL Audit** (`--audit-log <path>`, best-effort; reports `audit_write_errors`, `audit_degraded`, `security_posture: "degraded"`).
    3. **Tier 3 — Durable Write-Ahead Strict Audit** (`--audit-log <path> --strict-audit`): serialized `INTENT -> mutate -> COMMITTED|FAILED|RECONCILED` WAL transactions with `flush()` + `sync_data()`.
    4. **Tier 4 — Tamper-Evident / Remote Append-Only Audit**: *not implemented* (out of scope for same-user local files).
  - Full startup WAL reconstruction (`reconstruct_wal_state()`): I/O read failure returns `Err` (never treated as empty history); malformed/truncated lines set `integrity_degraded: true`.
  - Single authoritative degraded predicate (`is_degraded_locked()`) used by both `sink_status()` and every sensitive-operation gate.
  - Monotonic `next_id` and `next_tx_seq` restored across restarts so `since_id` consumers never break.
  - Admin-only reconciliation via `POST /audit/reconcile` (`AuditTxPhase::Reconciled`) without silently discarding unresolved records.
  - Deterministic fault-injection modes (`AuditFaultMode::{FailWalRead, FailDiskFull, ...}`) for regression testing.
- **`idempotency.rs`** (`v3.2.2`)
  - `ActionTxLifecycle` (`prepared`, `executing`, `committed`, `finalization_failed`, `failed`, `result_delivered`).
  - Bounded `IdempotencyStore` (1024 entries, 10-min TTL) seeded from WAL recovery.
  - Deduplicates repeated/concurrent `(role_scope, idempotency_key)` calls (`call_id -> idempotency_key`) so retried desktop actions execute at most once.
- **`compositor.rs`**
  - Multi-monitor origin-aligned in-RAM ingress privacy masking (`apply_privacy_masks_in_frame`, `apply_allowlist_mask_in_frame`).
  - `Rect::to_frame_local` uses `i64` arithmetic with bounds clamping.
  - Safe dynamic persistent `StripPool` (up to 8 workers), thread-local `STRIP_SCRATCH`, ITU-T T.81 `DRI`/`RST` Baseline JPEG parallel strip stitching (`stitch_dri_jpeg`), `encode_bgra_jpeg_parallel`, `encode_rgb_jpeg_parallel`, `encode_bgra_scaled_jpeg_parallel`, and fused parallel-strip direct-BGRA `render_foveal_bgra_fast` (bit-exact `max_diff == 0`).
- **`ring_buffer.rs`**
  - Memory-budgeted `VideoRingBuffer` with recycled zeroized BGRA pool.
  - `policy_epoch` stamped on every `FrameSlot`; `latest_for_epoch()` and `window_seconds_for_epoch()` prevent stale pre-policy frames from leaking.
  - `clear_and_zeroize()` frees and wipes buffers when capture parks in idle mode (`0.0 MB` idle).
- **`voice.rs`**
  - Described canonically as: **"first experimental real-time voice layer, provider-agnostic by design"**.
  - Shared `ConversationStore` unifying typed and voice turns on the exact same session, RBAC, approval, and safety engine.
  - Observer-safe secret redaction (`redact_text_for_conversation()`, `redact_steps_for_response()`) so raw `type`/`write`/`paste` payloads are never exposed to `Observer`.
  - UTF-8 and punctuation-safe intent parser (`strip_ascii_prefix_ci`, `parse_utterance_for_mode()`).
  - Voice execution capped at `Role::Operator` (even if Cockpit holds an Admin session).
  - Multi-word emergency pause phrases required in voice mode (`"emergency stop"`, `"machdive stop"`) to prevent ambient single-word `"stop"` DoS.
- **`mcp.rs`**
  - Canonical **12-tool MCP schema** (identical across Rust `stdio`, HTTP `/mcp`, and Python `mcp_server.py`).
  - Zero `allow_destructive` field exposed anywhere in MCP tool schemas.
  - Tools: `machdive_status`, `machdive_observe`, `machdive_watch`, `machdive_act`, `machdive_reflex`, `machdive_events`, `machdive_audit`, `machdive_clip`, `machdive_windows`, `machdive_hud`, `machdive_safety` (`status`, `pause`, `resume`, `add_blocklist`, `set_blocklist`, `set_allowlist`, `set_privacy_mode`), `machdive_interact`.

### `crates/machdive-engine` (OS backends, daemon, pipeline, HTTP/WS/MCP, Cockpit UI)
- **`platform/windows/`**
  - `capture.rs`: `WGC -> DXGI -> GDI` backend chain with live `GetMonitorInfoW` origin/topology refresh on every acquire (rebuilds backend on monitor disconnect, resize, or DPI shift), monitor origin `(origin_x, origin_y)` attached to every frame, and optional Windows 11 `SetIsBorderRequired(false)` controlled via `--wgc-border`.
  - `hooks.rs`: Dedicated `machdive-ll-hooks` thread with `WH_KEYBOARD_LL` / `WH_MOUSE_LL`, ignoring injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED` or matching `MACHDIVE_INPUT_MAGIC = 0x4D445633`). Bounded 3x retry with cooldown; failures expose `hardware_hooks_degraded: true`, disable visual reflexes, and block non-Admin synthetic `ESC`. `OpenInputDesktop` + `GetUserObjectInformationW` are strictly **fail-closed** (`locked`/`unknown` blocks `/act` and `/reflex`).
  - `input.rs`: Tags every `SendInput` event with `dwExtraInfo = MACHDIVE_INPUT_MAGIC` and checks returned event count (reports UIPI/elevated-target failures on short writes).
  - `a11y.rs`: Checked `try_list_windows()` and real per-monitor DPI scaling via `GetDpiForMonitor(MDT_EFFECTIVE_DPI)`.
  - `hud.rs`: Click-through `MachHUD` overlay excluded from capture via `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`.
- **`platform/linux.rs` & `platform/macos.rs`**
  - Explicitly classified as **experimental** non-60-FPS backends (never claim native Windows parity).
  - Linux captures via RAM stdout pipes (`grim -t png -` / `import png:-`); macOS uses unique `0600` zero-wiped temp files in `~/.machdive/tmp` (never fixed `/tmp` paths).
- **`daemon/`**
  - `ipc.rs` (`v3.2.2`): Owner-only local IPC fast path (`\\.\pipe\machdive-<port>` on Windows with SDDL `D:P(A;;GA;;;<USER_SID>)`, `reject_remote_clients(true)`, RAII `LocalFreeGuard(usize)`; `~/.machdive/machdive-<port>.sock` `0600` rejecting symlinks on Unix) serving the exact same Axum `Router` with all middleware intact.
  - `session.rs`: Failure-atomic `prepare_refresh`/`prepare_rotate`/`commit_prepared`/`rollback` (persist-before-commit, 7 `SessionFaultMode` modes) + atomic `MoveFileExW` / `rename` replacement preserving `ipc_path`.
  - `pipeline.rs`: Fail-closed privacy processing (enumeration error or mask older than `250 ms` zeroizes and suppresses frames). `transition_privacy_policy()` pauses publishing, zeroizes/purges ring & caches, bumps `policy_epoch`, updates policy, and refreshes masks synchronously before resuming. Barrier-forced concurrency stress tests (`2,000` transitions).
  - `handlers.rs`: Shared `execute_safety_action()` WAL strict-audit gating, hashed `Authorization` rate-limit buckets, read-locked bearer auth fast path, `GET /tx/status`, `POST /voice/health`, `/ws/live` protocol v2 (`stream_seq`, `frame_available`, `frame_missing_reason`, inbound `ping`/`set_fps`, strict rejection with `protocol_error` + close `1003`/`1008` + audit log), `handle_stop` using `notify_waiters()`, `.tcp_nodelay(true)`.
  - `actions.rs`: Untruncated `steps_preview` (`text_len`, `text_bytes`, `text_sha256`, `truncated: false`) for Admin review. FFmpeg clips encode into a `create_new(true)` staging file before atomic finalize.
  - `reflex.rs`: Single-shot (`max_fires = 1`) visual reflexes; unconditionally reject `allow_destructive`, `launch`, `close_window`, and destructive combos; disabled when hooks are degraded; prefer exact `process_name` over spoofable window titles.
  - `voice.rs`: `POST /interact`, `POST /voice/turn`, `POST /voice/tool-call`, `POST /voice/provider/ephemeral` (uses `curl --config -` over stdin so permanent API keys never enter argv, URL, logs, or browser JS). Embedded `approval_request` on `/interact`, `/voice/tool-call`, and `/ws/voice` carries **metadata only** (`request_id`, `steps_hash`, `step_count`, `state`, `expires_in_secs`, `reason`); full untruncated `steps_preview` lives strictly in Admin-only `GET /approval/pending`.
- **`cockpit.html`**
  - XSS-safe DOM rendering (`createElement` / `textContent`, never raw HTML).
  - Expandable `<details>` for long payloads (>240 chars); "Approve Exact Hash" stays disabled until every long payload is expanded.
  - Defaults to **Push-to-Talk** (with explicit notice that browser Web Speech STT may send audio to vendor cloud servers).
  - Supports separate Operator voice token, OpenAI Realtime GA WebRTC, Gemini Live WS Audio via backend-minted ephemeral tokens, and Admin WAL Recovery panel.

### `python/machdive/` & `bridges/`
- **`python/machdive/client.py`**: Pure-stdlib `_LocalIpcHttpConn` keep-alive pool (Windows Named Pipe / Unix Domain Socket with transparent TCP fallback) plus `AsyncMachDiveClient` (`asyncio.to_thread`). Capability negotiation in `ensure_running()` (`allow_fallback=False` default). Methods: `reconcile_audit()`, `tx_status()`, `voice_health()`, `voice_tool_call()`, `record_voice_turn()`, `create_provider_ephemeral()`, `safety()`.
- **`python/machdive/fallback_daemon.py`**: Explicitly classified as **`experimental_restricted`** (never claims native security parity). Rejects startup if `--strict-audit` is requested. Whole-batch preflight validation returns `400`/`501` on unsupported ops (zero false success). Privacy enumeration failures fail closed.
- **`python/machdive/mcp_server.py`**: Mirror of the canonical 12-tool schema; delegates to native `machdive.exe mcp` when present.
- **`python/machdive/voice.py`**: Windows SAPI TTS uses a **constant UTF-16LE `-EncodedCommand`** reading untrusted text strictly from UTF-8 `stdin`.
- **`bridges/provider_common.py`**: Real speaker playback sinks (`WinMMWaveOutSink` via `winmm.dll` with `<10 ms` `waveOutReset`, `SubprocessAudioOutSink`, `FakeAudioOutSink`), bounded `queue.Queue(maxsize=64)` with head-drop & generation-stamped barge-in flush, platform-aware FFmpeg mic capture (`dshow`/`pulse`/`alsa`/`avfoundation`), PCM16 resampling, strict JSON schemas (`additionalProperties: false`), `AsyncToolDispatcher` (bounded concurrency, deadlines, jittered backoff + `429 Retry-After` on read-only calls), `AsyncTranscriptWriter` (`best_effort`/`required`), unified `BridgeHealth`, secret scrubbing, tool argument validation (strips `allow_destructive`), and MachDive tool routing.
- **`bridges/openai_realtime_bridge.py` (OpenAI Realtime GA)**:
  - **No `OpenAI-Beta: realtime=v1` header**.
  - `session.type = "realtime"`, nested `audio.input` / `audio.output` (`format: { type: "audio/pcm", rate: 24000 }`, `transcription: { model: "gpt-4o-transcribe" }`).
  - GA events: `response.output_audio.delta`, `response.output_audio_transcript.done`, `response.output_text.done`, `response.function_call_arguments.done`, `conversation.item.create` (`function_call_output`) + `response.create`, `response.cancel` on `speech_started`.
  - Browser WebRTC uses ephemeral client secrets from `POST /v1/realtime/client_secrets`.
- **`bridges/gemini_live_bridge.py` (Gemini Live `BidiGenerateContent`)**:
  - Auth via **`x-goog-api-key` header** (never `?key=` in URL query strings).
  - Model: `models/gemini-2.5-flash-native-audio-preview-12-2025`.
  - Uses `realtimeInput.audio` / `realtimeInput.video` (never deprecated `mediaChunks`).
  - `inputAudioTranscription` / `outputAudioTranscription`, `serverContent.interrupted` barge-in, `toolCall` -> `/voice/tool-call` -> `toolResponse.functionResponses`.
  - Browser WS uses ephemeral tokens from `POST /v1alpha/auth_tokens`.

---

## 2. Background Threads & Lazy / Idle Capture Lifecycle

1. `machdive-foveastream` — Lazy/on-demand capture loop.
   - In `mcp` mode, starts **idle** (`--idle-stop-secs 20` default; `0` disables auto-idle stop).
   - `initialize`, `tools/list`, `machdive_status`, `machdive_windows`, `machdive_audit`, `machdive_hud`, and `machdive_safety` respond **immediately without starting WGC** (no persistent yellow border, 0% idle GPU).
   - Visual tools (`machdive_observe`, `machdive_watch`, `machdive_reflex`, `machdive_events`, `machdive_clip`, or `machdive_act` with visual waits) wake capture on demand and hold an RAII `CaptureLease`.
   - On wake, `window_cache` refreshes **synchronously before frame #1**.
   - After `--idle-stop-secs` with no active lease or subscriber, WGC is dropped and ring/pool memory is wiped via `clear_and_zeroize()`.
2. `machdive-wincache` — Display/window metadata refresher (`50 ms` active, `250 ms` idle) + clip retention cleanup.
3. `machdive-stream-enc` — Dedicated WebSocket/MJPEG encoder, active only with live subscribers.
4. `machdive-observe-enc` — On-demand Foveal and DeltaPatch pre-encoder.
5. `machdive-safety-watch` — **Always-on** even during idle (`200 Hz` active batch, `20 Hz` idle) so physical `ESC`, `Ctrl+Alt+Shift+R`, mouse divergence, and workstation lock are never missed.
6. `machdive-ll-hooks` (Windows) — Dedicated message pump for `WH_KEYBOARD_LL` and `WH_MOUSE_LL`.

---

## 3. Strict-Audit Transaction Protocol

Protected sensitive mutations (across HTTP, MCP, CLI, and voice):
- Approval issuance/consumption (`approval_grant`, action authorization)
- Session rotation & refresh (`session_rotate`, `session_refresh`)
- Emergency-stop resume (`safety_resume`)
- Privacy policy updates (`add_blocklist`, `set_blocklist`, `set_allowlist`, `set_privacy_mode`)
- Destructive ReflexBus actions & non-allowlisted `launch` operations

Lifecycle:
1. Validate and authorize request.
2. Generate unique transaction ID; check unified degraded/recovery state.
3. Persist `INTENT` record to Audit WAL + `flush()` + `sync_data()`.
4. Execute the mutation **only after** durable persistence succeeds.
5. Persist `COMMITTED` or `FAILED` outcome + durability barrier.
6. If final write fails, mark Audit degraded, block further sensitive operations, and expose exact unresolved transaction(s).

Defensive operations that **remain available** even when Audit is degraded:
- Emergency `pause`
- Approval `deny`
- Session `revoke`
- Emergency stop / daemon shutdown

---

## 4. Local Installation Layout (Generic Paths)
- Installed binary: `~/.machdive/bin/machdive.exe`
- Session file (no admin token): `~/.machdive/session.json`
- Antigravity MCP config launches: `machdive.exe mcp --fps 60 --role operator` (with `--idle-stop-secs 20` default).
- Primary/fallback desktop automation ordering: MachDive is primary; `agent-desktop` is secondary only for deep Windows UIA semantic `@ref`s, OS shell surfaces (`start-menu`, `action-center`, `system-tray`), or when MachDive is unavailable.
