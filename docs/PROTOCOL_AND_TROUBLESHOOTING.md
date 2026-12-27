# MachDive v3.2.5 ("Sentinel Velocity") — Protocol, Configuration, Migration & Troubleshooting Guide

This guide documents the `/ws/live` v2 protocol, action transaction lifecycle & idempotency, owner-only local IPC transport, voice/audio configuration, migration from `v3.2.1` to `v3.2.2`, and troubleshooting procedures.

---

## 1. `/ws/live` Protocol v2

`GET /ws/live?frames=1&fps=30&mode=delta` upgrades to a live stream using `Authorization: Bearer <token>` or a single-use 30-second ticket from `POST /auth/ws-ticket` (query-string `?token=` is rejected with `401`).

### Outbound Telemetry Envelope (JSON Text Frame)
Every telemetry frame emitted by the server carries:
- `protocol_version`: `2`
- `stream_seq`: monotonically increasing wrapping sequence counter for telemetry events on this connection
- `policy_epoch`: active privacy policy epoch when the frame was evaluated
- `frame_available`: boolean indicating whether a matching binary image frame is emitted immediately after this telemetry event
- `frame_missing_reason`: `null` when `frame_available` is `true`, otherwise a machine-readable reason (e.g., `telemetry_only`, `privacy_paused`, `privacy_unhealthy`, `no_frame_for_epoch`, `stale_frame`, `unchanged`)
- `frame_age_ms`: age of the frame at send time
- `stale`: boolean warning when frame age exceeds freshness limits
- `motion`: optical motion metrics

### Allowed Inbound Messages (JSON Text, max `4096` bytes, max `20`/s)
| Inbound `type` | Payload | Server Response |
| :--- | :--- | :--- |
| `ping` | `{"type":"ping","id":...}` | `{"type":"pong","protocol_version":2,"id":...,"server_time_ms":...}` |
| `set_fps` | `{"type":"set_fps","fps":2..60}` | `{"type":"fps_updated","protocol_version":2,"fps":<n>}` |

Protocol-level WebSocket `Ping` frames receive a matching `Pong`.

### Rejected Inbound Messages & Close Codes
| Condition | Error `code` | Close Code | Notes |
| :--- | :--- | :---: | :--- |
| Binary inbound frame | `unsupported_binary_message` | `1003` | Sends `protocol_error` JSON before closing |
| Invalid JSON text | `malformed_json` | `1003` | Sends `protocol_error` JSON before closing |
| Unknown `type` | `unknown_message_type` | `1003` | Sends `protocol_error` JSON before closing |
| `set_fps` outside `2..=60` | `invalid_parameter` | *(stays open)* | Non-fatal `protocol_error` JSON |
| Rate (`>20/s`) or size (`>4096 B`) exceeded | `rate_limit_or_size_exceeded` | `1008` | Sends `protocol_error` JSON before closing |
| Mutating control (`set_blocklist`, `set_allowlist`, `set_privacy_mode`, `pause`, `resume`, `act`, `reflex`, `safety`, `stop`, `approve`) | `unauthorized_control_message` | `1008` | Recorded in Audit Log (`ws_live_control_rejected`) |

### Client-Side Staleness Safeguards
Provider bridges and agent consumers must check `frame_available === true`, `stale !== true`, and `policy_epoch` match before treating pixels as current visual context for an action.

---

## 2. Action Transaction Lifecycle & Idempotency

All action batches and stateful voice tool calls propagate `idempotency_key` (automatically populated from provider `call_id` by the OpenAI Realtime GA and Gemini Live bridges).

### Lifecycle States (`ActionTxLifecycle`)
- `prepared` — Request validated and transaction registered.
- `executing` — Desktop action execution in progress.
- `committed` — Action completed and WAL committed.
- `finalization_failed` — Desktop action **may have already executed**, but strict-audit WAL finalization failed. Returned as HTTP `503` (`AuditFinalizationFailed`) with transaction metadata so clients never blindly retry.
- `failed` — Action failed before completion.
- `result_delivered` — Terminal state after delivery or Admin reconciliation.

### Recovery & Deduplication Query (`GET /tx/status`)
Query status by `tx_id` or `idempotency_key`:
- `GET /tx/status?tx_id=<id>`
- `GET /tx/status?idempotency_key=<key>`

Repeated or concurrent retries carrying the same `(role_scope, idempotency_key)` and **matching payload hash** return the stable cached result without executing the desktop action again (`duplicate_hits` increments and HTTP header `Idempotent-Replayed: true` is returned on `/act`). Reusing the same key with a **different** payload returns HTTP `409 Conflict`.

### Mandatory Idempotency & Retry Contract (v3.2.6 / H3)
- **Required on all mutating endpoints:** `/act`, `/interact`, `/voice/tool-call`, `/clip`, `/hud`, `/safety` (`action != "status"`), `/approval/request`, and `/approval/decide` require an `idempotency_key` (body field, `call_id` alias, or `Idempotency-Key` header). Missing keys return HTTP `400` (`idempotency_key_required`). Read-only endpoints remain exempt.
- **Durable tombstones (24 h, max 8,192):** Persisted in owner-only `idempotency-<port>.jsonl` even in non-strict mode so evicted or post-restart replays are refused (`409 idempotency_key_evicted_tombstone`) rather than re-executed.
- **WAL `INTENT` recovery:** Recovered unresolved `INTENT` entries map to `outcome_unknown` (`409 outcome_unknown`) and refuse automatic re-execution until an Admin runs `POST /audit/reconcile`.
- **Safe client retries:** `MachDiveClient`, `AsyncMachDiveClient`, and `AsyncToolDispatcher` generate UUIDv4 keys per logical mutating call, check `GET /tx/status?idempotency_key=...` before retrying any timeout/connection-reset/5xx-without-body failure, and respect bounded `Retry-After` on `429`.

Queries to `GET /tx/status` require `Operator` minimum (`Observer` receives `403`); `Operator` cannot read `Admin`-scoped transactions. Entries belonging to an earlier `token_epoch` are marked `stale_epoch: true` for Admin inspection and cannot be replayed (H2).

---

## 3. Local IPC Fast Path

`machdive daemon` exposes an owner-only local IPC endpoint alongside loopback TCP (`127.0.0.1:17420`, `.tcp_nodelay(true)`):
- **Windows:** `\\.\pipe\machdive-<port>-<nonce>` (128-bit random nonce) with owner-only SDDL `D:P(A;;GA;;;<USER_SID>)`, `first_pipe_instance(true)`, and `reject_remote_clients(true)`.
- **Linux / macOS:** `~/.machdive/machdive-<port>-<nonce>.sock` with `0600` permissions, symlink rejection, and `SO_PEERCRED` verification.

The daemon records `ipc_path`, `daemon_pid`, and `daemon_exe` in `~/.machdive/session.json` (preserved across session refresh/rotation) and fails closed on startup if IPC binding fails unless `--allow-no-ipc` is passed. `python/machdive/client.py` uses ONLY `ipc_path` from `session.json` (never deriving predictable names unless `insecure_ipc_name=True`), verifies server PID, token user SID, and canonical executable path (or Unix `SO_PEERCRED`) before sending any bearer token, and verifies unauthenticated `GET /session/whoami` on TCP loopback. It never silently falls back to TCP on identity mismatch (H1). Both transports execute the **exact same Axum `Router`**, keeping `host_origin_guard`, RBAC, rate limits, privacy redaction, and strict-audit WAL identical.

### Session Epoch Invalidation, Keyboard Target Gate & Physical Approvals (H2, H4, H5)
- **H2 (Epoch Invalidation):** Rotating or revoking sessions atomically bumps `token_epoch`, aborts in-flight batches and `Type` chunks, closes `/ws/live`, `/stream/mjpeg`, and `/ws/voice` streams (`1008 session_epoch_changed`), clears pending/approved tokens and the physical latch, and marks older idempotency keys `stale_epoch`. `POST /session/revoke` is idempotent.
- **H4 (Keyboard Target Gate):** `Type`, `Paste`, `Press`, `KeyDown`, and `KeyUp` all pass through `verify_input_target()` requiring an exact case-insensitive `target_process` (step-level or batch-level; HTTP `400` if missing unless `--allow-untargeted-input`). Window titles (`target_app`) are untrusted narrowing hints only. Sensitive terminals/elevation tools (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `wt.exe`, `WindowsTerminal.exe`, `conhost.exe`, `consent.exe`, `LogonUI.exe`, `CredentialUIBroker.exe`, `mmc.exe`, `regedit.exe`, `taskmgr.exe`) and system shell combos (`Win+*`, `Alt+Tab`, `Alt+F4`, `Ctrl+Shift+Esc`, `Alt+Space`, `Alt+Esc`, `Ctrl+Esc`) require approval; higher-integrity targets are blocked.
- **H5 (HUD-Bound Physical Approvals):** Enabled **by default** (`default_sensitive`) for `Type`, `Paste`, sensitive-target keyboard steps, `Launch`, and destructive/shell batches. `Ctrl+Alt+Shift+Y`/`N` binds strictly to the currently displayed request ID, summary hash, and steps fingerprint (15s single-use window). Use `--require-physical-approval` for `always`, or audited dev opt-out `--no-physical-approval` for `disabled_dev`.

---

## 4. Voice Bridges, Audio & Configuration Reference

> Voice status: **first experimental real-time voice layer, provider-agnostic by design.**

### Audio Sample Rates & Playback Sinks
- **OpenAI Realtime GA (`bridges/openai_realtime_bridge.py`):** 24 kHz mono PCM16 input and output.
- **Gemini Live (`bridges/gemini_live_bridge.py`):** 16 kHz PCM16 input / 24 kHz PCM16 output (resampled automatically by `resample_pcm16_mono` when mismatched with sink rate).
- **Output Sinks:**
  - Windows default: `WinMMWaveOutSink` (`winmm.dll`, `<10 ms` `waveOutReset` on barge-in).
  - Linux / macOS default: `SubprocessAudioOutSink` (`experimental`).
  - Testing: `FakeAudioOutSink` / `AsyncQueueAudioIO`.
- **Buffering & Barge-In:** `FFmpegAudioIO` uses a bounded `queue.Queue(maxsize=64)` with head-drop backpressure and generation-stamped flush on barge-in or shutdown (queued stale audio chunks are dropped immediately).
- **Platform Microphone Backends (`detect_ffmpeg_input_backend("auto")`):**
  - Windows: `dshow`
  - macOS: `avfoundation` (`experimental`)
  - Linux: `pulse` (when `pactl` or `PULSE_SERVER` is present) or `alsa` (`experimental`)

### Transcript Policies
`AsyncTranscriptWriter` accepts `policy`:
- `best_effort` (default): persists turns asynchronously, records redacted failure count and last error class in `BridgeHealth` without blocking voice turns.
- `required`: surfaces persistence failure immediately as degraded/failed bridge health.

### Environment Variables
| Variable | Used By | Purpose |
| :--- | :--- | :--- |
| `MACHDIVE_ADMIN_TOKEN` | Daemon / CLI / SDK | Out-of-band Admin bearer token (never stored in `session.json`). |
| `MACHDIVE_BIN` | Python SDK / Tests | Explicit path to the native `machdive` binary. |
| `OPENAI_API_KEY` | OpenAI bridge / Daemon | Permanent OpenAI API key (never sent to browser JS, URLs, or CLI argv). |
| `GEMINI_API_KEY` | Gemini bridge / Daemon | Permanent Gemini API key (sent via `x-goog-api-key` header only). |
| `GEMINI_LIVE_MODEL` | Gemini bridge | Override default GA model (`models/gemini-live-1`). |
| `GEMINI_LIVE_URL` | Gemini bridge | Override default `BidiGenerateContent` WebSocket endpoint (strict `wss://`, host allowlist, no `?key=`/`token=`). |
| `MACHDIVE_OPENAI_API_BASE` | Daemon ephemeral minting | Override OpenAI API base URL (e.g., local test/proxy). |
| `MACHDIVE_GEMINI_API_BASE` | Daemon ephemeral minting | Override Gemini API base URL (e.g., local test/proxy). |

---

## 5. Migration Guide (`v3.2.1` -> `v3.2.2`)

1. **`/ws/live` Clients:** Clients that previously sent ignored text/binary frames will now receive a `protocol_error` JSON message and close code `1003` or `1008`. Remove arbitrary inbound frames and use only `ping` and `set_fps`.
2. **Retrying Action Clients:** Pass a stable `idempotency_key` on `act` / `voice_tool_call` requests. On HTTP `503` (`AuditFinalizationFailed`), query `GET /tx/status` before deciding whether to retry or ask an Admin to run `POST /audit/reconcile`.
3. **Custom Audio Adapters:** `FFmpegAudioIO` now plays output audio to a real OS sink and caps buffering at `max_output_chunks=64`. Use `AsyncQueueAudioIO` with `FakeAudioOutSink` for headless unit tests.
4. **Session Files:** `~/.machdive/session.json` now includes an optional `ipc_path` field. Existing readers that ignore unknown JSON keys remain compatible.

---

## 6. Troubleshooting

- **Voice Bridge Health (`BridgeHealth` / `POST /voice/health` / Cockpit `bridgeHealthLine`):** Inspect per-component states (`provider`, `mic_input`, `speaker_output`, `transcript_persistence`, `tool_dispatch`), `reconnect_count`, `queue_depth`, and redacted `last_error`.
- **Microphone / FFmpeg Errors:** Ensure `ffmpeg` is on `PATH` and verify the selected OS backend (`dshow` / `pulse` / `alsa` / `avfoundation`). Startup errors are reported in `BridgeHealth` instead of returning silent `None`.
- **HTTP `429` Throttling:** `AsyncToolDispatcher` backs off exponentially with jitter and honors `Retry-After` on **safe read-only calls only**. Non-idempotent mutations are never retried blindly.
- **HTTP `503` `AuditFinalizationFailed`:** A sensitive action may have executed before WAL finalization failed. Query `GET /tx/status?tx_id=<id>` (or `?idempotency_key=<key>`), inspect `GET /audit`, and have an out-of-band Admin run `POST /audit/reconcile`.
- **HTTP `503` Privacy Suppressed:** Window enumeration failed or masks exceeded `250 ms`. Inspect `/status` (`privacy_healthy`, `privacy_errors`, `privacy_mask_age_ms`, `privacy_last_error`). Frames remain zeroized until mask refresh succeeds.
- **Local IPC Unavailable:** `client.py` automatically falls back to `http://127.0.0.1:<port>` with `TCP_NODELAY`. Verify the daemon is running and `~/.machdive/session.json` contains a matching `ipc_path`.
