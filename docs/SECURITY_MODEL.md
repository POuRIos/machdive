# Security, Threat Model, Privacy & Idle Lifecycle (MachDive v3.2.4 "Sentinel Velocity")

## 1. Explicit Threat Model
- **Protected Assets:** Out-of-band `admin` control, human physical input authority, sensitive desktop window pixels/metadata, clip output paths, and executable launch integrity.
- **In Scope:**
  - **Trusted local user** operating MachDive locally.
  - **Potentially prompt-injected or untrusted AI agent** communicating over MCP stdio, HTTP, or `session.json`.
  - **Untrusted desktop / web content** (e.g., spoofed popup titles attempting to trigger visual reflexes).
  - **Browser-based cross-site / DNS-rebinding attacks** targeting loopback port `17420`.
- **Explicitly Out of Scope:**
  - A malicious local process running as the **same OS user with arbitrary memory/Win32 privileges** (which could bypass any same-user desktop tool directly via OS APIs). MachDive provides defense-in-depth privilege separation so an agent limited to MCP tools or `session.json` cannot escalate to Admin or self-approve destructive actions.

## 2. Out-of-Band Admin Isolation & Renewable Sessions
- **`session.json` NEVER stores `admin_token`:** Only `observer`, `operator`, and `refresh_token` are written to `~/.machdive/session.json` (atomically via `MoveFileExW` on Windows / `rename` on Unix without deleting the prior file first).
- **Fail-Closed Owner-Only ACLs:** ACL restriction and post-write verification (`icacls /inheritance:r` on Windows rejecting `Everyone`, `BUILTIN\Users`, `Authenticated Users`, and any inherited or non-owner ACE; `0700`/`0600` on Unix) run **before** writing secret bytes and again on the final file. Any ACL failure aborts session persistence.
- **Admin Token Delivery:** Provided out-of-band via `MACHDIVE_ADMIN_TOKEN` env var (or emitted once to `stderr` when `--print-admin-token` is passed).
- **Sliding Renewal, Idle Recovery & Failure-Atomic Persistence:** Active `observer`/`operator` tokens slide forward within `--max-session-secs` (default 7 days). If TTL expires during long idle, `POST /session/refresh` rotates `observer`/`operator`/`refresh_token` without Admin intervention and NEVER reveals or alters `admin_token`. Both refresh and rotation use transactional `prepare_refresh`/`prepare_rotate` -> atomic persist -> `commit_prepared` (with `rollback` on post-commit WAL failure), verified across 7 fault-injection modes (`SessionFaultMode`), so persistence errors never revoke the prior valid token.
- **Owner-Only Local IPC Security (`daemon/ipc.rs`):** The local IPC fast path (`\\.\pipe\machdive-<port>` on Windows with SDDL `D:P(A;;GA;;;<USER_SID>)` + `reject_remote_clients(true)` + RAII `LocalFreeGuard(usize)`; `~/.machdive/machdive-<port>.sock` `0600` rejecting symlinks on Unix) serves the **exact same Axum `Router`** — preserving `host_origin_guard`, RBAC, rate limits, privacy redaction, and strict-audit WAL identically to loopback TCP.
- **Minimal `/health`:** Returns strictly `{"ok": true}` without leaking backend, port, or frame metadata unauthenticated.
- **Zeroization & Constant-Time Auth:** Powered by the `zeroize` crate (`Zeroizing<String>`) and constant-time comparison (`ct_eq`). Query-string `?token=` is rejected with `401`. Browser streams exchange Bearer auth for single-use 30-second tickets.

## 3. Out-of-Band Human Approval & Destructive Action Gates
- **`allow_destructive` Removed from MCP:** Agents using MCP (`machdive_act`, `machdive_reflex`) cannot see or pass `allow_destructive`.
- **No Operator Self-Approval:** `Operator` requests with `allow_destructive: true` on `close_window`, non-allowlisted `launch`, or canonical destructive key combos (including held-key sequences) are rejected with `403 Forbidden`.
- **Single-Use SHA-256 Approval Tokens with Untruncated Preview:** Operators call `POST /approval/request` with exact steps; `GET /approval/pending`, `machdive approve --list` / `<id>`, and the Sentinel Cockpit UI display the **100% untruncated** `steps_preview` (exact commands, args, target windows, combos, complete `text`/`paste` payloads with `text_len`, `text_bytes`, `text_sha256`, and `truncated: false`, coordinates), `reason`, and full 64-char SHA-256 hash using XSS-safe `textContent` rendering. In the Cockpit UI, payloads over 240 chars render in an expandable `<details>` element, and **"Approve Exact Hash"** remains disabled until every long payload is expanded. `ApprovalStore::decide` and `fallback_daemon.py` both reject `approve=true` fail-closed (`422 Unprocessable Entity`) if any step carries `truncated: true`. The returned token is single-use, expires in 60s, and is cryptographically bound to the SHA-256 hash of those exact steps.

## 4. Physical vs Synthetic Input Separation (Low-Level Hardware Hooks)
- On Windows, every MachDive `SendInput` event is tagged with `dwExtraInfo = MACHDIVE_INPUT_MAGIC` (`0x4D445633`) and verified against `SendInput`'s returned event count (reporting explicit UIPI/elevated-target errors on short writes).
- Dedicated `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks ignore injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED` or matching magic):
  - **Physical `ESC`** immediately latches emergency stop (agent's own synthetic `ESC` does NOT false-trigger).
  - **Physical `Ctrl+Alt+Shift+R`** clears emergency stop without requiring an Admin token on disk.
  - **Workstation Lock (`OpenInputDesktop`):** Strictly fail-closed — `OpenInputDesktop` failure, `GetUserObjectInformationW` failure, empty names, or unrecognized desktop names return `unknown`/`locked` and block `/act` and `/reflex`.
  - **Degraded Hook Posture:** Failed hook thread spawns or `SetWindowsHookExW` errors are recorded, retried up to 3 times with cooldown, surfaced as `security_posture: "degraded"` / `hardware_hooks_degraded: true`, disable visual reflexes, and block non-Admin synthetic `ESC` injection.

## 5. Ingress Privacy Redaction, Allowlist Mode & OS Limits
- **Multi-Monitor & Mixed-DPI Coordinate Alignment:** Every captured frame carries its virtual-desktop monitor origin `(origin_x, origin_y)`, refreshed live via `GetMonitorInfoW` on every acquire (with automatic backend rebuild if a monitor disconnects, resizes, or changes DPI). `list_displays` reports real per-monitor DPI scaling via `GetDpiForMonitor(MDT_EFFECTIVE_DPI)`. Window rectangles, cursor overlays, and UIA elements are translated into frame-local coordinates before in-RAM ingress redaction (`apply_privacy_masks_in_frame` / `apply_allowlist_mask_in_frame`) across primary, secondary, mixed-DPI, dynamic-shift, and border-straddling windows.
- **Blocklist Limitation (Honest Scope):** Blocklist redaction matches window titles and process names only — NOT pixel or OCR content. Unrecognized sensitive windows may not match the blocklist; for high-sensitivity environments, use **`--privacy-mode allowlist`**, which masks the entire desktop outside explicitly allowed windows.
- **Expanded Default Blocklist:** Password managers, 2FA authenticators, crypto wallets, banking keywords, private browsing, credential managers, and common secret/key titles.
- **Opt-In Allowlist Mode:** `--privacy-mode allowlist --privacy-allowlist "app1,app2"` masks the entire desktop outside explicitly allowed windows.
- **Drag-Safe Padding:** Masked rectangles are padded by `16 px` and held in a `250 ms` trail to minimize edge leakage while dragging sensitive windows.
- **MachHUD Exclusion:** MachDive sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on its own overlay window. *OS Limitation:* Windows does not allow external processes to set `WDA_EXCLUDEFROMCAPTURE` on foreign windows without injection, so foreign windows rely on fast in-RAM ingress masking.
- **Cross-Platform Capture Hygiene:** Linux (`experimental`) captures directly via stdout pipes (`grim -t png -` / `import png:-`) with unique `0600` zero-wiped temp fallback for `scrot`; macOS (`experimental`) uses unique `0600` zero-wiped temp files inside `~/.machdive/tmp` (never fixed `/tmp` paths).

## 6. Hardened Launch, Clip Paths, Visual Reflexes & Audit Log
- **`LaunchPolicy`:** Resolves executables to canonical full paths on disk, rejects embedded arguments/whitespace, expands shell/LOLBin blocklist (`cmd`, `powershell`, `pwsh`, `python`, `node`, `wsl`, `certutil`, `msiexec`, `curl`, `bash`, etc.), and matches `--launch-allowlist` strictly by **canonical full path** (never basename-only).
- **`validate_clip_path`:** Rejects UNC (`\\`), extended (`\\?\`), ADS (`:`), NUL, `..`, non-`.mp4`, symlinks (including **broken/dangling symlinks** via `symlink_metadata`), and Windows reparse points, verifying canonicalized ancestors before and after directory creation. FFmpeg encodes into a unique staging file created with `create_new(true)` before atomically finalizing the target path.
- **Visual Reflex Hardening:** Single-shot (`max_fires = 1`), rejects `allow_destructive`, `launch`, `close_window`, and destructive combos unconditionally, disabled whenever hardware hooks are degraded, supports exact `process_name` matching for `window_appear`, and audits every arm/fire/reject/timeout.
- **Structured Audit Log & Explicit 4-Tier Audit Model (`GET /audit` / `machdive_audit`):**
  1. **Tier 1 — In-Memory Ring Audit (default):** Bounded 512-entry volatile ring (`persisted: false`; never logs tokens or sensitive secrets).
  2. **Tier 2 — Persistent JSONL Audit (`--audit-log <path>`):** Best-effort append attempting `write` + `flush` + `sync_data` before inserting into the in-memory ring; sink failures increment `audit_write_errors`, set `audit_degraded: true`, and mark `security_posture: "degraded"`.
  3. **Tier 3 — Durable Write-Ahead Strict Audit (`--audit-log <path> --strict-audit`):** Enforces owner-only ACLs on the audit file (never rewriting pre-existing parent directory ACLs, rejecting filesystem roots and OS system directories, and allowing `SYSTEM`/`Administrators`/`OWNER RIGHTS` on pre-existing parent dirs), reconstructs full WAL state on startup (I/O read failure fails closed; malformed/truncated lines set `integrity_degraded: true`), preserves monotonic `id`/`tx_seq` across restarts, and wraps every sensitive mutation (`approval_grant`, `session_rotate`, `session_refresh`, `safety_resume`, `add_blocklist`, `set_blocklist`, `set_allowlist`, `set_privacy_mode`, and destructive/`launch`/approval-consuming `/act` batches across HTTP, MCP, and voice) in a serialized `INTENT -> mutate -> COMMITTED|FAILED` WAL transaction with `flush()` + `sync_data()`. Any unresolved recovered or runtime `INTENT` keeps `degraded: true` and blocks sensitive operations until an out-of-band Admin reconciles it via `POST /audit/reconcile` (`AuditTxPhase::Reconciled`). Defensive `pause`, `deny`, `revoke`, and `stop` remain available when degraded.
  4. **Tier 4 — Tamper-Evident / Remote Append-Only Audit:** *Not implemented* (out of scope for same-user local files; a compromised local OS user could modify local JSONL logs).

## 6b. Atomic Privacy Policy Transitions, `policy_epoch` & Stress Verification
- Every `SafetyGuard` policy mutation (`add_blocklist`, `set_blocklist`, `set_allowlist`, `set_privacy_mode`) and monitor topology shift executes inside `transition_privacy_policy()`, which pauses frame publication, zeroizes/purges the ring buffer and observation caches, bumps the monotonic `policy_epoch`, updates policy, and refreshes masks synchronously before resuming publication.
- Every `FrameSlot` and cached image carries its `policy_epoch`; `/observe`, `/ws/live`, `/stream/mjpeg`, `/clip`, and `machdive_clip` reject or purge frames from obsolete epochs so stale pre-policy frames can never leak.
- Verified under barrier-forced concurrency stress tests (`privacy_epoch_monotonicity_under_2000_concurrent_transitions`, `barrier_forced_stale_epoch_frame_is_zeroized_and_suppressed` in `pipeline.rs`).

## 6c. `/ws/live` Protocol v2 Control Enforcement & Idempotent WAL Transactions
- **`/ws/live` Protocol v2:** Accepts only validated `ping` and `set_fps` (`2..=60`) JSON text messages. Binary frames (`1003`), malformed JSON (`1003`), unknown message types (`1003`), rate/size limit breaches (`>20/s` or `>4096 B`, `1008`), and unauthorized mutating control requests (`set_blocklist`, `set_allowlist`, `set_privacy_mode`, `pause`, `resume`, `act`, `reflex`, `safety`, `stop`, `approve`) return a structured `protocol_error`, emit an audit log entry for mutating attempts, and close with code `1008`.
- **Idempotent Action Transactions (`idempotency.rs`):** Provider `call_id` propagates as `idempotency_key` so retries (2/5/20x) return the stable prior result without re-executing desktop actions. Explicit lifecycle states (`prepared`, `executing`, `committed`, `finalization_failed`, `failed`, `result_delivered`) are queryable via `GET /tx/status`; strict-audit finalization errors after execution return HTTP `503` (`AuditFinalizationFailed`) with explicit transaction metadata.
- **Strict Provider Schemas:** OpenAI Realtime GA and Gemini Live tool declarations enforce `additionalProperties: false`, explicit bounds, discriminated step schemas, and zero `allow_destructive` (server-side validation remains authoritative).

## 6d. Voice Interaction & Provider Bridge Security
- **TTS Command-Injection Hardening (`python/machdive/voice.py`):** Windows SAPI TTS uses a constant UTF-16LE `-EncodedCommand` script reading untrusted text strictly from UTF-8 `stdin`, preventing PowerShell smart-quote or injection attacks from window titles or replies.
- **Observer Secret Redaction & Role Cap:** Raw `type`/`write`/`paste` payloads are redacted in `ConversationStore`, `InteractResponse`, and `/ws/voice` broadcasts. `approval_request` embedded in `/interact` and `/voice/tool-call` responses exposes metadata only (`request_id`, `steps_hash`, `step_count`, `state`, `expires_in_secs`, `reason`); untruncated `steps_preview` remains strictly inside Admin-only `GET /approval/pending`. Voice execution is capped at `Role::Operator`.
- **Push-to-Talk & Emergency Phrase Hardening:** Cockpit defaults to Push-to-Talk (with an explicit notice that browser Web Speech STT may use vendor cloud servers). Ambient single-word `"stop"` does not trigger emergency pause; voice emergency pause requires multi-word phrases (`"emergency stop"`, `"machdive stop"`). Voice `type`/`paste`/`press` intents route through out-of-band human approval.
- **Modern Provider Transports & Ephemeral Credentials:**
  - **OpenAI Realtime GA (`bridges/openai_realtime_bridge.py` & Cockpit WebRTC):** Uses GA endpoint without `OpenAI-Beta` header, `session.type = "realtime"`, nested `audio.input`/`audio.output` (PCM16 24 kHz), and server-minted ephemeral client secrets (`POST /v1/realtime/client_secrets` via `POST /voice/provider/ephemeral`).
  - **Gemini Live (`bridges/gemini_live_bridge.py` & Cockpit WS Audio):** Uses `BidiGenerateContent` with `x-goog-api-key` header (never `?key=` URL query strings), `realtimeInput.audio`/`video`, and server-minted ephemeral `auth_tokens`.
  - Permanent provider API keys never touch browser JS, URL query strings, logs, or CLI argv (`curl --config -` over stdin). All provider tool calls route through `/voice/tool-call` with RBAC, SafetyGuard, approval, and strict-audit enforcement.

## 7. Release Integrity & Signing Posture
- **Provided:** `SHA256SUMS.txt`, `PROVENANCE.json`, GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance@v2`), strict no-`--clobber` release workflow failing if a tag release already exists, and **GitHub Immutable Releases** enabled on the repository.
- **Not Yet Implemented:** Developer GPG Git commit/tag signing and Windows Authenticode EV code signing.

## 8. Lazy / Idle Mode Behavior Checklist
1. **Definition:** Tool-inactivity idle (no visual tool call, `CaptureLease`, or stream subscriber for `--idle-stop-secs`), NOT "user away from PC".
2. **Reflex/Watch Leases:** Active `machdive_reflex` and `machdive_watch` hold an RAII `CaptureLease` so capture never stops while waiting.
3. **Privacy Cache on Wake:** `window_cache` refreshes **synchronously before frame #1** on every wake (never stale) and within `33 ms` while active.
4. **Token Lifecycle:** Handled via sliding renewal + `POST /session/refresh` without manual Admin intervention after idle.
5. **Memory Release:** Ring buffers and recycled BGRA pool are zeroized and dropped (`clear_and_zeroize()`) when parked (`0.0 MB` idle).
6. **Safety Watchdog:** `machdive-safety-watch` and Win32 low-level hooks **stay active** during idle so physical `ESC` is never missed.
7. **Workstation Lock:** Idle never weakens authorization; locked desktops fail closed on input actions.
8. **Verification:** Covered by unit and live tests (concurrent wake burst, active reflex past idle timeout, idle -> active -> idle -> re-wake).
