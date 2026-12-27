---
name: machdive
description: >
  Operate any desktop application in real time with MachDive v3.2.6 ("Sentinel Trust"): a lazy, on-demand
  60 FPS Windows.Graphics.Capture (WGC) GPU video ring buffer with auto-idle stop (0% idle GPU &
  automatic border dismissal), random-nonce verified local IPC fast path, atomic `token_epoch` invalidation,
  mandatory `idempotency_key` deduplication with 24 h tombstones, 8-core DRI/RST parallel JPEG with fallback,
  unified `target_process` gate for ALL keyboard ops (`Type`/`Paste`/`Press`/`KeyDown`/`KeyUp`),
  Hybrid SHA-256 + Ed25519 approval & WAL signing, default HUD-bound physical approvals (`Ctrl+Alt+Shift+Y/N`),
  active `VK_F24` + 0 px mouse low-level hook probe, native Win32 ACLs,
  failure-atomic session refresh, idempotent WAL strict-audit transactions (`GET /tx/status`), atomic
  `policy_epoch` privacy redaction (blocklist or allowlist mode), DeltaPatch & Foveal Delta Vision, optical
  event timeline, single-shot visual reflexes (`machdive_reflex`), security audit log (`machdive_audit`),
  unified typed/voice interaction (`machdive_interact` with real speaker playback, `BridgeHealth`, strict
  `wss://` OpenAI Realtime GA & Gemini Live GA `models/gemini-live-1` handshake-gated bridges), `/ws/live`
  protocol v2 video streaming, and atomic `ReflexBus` batches.
  Use whenever an AI agent needs to see, watch, stream, or control the desktop: click, drag,
  scroll, type/paste, react instantly to popups/animations, export fast H.264 MP4 clips, or manage
  windows. Triggers on: "control mouse", "control keyboard", "desktop automation", "computer use",
  "click button", "fill form", "watch screen", "live video", "delta patch", "foveal observe",
  "machdive", "visual reflex", "record screen clip", or any GUI task.
---

# MachDive v3.2.6 ("Sentinel Trust") — Hardened Live-Video & Voice Desktop Control

MachDive v3.2.6 is a **lazy, on-demand 60 FPS GPU video engine on Windows** (`Windows.Graphics.Capture` -> DXGI -> GDI fallback, 8-core `DRI`/`RST` parallel JPEG, random-nonce verified local IPC Named Pipe fast path with native Win32 ACLs) with **experimental non-60-FPS capture on Linux (RAM stdout pipes + `0600` Unix socket IPC) and macOS (private `0600` zero-wiped temp files)**, plus the **first experimental real-time voice layer, provider-agnostic by design** (real speaker playback via WinMM/subprocess sinks, bounded 64-chunk output queue, `BridgeHealth` / `POST /voice/health`, strict `wss://` OpenAI Realtime GA & Gemini Live GA `models/gemini-live-1` handshake-gated bridges). It starts idle (`--idle-stop-secs 20` default in `mcp` mode), uses zero GPU while idle, drops the Windows capture border automatically, enforces out-of-band Admin isolation + Hybrid `SHA-256 + Ed25519` signing, and provides **12 universal MCP tools**.

## Core Mental Model: The Live-Video Reactive Loop

1. **Zero Idle Cost & On-Demand Capture (`mcp` mode)**
   - `machdive mcp --fps 60 --role operator --idle-stop-secs 20` responds immediately to `initialize`, `tools/list`, `machdive_status`, `machdive_windows`, `machdive_audit`, `machdive_hud`, and `machdive_safety` **without opening a WGC capture session**.
   - Visual tools (`machdive_observe`, `machdive_watch`, `machdive_reflex`, `machdive_events`, `machdive_clip`, or `machdive_act` with visual waits) wake capture on demand and synchronously refresh privacy masks before frame #1.
   - After `--idle-stop-secs` of inactivity with no active `CaptureLease` or stream subscriber, the WGC session closes, the ring buffer is zeroized and freed (`0.0 MB` idle), and the hardware safety watchdog stays armed.

2. **Perceive Without Polling (`machdive_events` + `delta_patch` / `foveal`)**
   - Call `machdive_events(since_id=N)` to inspect live optical events (`window_focus_changed`, `popup_appeared`, `region_mutated`, `motion_started`, `ui_settled`, `reflex_fired`) with zero image decoding.
   - Use `machdive_observe(mode="delta_patch")` for a 1:1 native-resolution crop of changed pixels, `foveal` for peripheral overview + 1:1 crop, or `filmstrip` for 4-6 temporal keyframes.

3. **Delegate Safe Single-Shot Loops (`machdive_reflex`)**
   - Arm `machdive_reflex` for non-destructive reactions inside the live GPU loop (prefer `process_name` over spoofable title substrings):
     ```json
     {
       "trigger": { "kind": "window_appear", "process_name": "notepad.exe" },
       "then_steps": [
         { "op": "focus", "app": "Notepad" },
         { "op": "paste", "text": "Fired by live WGC visual reflex!", "enter": true, "target_process": "notepad.exe" }
       ],
       "timeout_ms": 5000
     }
     ```
   - Visual reflexes are single-shot (`max_fires = 1`) and unconditionally reject `launch`, `close_window`, and destructive combos.

4. **Stream True Live Video (`/ws/live` Protocol v2 or `machdive_clip`)**
   - Connect to `ws://127.0.0.1:17420/ws/live?frames=1&fps=30&mode=delta` using `Authorization: Bearer <token>` or a single-use 30s ticket from `POST /auth/ws-ticket` (query-string `?token=` is rejected).
   - Outbound telemetry includes `protocol_version: 2`, `stream_seq`, `policy_epoch`, `frame_available`, `frame_missing_reason`, and `stale`. Allowed inbound messages are `ping` (`pong`) and `set_fps` (`2..=60`); binary, malformed, unknown, or mutating control frames return `protocol_error` and close (`1003`/`1008`).

## MCP Tools (12 Total — `stdio` & HTTP `/mcp`)
- `machdive_status` — Capture state (`active`/`idle`), backend, FPS, ring depth/memory, `last_wake_ms`, `hardware_hooks_active`, `workstation_locked`, `privacy_mode`, `audit_degraded`, `unresolved_audit_transactions`, role, TTL & safety state.
- `machdive_observe` — `delta_patch` | `foveal` | `filmstrip` | `annotated` | `full` | `telemetry_only`, plus optional `region: {x, y, w, h}` for ultra-fast 1:1 ROI chart/orderbook scanning.
- `machdive_events` — Live optical event timeline (`since_id`, `limit`).
- `machdive_audit` — Structured security & control audit log (`since_id`, `limit`).
- `machdive_reflex` — Single-shot closed-loop visual trigger -> safe `ReflexBus` execution.
- `machdive_watch` — Async wait (`settle` | `motion` | `region_change` using exact 16x16 tile-mask intersection).
- `machdive_act` — Up to 64 atomic steps. Destructive actions **cannot** be self-approved; pass an out-of-band human `approval_token` when required.
- `machdive_clip` — Fast H.264 MP4 micro-clip from ingress-redacted RAM ring buffer.
- `machdive_windows` — Cached displays, redacted windows, and optional UIA elements.
- `machdive_hud` — Transparent click-through desktop overlay (`MachHUD`, excluded from capture via `WDA_EXCLUDEFROMCAPTURE`).
- `machdive_safety` — Pause/status/add_blocklist (`resume`, `set_blocklist`, `set_allowlist`, & `set_privacy_mode` require out-of-band `admin` or physical `Ctrl+Alt+Shift+R`; all policy mutations bump `policy_epoch` and atomically invalidate stale frames).
- `machdive_interact` — Unified typed or voice conversational turn on the same session, RBAC (capped at `Operator` for voice), approval store (metadata-only responses; raw `type`/`paste` payloads redacted from `Observer`), and strict-audit engine.

## Security & Privacy Rules
- `admin_token` is **never** stored in `~/.machdive/session.json` (`MACHDIVE_ADMIN_TOKEN` env var or `--print-admin-token`).
- `allow_destructive` is removed from MCP schemas; `Operator` self-approval is rejected with `403`. Use out-of-band approval (`POST /approval/request` -> human `POST /approval/decide` or `machdive approve <id>`).
- Strict Audit (`--strict-audit`) uses serialized write-ahead WAL transactions (`INTENT -> mutate -> COMMITTED|FAILED`), full startup recovery with monotonic IDs, idempotent `call_id -> idempotency_key` deduplication (`GET /tx/status`), HTTP `503` `AuditFinalizationFailed` reporting, and Admin-only reconciliation (`POST /audit/reconcile`).
- Session refresh/rotation is failure-atomic (persist-before-commit with rollback) and atomically bumps `token_epoch`, closing old streams and clearing approvals/latches (H2). Local IPC uses random 128-bit nonces (`\\.\pipe\machdive-<port>-<nonce>` / `~/.machdive/machdive-<port>-<nonce>.sock`) with server PID/SID/exe and `SO_PEERCRED` verification plus TCP `/session/whoami` (H1).
- All keyboard ops (`Type`, `Paste`, `Press`, `KeyDown`, `KeyUp`) require exact `target_process` (H4); sensitive/terminal targets and system shell combos require approval. Default HUD-bound physical confirmation (`Ctrl+Alt+Shift+Y/N`) is enabled for sensitive/destructive/launch batches (H5).
- Windows low-level hooks (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`) distinguish physical `ESC` and `Ctrl+Alt+Shift+R` from synthetic `SendInput` (`MACHDIVE_INPUT_MAGIC`), backed by an active `VK_F24` + 0 px mouse probe (M1). Locked desktops fail closed.
- Privacy masking supports expanded default blocklist (`27` keywords) and opt-in `--privacy-mode allowlist --privacy-allowlist "..."`, with `16 px` drag-safe padding and atomic `policy_epoch` invalidation across HTTP, WS, MJPEG, and clip endpoints.

## References
- [references/architecture.md](references/architecture.md)
- [references/mcp-tools.md](references/mcp-tools.md)
- [references/reflex-batch-spec.md](references/reflex-batch-spec.md)
- [references/agent-integrations.md](references/agent-integrations.md)
- [references/safety-privacy.md](references/safety-privacy.md)
