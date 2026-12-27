<p align="center">
  <img src="assets/hero-banner.png" alt="MachDive v3.2.4 Sentinel Velocity — Ruthless Audit Hardening (A-01–A-14), Local IPC & Parallel JPEG" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/POuRIos/machdive/releases"><img src="https://img.shields.io/github/v/release/POuRIos/machdive?color=00e5ff&style=for-the-badge" alt="Release" /></a>
  <a href="https://github.com/POuRIos/machdive/actions"><img src="https://img.shields.io/github/actions/workflow/status/POuRIos/machdive/ci.yml?branch=main&style=for-the-badge" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=for-the-badge" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/security-Sentinel%20Velocity%20v3.2.4-f59e0b?style=for-the-badge" alt="Sentinel Velocity v3.2.4" />
  <img src="https://img.shields.io/badge/interaction-Voice%20%2B%20Typed-a855f7?style=for-the-badge" alt="Voice + Typed" />
  <img src="https://img.shields.io/badge/releases-SLSA%20Immutable-10b981?style=for-the-badge" alt="SLSA Immutable Releases" />
</p>

**MachDive v3.2.4 ("Sentinel Velocity")** is an open-source, **security-hardened live-video desktop vision, durable write-ahead strict-audit, and interactive desktop automation engine** featuring our **first experimental real-time voice layer, provider-agnostic by design** (with **OpenAI Realtime GA** WebRTC/WS and **Google Gemini Live `BidiGenerateContent`** bidirectional audio) — packaged as a native Rust binary, a **12-tool Model Context Protocol (MCP) server**, an owner-only local IPC + HTTP/1.1 keep-alive (`TCP_NODELAY`) Python SDK (sync & async), a clearly restricted experimental Python fallback, live binary WebSocket video (`/ws/live` v2) & voice streaming, and a **universal AI Agent Skill** (`SKILL.md`).

> **Note:** `v3.2.4` closes 14 additional ruthless security, privacy, deadlock, concurrency, and IPC audit findings (`A-01`–`A-14`) on top of `v3.2.2`'s `F-01`–`F-15` closure and 600s paired A/B performance release gate (`4.67x–141.10x` latency speedups, `6.06x` agent throughput, `0` errors vs `269,773`). See [Protocol, Configuration, Migration & Troubleshooting](docs/PROTOCOL_AND_TROUBLESHOOTING.md) for `/ws/live` v2, `/ws/voice`, local IPC, audio sinks, and idempotency details.

---

## Platform Support Matrix

| Platform | Status | Capture Backend | Notes |
| :--- | :---: | :--- | :--- |
| **Windows** | **Production** | `wgc_gpu_60fps` -> `dxgi_desktop_duplication` -> `gdi_bitblt_dib` | Lazy on-demand 60 FPS GPU pool, auto-idle stop (`0.0 MB` RAM), `WH_KEYBOARD_LL`/`WH_MOUSE_LL` hardware hooks, checked `SendInput`, `WDA_EXCLUDEFROMCAPTURE` HUD, `OpenInputDesktop` lock gate |
| **Linux** | *Experimental* | `linux_experimental_pipe` (`grim -t png -` / `import png:-`) | Non-60-FPS RAM stdout pipes; unique `0600` zero-wiped temp fallback for `scrot` |
| **macOS** | *Experimental* | `macos_experimental_screencapture` | Non-60-FPS capture via unique `0600` zero-wiped temp files inside `~/.machdive/tmp` |

---

## v3.2.2 vs v3.2.1 Paired A/B Release-Gate Benchmarks (`N = 35` + `600s` Sustained Load)

Measured by `python benchmarks/bench_v322_gate.py --warmup 5 --samples 35 --sustained-seconds 600` (self-measured, not an independent audit; identical host `windows` / `AMD64` / `8` logical CPUs / Python `3.13.7` / `1920x1080` / `wgc_gpu_60fps`, with ALL RBAC, ingress privacy redaction, hardware hooks, host/origin guard, and strict schema validation enabled on both runs). Full report: [`benchmarks/results/V3_2_4_BENCHMARK_REPORT.md`](benchmarks/results/V3_2_4_BENCHMARK_REPORT.md) | Raw JSON: [`benchmarks/results/v3.2.4-release-gate-benchmark.json`](benchmarks/results/v3.2.4-release-gate-benchmark.json).

<p align="center">
  <img src="assets/benchmark-comparison.png" alt="MachDive v3.2.2 vs v3.2.1 Paired A/B Benchmark Summary" width="96%" />
</p>

| Metric | v3.2.1 p50 | v3.2.2 p50 | v3.2.2 p95 | v3.2.2 p99 | Speedup | % of v3.2.1 | >=4x Gate |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `A_ttfa_bridge_ms` | 2.388 ms | **0.093 ms** | 0.150 ms | 0.160 ms | **25.54x** | 3.9% | PASS |
| `B_tool_dispatch_start_ms` | 3.162 ms | **0.048 ms** | 0.097 ms | 0.138 ms | **66.15x** | 1.5% | PASS |
| `C_tool_round_trip_ms` | 3.518 ms | **0.493 ms** | 0.622 ms | 0.666 ms | **7.13x** | 14.0% | PASS |
| `D_observe_to_decision_ms` (cold q=81) | 19.484 ms | **3.763 ms** | 4.548 ms | 5.591 ms | **5.18x** | 19.3% | PASS |
| `E_e2e_request_to_action_ms` (cold q=81) | 17.872 ms | **3.724 ms** | 4.626 ms | 4.807 ms | **4.80x** | 20.8% | PASS |
| `F_barge_in_stop_ms` | 3.781 ms | **0.027 ms** | 0.055 ms | 0.075 ms | **141.10x** | 0.7% | PASS |
| `G_stream_encode_ms` | 10.336 ms | **1.910 ms** | 2.908 ms | 3.351 ms | **5.41x** | 18.5% | PASS |
| `G_frame_age_ms` | 14.000 ms | **3.000 ms** | 20.000 ms | 21.000 ms | **4.67x** | 21.4% | PASS |
| `H_agent_cycles_per_sec` (`600s`) | 120.194/s | **728.759/s** | — | — | **6.06x** | — | PASS |
| `H_loop_lag_ms` (`600s`, 4ms probe) | 0.140 ms (p99: 4.016) | 0.159 ms | 0.578 ms | **0.946 ms** | 0.88x (idle p50) | 23.6% (p99) | **4.25x (p99)** |

- **Sustained `600s` reliability & resources:** `streamed_fps` `39.55 -> 45.23 FPS` (`1.14x`, 60 Hz display/WGC VSync ceiling); `dropped_frames` `177 -> 5` (`35.4x` fewer); `errors` `269,773 -> 0`; `peak_audio_queue_depth` `32,407 -> 512`; `WinMM waveOutReset` `[3.61, 8.52, 10.33, 9.47, 10.03] ms`; RSS `138.2 -> 532.2 MB` (v3.2.1) vs `235.9 -> 542.8 MB` (v3.2.2, bounded ~512 MB ring budget, zero leak); CPU (single-core equiv) `138.9% -> 125.4%`.

*(Single-version `N = 5` diagnostic breakdown from `benchmarks/bench_suite.py` remains archived in [`benchmarks/results/V3_BENCHMARK_REPORT.md`](benchmarks/results/V3_BENCHMARK_REPORT.md) and [`benchmarks/results/windows-live-benchmark.json`](benchmarks/results/windows-live-benchmark.json).)*

---

## Architecture

<p align="center">
  <img src="assets/architecture-diagram.png" alt="MachDive v3.2.4 Sentinel Velocity Architecture" width="96%" />
</p>

## What Changed in v3.2.4 ("Sentinel Velocity")
- **Untitled Window Redaction & UIA Root-Leak Fix (`A-01`):** Process-name-first window discovery keeps untitled sensitive popups redactable; `list_elements()` fails closed instead of falling back to `GetRootElement()`.
- **Audio Sink Deadlock/UAF & Parallel JPEG Panic-Safety (`A-02`, `A-03`):** Split `open()`/`_open_locked()` on `WinMMWaveOutSink` and `SubprocessAudioOutSink`, retained `WAVERR_STILLPLAYING` buffers, added explicit WinMM `argtypes`, and wrapped `run_parallel_strips` in `catch_unwind` + RAII `RemainingGuard` with upfront buffer validation.
- **Strict RBAC, Curl Config & Idempotency `409` (`A-04`, `A-05`, `A-06`, `A-09`, `A-10`):** `GET /tx/status` requires `Operator` with strict role isolation; ephemeral token minting validates `model`/`voice` and moves JSON body into escaped `Zeroizing` `--config -`; `idempotency_key` payload mismatch returns `409 Conflict` with RAII `TxCompletionGuard`/`VoiceTxGuard`; `/ws/voice` gates `interrupt`/`state` at `Operator` with rate/size/binary caps; desktop lock re-checked after `act_mutex` and per step.
- **Hardened IPC, Overlapped Pipe Timeouts & Live Health (`A-07`, `A-08`, `A-11`–`A-14`):** `MAX_IPC_CONNECTIONS=64`, graceful shutdown, Unix `0700` dir ACL check, overlapped Win32 Named Pipe timeouts with `CancelIoEx`, CRLF validation, chunked trailers, post-rename session restore, stricter cache reuse, fail-closed bridge video readers, live `bridge_health` broadcasts, and Cockpit `<canvas>` clear on privacy fail-closed.

## What Changed in v3.2.2 ("Sentinel Velocity")
- **Real Speaker Playback, Bounded Output Queue & Platform Mic Backends (`F-01`, `F-08`, `F-09`):** `WinMMWaveOutSink` (`winmm.dll`, `<10 ms` `waveOutReset`) and `SubprocessAudioOutSink` driven by a bounded `queue.Queue(maxsize=64)` with head-drop backpressure and generation-stamped barge-in flush. Platform-aware FFmpeg mic capture (`dshow` / `pulse` / `alsa` / `avfoundation`) and PCM16 resampling for OpenAI (24 kHz) and Gemini (16/24 kHz).
- **Failure-Atomic Session Refresh & Rotation (`F-02`):** Transactional `prepare_refresh`/`prepare_rotate`/`commit_prepared`/`rollback` with persist-before-commit and 7 `SessionFaultMode` fault-injection tests so failed persistence never revokes an active credential.
- **Non-Blocking Async Tool Dispatch & Backoff (`F-03`, `F-11`):** `AsyncToolDispatcher` and `AsyncMachDiveClient` isolate HTTP calls from provider event loops with bounded concurrency, per-tool deadlines, jittered exponential backoff + `429 Retry-After` on read-only calls only.
- **Strict Provider Schemas, `/ws/live` v2 & Staleness Safeguards (`F-04`, `F-05`, `F-12`):** `additionalProperties: false` discriminated schemas with fuzz tests; `/ws/live` `protocol_version: 2` (`stream_seq`, `frame_available`, `frame_missing_reason`, inbound `ping`/`pong` & `set_fps`, strict rejection with `protocol_error` + close codes `1003`/`1008` + audit logging).
- **End-to-End Idempotency, WAL Crash-Window Lifecycle & Observability (`F-06`, `F-07`, `F-13`, `F-15`):** `idempotency.rs` (`ActionTxLifecycle`, `call_id -> idempotency_key` dedup, `GET /tx/status`, HTTP `503` `AuditFinalizationFailed`), `AsyncTranscriptWriter` (`best_effort`/`required`), unified `BridgeHealth`, `POST /voice/health`, and Cockpit `bridgeHealthLine`.
- **Provider Contract & Barrier-Forced Privacy Stress Tests (`F-10`, `F-14`):** `tests/test_provider_contracts.py` (OpenAI Realtime GA & Gemini Live) and `pipeline.rs` barrier-forced concurrency tests (`2,000` transitions).
- **Performance Architecture:** 8-core `DRI`/`RST` parallel JPEG `StripPool` + fused direct-BGRA Foveal strips (`max_diff == 0`), owner-only local IPC (`\\.\pipe\machdive-<port>` / `~/.machdive/machdive-<port>.sock`) running the exact Axum security stack, `.tcp_nodelay(true)`, read-locked bearer auth, allocation-free rate-limit hit path, and static-screen cache-hit fix.

## What Changed in v3.2.1 ("Sentinel Live")
- **Full Strict-Audit WAL Recovery & Reconciliation (P0):** `reconstruct_wal_state()` fails closed on read errors, marks malformed/truncated JSONL records `integrity_degraded: true`, restores monotonic `id`/`tx_seq` across restarts, blocks ALL sensitive ops whenever any recovered or runtime unresolved `INTENT` exists, and exposes Admin-only `POST /audit/reconcile` (`AuditTxPhase::Reconciled`). Pre-existing audit parent directories are NEVER modified (roots/OS system dirs rejected outright).
- **Atomic Privacy Policy Transitions & Frame Invalidation (P0):** Monotonic `policy_epoch` stamped on every `FrameSlot` and `CachedImage`; `transition_privacy_policy()` pauses publishing, zeroizes/purges the ring & caches, and refreshes masks synchronously across `/observe`, `/ws/live`, `/stream/mjpeg`, `/clip`, and `machdive_clip` (plus monitor topology shifts).
- **Unified HTTP/MCP Safety Gates & Rate-Limit Hardening (P0):** Shared `execute_safety_action()` puts `add_blocklist`, `set_blocklist`, `set_allowlist`, `set_privacy_mode`, and `resume` under the exact same WAL strict-audit transaction gate on HTTP, MCP, and voice tool calls. Rate-limit keys hash `Authorization` rather than trusting `x-machdive-client`.
- **Voice Safety, TTS Hardening & Observer Redaction (P1):** Fixed Windows SAPI TTS command injection via constant UTF-16LE `-EncodedCommand` reading UTF-8 strictly from `stdin`; fixed UTF-8/punctuation parser slicing (`strip_ascii_prefix_ci`); redacted `type`/`write`/`paste` text from `ConversationStore` & `/ws/voice`; capped voice execution at `Role::Operator`; routed voice `type`/`paste`/`press` to human approval; required multi-word emergency pause phrases in voice mode; and defaulted Cockpit to Push-to-Talk with browser Web Speech cloud STT disclosure.
- **OpenAI Realtime GA & Gemini Live Modernization:** Removed legacy `OpenAI-Beta` header and `?key=` URL query strings; added bidirectional PCM16 audio, `speech_started`/`response.cancel` & `interrupted` barge-in, validated `/voice/tool-call` dispatch, `/voice/turn` transcript sync, and server-side ephemeral token minting (`POST /voice/provider/ephemeral` using `curl --config -` over stdin).

## What Changed in v3.2.0 ("Sentinel Live")
- **Durable Write-Ahead Strict Audit (P0/P1):** Two-phase `INTENT -> mutate -> COMMITTED|FAILED` WAL transactions with `flush()` + `sync_data()`, serialized under `strict_tx_mutex`, shared owner-only ACL enforcement/verification on every write (failing closed on insecure pre-existing files), startup crash recovery exposing unresolved `INTENT` records, and full coverage across `approval_grant`, `session_rotate`, `session_refresh`, `safety_resume`, `set_blocklist`, and destructive/`launch`/approval-consuming `/act` batches. Defensive `pause`, `deny`, `revoke`, and `stop` remain available.
- **Fail-Closed Privacy Redaction (P1):** Checked `try_list_windows()` (`EnumWindows`) suppresses and zeroizes frames on enumeration failure or stale masks (`> 250 ms`), returning HTTP `503` on `/observe` and exposing `privacy_healthy`, `privacy_errors`, `privacy_suppressed_frames`, and `privacy_mask_age_ms`.
- **Python Fallback Remediation & Capability Negotiation (P1):** Explicitly labeled `experimental_restricted_fallback` (no native hooks, rejects `--strict-audit` at startup). Fixed `/act` false success with whole-batch preflight returning HTTP `501` (`executed_steps: 0`) for unsupported ops and checked Win32 returns. `MachDiveClient` defaults to `allow_fallback=False` with `require_native_hooks` and `require_strict_audit`.
- **First Experimental Real-Time Voice Layer, Provider-Agnostic by Design:** Shared `ConversationStore` & intent parser (`voice.rs`), `/interact`, `/conversation`, `/voice/status`, `/voice/config`, `/ws/voice`, **12th MCP tool `machdive_interact`**, upgraded **Sentinel Live Cockpit** (Web Speech mic + AudioContext meter + barge-in TTS + typed console), and `machdive-py voice` / `interact`. Destructive voice intents automatically route to out-of-band human approval; `"pause"` immediately triggers barge-in + emergency pause.

## What Changed in v3.1.1 ("Sentinel Hardened")
- **Full Untruncated Approval Previews (P1):** `type` and `paste` payloads preserve 100% of text with `text_len`, `text_bytes`, `text_sha256`, and `truncated: false`. `ApprovalStore::decide` and `fallback_daemon.py` reject truncated previews (`422`), and Sentinel Cockpit disables **"Approve Exact Hash"** until every long payload `<details>` is expanded.
- **Strict Release Immutability (P2):** Removed `--clobber` from `.github/workflows/release.yml` and enabled **GitHub Immutable Releases** on `POuRIos/machdive` alongside `SHA256SUMS.txt`, `PROVENANCE.json`, and SLSA `actions/attest-build-provenance@v2`.
- **Per-Monitor DPI & Live Topology Refresh (P2):** Queries `GetDpiForMonitor` in `list_displays()` and refreshes monitor origins via `GetMonitorInfoW` on every capture acquire across `WgcState`, `DxgiState`, and `GdiState`, backed by mixed-DPI, dynamic-shift, and drag-trail pixel tests.
- **`--strict-audit` Fail-Closed Policy (P2):** Optional `--strict-audit` (requires `--audit-log <path>`) blocks sensitive approvals, rotations, `resume`, `set_blocklist`, and destructive/`launch` batches with HTTP `503` whenever the persistent JSONL sink is degraded, while keeping defensive `pause`, `deny`, `revoke`, and `stop` available.

## What Changed in v3.1.0 ("Sentinel Hardened")
- **Multi-Monitor Privacy Alignment (P1):** Captured frames carry their monitor origin `(origin_x, origin_y)` so window masks, cursor overlays, and UIA elements align across left, right, top, bottom, and border-straddling displays before entering the ring buffer. *(Note: `blocklist` matches titles/process names, not pixels/OCR; use `--privacy-mode allowlist` for high-sensitivity workflows.)*
- **Full Approval Previews & XSS-Safe Cockpit (P1):** Pending approvals expose full immutable `steps_preview` (exact commands, args, targets, combos, coordinates, `text`/`paste` payloads up to 2048 chars), `reason`, and full 64-char SHA-256 `steps_hash`, rendered via `textContent` in Cockpit and printed by `machdive approve --list` / `<id>`.
- **Fail-Closed Session ACLs, Atomic Replace & Lock Detection (P1):** `session.json` ACLs are applied and verified (rejecting inherited/broad ACEs) before writing secrets and after atomic `MoveFileExW` / `rename` replacement. `GetUserObjectInformationW` failures or unknown desktop names fail closed (`unknown`/`locked`).
- **Native Windows Security & SDK CI + Provenance Releases (P1):** `ci.yml` now executes `tests/test_security_and_reliability.py` (16 tests) and `tests/test_python_sdk.py` on Windows against the release binary; `.github/workflows/release.yml` produces `SHA256SUMS.txt`, `PROVENANCE.json`, and `actions/attest-build-provenance@v2` attestations.
- **Audit Sink Health, Broken Symlinks & Hook Posture (P2):** Surfaced `audit_degraded` / `audit_write_errors` / `security_posture`; rejected broken/dangling symlinks via `symlink_metadata` with `create_new(true)` FFmpeg staging; replaced `OnceLock` hook init with bounded retries and degraded safety posture (disabling reflexes & synthetic `ESC` when hooks are degraded).

### Inherited from v3.0.0 ("Sentinel" Pre-Release)
- **Out-of-Band Admin Isolation:** `~/.machdive/session.json` stores ONLY `observer`, `operator`, and `refresh_token` (owner-only ACLs). `admin_token` is never written to disk (`MACHDIVE_ADMIN_TOKEN` env var or `--print-admin-token`).
- **Removed Agent `allow_destructive` Self-Approval:** Stripped `allow_destructive` from MCP schemas; `Operator` self-approval returns `403 Forbidden`. Destructive actions require either out-of-band `Admin` auth or a single-use SHA-256-bound human `approval_token` (`POST /approval/request` -> human `POST /approval/decide` / `machdive approve <id>`).
- **Windows Low-Level Hardware Hooks:** `WH_KEYBOARD_LL` / `WH_MOUSE_LL` with `MACHDIVE_INPUT_MAGIC` (`dwExtraInfo`) tagging distinguish genuine physical `ESC` and `Ctrl+Alt+Shift+R` resume from synthetic `SendInput`. All `SendInput` return counts are verified (UIPI detection), and locked desktops fail closed (`OpenInputDesktop`).
- **Lazy / On-Demand Capture + Auto-Idle Stop:** MCP mode starts idle (`--idle-stop-secs 20` default), uses 0% GPU while idle, dismisses the OS capture border automatically, refreshes privacy masks synchronously before frame #1 on wake, holds RAII `CaptureLease` for active watches/reflexes, and zeroizes/frees ring buffers when parked.
- **Renewable Sessions & Minimal `/health`:** Active sessions slide forward and recover from idle TTL expiry via `POST /session/refresh` without Admin intervention. Unauthenticated `/health` returns strictly `{"ok": true}`.
- **Hardened Privacy, Launch, Clip Paths & Audit Log:** Expanded 27-keyword default blocklist + opt-in `--privacy-mode allowlist`, `16 px` drag-safe mask padding, `WDA_EXCLUDEFROMCAPTURE` on MachHUD, canonical full-path `LaunchPolicy` with expanded shell/LOLBin blocklist, canonical symlink/UNC/ADS-safe `validate_clip_path`, single-shot non-destructive visual reflexes (`process_name` matching), and 11th MCP tool `machdive_audit`.
- **Modular Codebase & CI:** Split monolithic `daemon.rs` and `windows.rs` into focused submodules with `// SAFETY:` comments on every `unsafe` block; added `cargo fmt --check`, `cargo clippy -- -D warnings`, `rustsec/audit-check`, `tests/test_fallback_parity.py`, `.github/dependabot.yml`, and `scripts/build_release.ps1` (`SHA256SUMS.txt`).

---

## Security Posture & Release Integrity Summary

| Layer | Status in `v3.2.4` |
| :--- | :--- |
| **Out-of-Band Admin Isolation** | `admin_token` is never stored in `~/.machdive/session.json` (`MACHDIVE_ADMIN_TOKEN` or `--print-admin-token`); owner-only ACLs verified before write and after atomic replace. |
| **Durable WAL Strict Audit** | Two-phase `INTENT -> COMMITTED|FAILED` with `sync_data()`, owner-only ACL re-verification, crash recovery (`unresolved_audit_transactions`), and defensive bypass for `pause`/`deny`/`revoke`/`stop`. |
| **Untruncated Human Approvals** | `type`/`paste` previews preserve 100% of `text` with `text_len`, `text_bytes`, `text_sha256`, and `truncated: false`. Truncated previews are rejected (`422`); Cockpit disables approve until long payloads are expanded. |
| **Fail-Closed Privacy & Mixed-DPI** | `EnumWindows` errors or stale masks (`> 250 ms`) zeroize/suppress frames (`HTTP 503`). Live `GetMonitorInfoW` origins + `GetDpiForMonitor` scaling align masks before ring-buffer insertion. |
| **Experimental Voice Layer** | First experimental real-time voice layer, provider-agnostic by design. Both voice (`/ws/voice`, `machdive-py voice`) and typed (`/interact`, `machdive_interact`) share one session, RBAC, approval flow, and instant barge-in emergency pause. |
| **Fallback Honesty** | `fallback_daemon.py` is `experimental_restricted_fallback` (no native hooks, rejects `--strict-audit`, `HTTP 501` for unsupported ops). `MachDiveClient` refuses silent downgrade by default. |
| **Release Integrity & Signing** | `SHA256SUMS.txt`, `PROVENANCE.json`, SLSA `actions/attest-build-provenance@v2`, no-`--clobber` release workflow, and **GitHub Immutable Releases** enabled. *(GPG commit/tag signing and Windows Authenticode EV signing not yet implemented.)* |

---

## Quick Start

```bash
# 1. Verify WGC GPU capture, hardware hooks, desktop lock state, DPI & FFmpeg
machdive doctor

# 2. Start hardened daemon with persistent fail-closed audit log (prints admin token once to stderr)
machdive daemon --fps 60 --audit-log "$HOME/.machdive/audit.jsonl" --strict-audit --print-admin-token

# 3. Inspect out-of-band human approvals (requires MACHDIVE_ADMIN_TOKEN)
machdive approve --list
machdive approve <request_id>

# 4. Read live optical events or security audit log
machdive events --since-id 0
machdive audit --since-id 0

# 5. Grab a compact 1:1 DeltaPatch
machdive observe --mode delta_patch --out patch.jpg

# 6. Arm a single-shot safe visual reflex (exact process_name match)
machdive reflex --json '{"trigger":{"kind":"window_appear","process_name":"notepad.exe"},"then_steps":[{"op":"focus","app":"Notepad"},{"op":"paste","text":"Hello from MachDive v3.2.4!","enter":true}]}'

# 7. Export a fast H.264 MP4 micro-clip from RAM
machdive clip --seconds 1.5 --out recent.mp4
```

### Universal Installation
- **Windows:** `.\scripts\install.ps1 -Agent all`
- **macOS / Linux:** `bash scripts/install.sh --agent all`
- **Skills CLI:** `npx skills add POuRIos/machdive`
- **MCP Configs:** Ready-to-use files in [`configs/mcp/`](configs/mcp/) for Claude Code, Codex CLI, Antigravity, Cursor, Windsurf, Cline, and Gemini CLI.

---

## Documentation
- [v3.2.2 Paired A/B Release-Gate Benchmark Report (`600s`)](benchmarks/results/V3_2_4_BENCHMARK_REPORT.md)
- [Protocol, Configuration, Migration & Troubleshooting](docs/PROTOCOL_AND_TROUBLESHOOTING.md)
- [v3.x Single-Version Diagnostic Benchmark Report (`N = 5`)](benchmarks/results/V3_BENCHMARK_REPORT.md)
- [Security, Threat Model & Idle Checklist](docs/SECURITY_MODEL.md)
- [Architecture Deep Dive](docs/ARCHITECTURE.md)
- [Benchmark Methodology](docs/BENCHMARKS.md)
- [Cross-Agent Compatibility](docs/AGENT_COMPATIBILITY.md)
- [Changelog](CHANGELOG.md) • [Security Policy](SECURITY.md) • [MIT License](LICENSE)
