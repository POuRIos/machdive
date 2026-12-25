<p align="center">
  <img src="assets/hero-banner.png" alt="MachDive v3.2.1 Sentinel Live — WAL Recovery, Atomic Privacy & Modernized OpenAI GA / Gemini Live Voice Layer" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/POuRIos/machdive/releases"><img src="https://img.shields.io/github/v/release/POuRIos/machdive?color=00e5ff&style=for-the-badge" alt="Release" /></a>
  <a href="https://github.com/POuRIos/machdive/actions"><img src="https://img.shields.io/github/actions/workflow/status/POuRIos/machdive/ci.yml?branch=main&style=for-the-badge" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981?style=for-the-badge" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/security-Sentinel%20Live%20v3.2.1-f59e0b?style=for-the-badge" alt="Sentinel Live v3.2.1" />
  <img src="https://img.shields.io/badge/interaction-Voice%20%2B%20Typed-a855f7?style=for-the-badge" alt="Voice + Typed" />
  <img src="https://img.shields.io/badge/releases-SLSA%20Immutable-10b981?style=for-the-badge" alt="SLSA Immutable Releases" />
</p>

**MachDive v3.2.1 ("Sentinel Live")** is an open-source, **security-hardened live-video desktop vision, durable write-ahead strict-audit, and interactive desktop automation engine** featuring our **experimental real-time voice layer, provider-agnostic by design** (now modernized for **OpenAI Realtime GA** WebRTC/WS and **Google Gemini Live `BidiGenerateContent`** bidirectional audio) — packaged as a native Rust binary, a **12-tool Model Context Protocol (MCP) server**, a persistent HTTP/1.1 keep-alive (`TCP_NODELAY`) Python SDK with capability negotiation, a clearly restricted experimental Python fallback, live binary WebSocket video & voice streaming, and a **universal AI Agent Skill** (`SKILL.md`).

> **Note:** `v3.2.1` resolves the `v3.2.0` audit findings: full WAL recovery & Admin reconciliation (`POST /audit/reconcile`), atomic `policy_epoch` privacy transitions & frame invalidation, unified HTTP/MCP `execute_safety_action()` WAL gates, TTS stdin hardening (zero PowerShell interpolation), Push-to-Talk default + Observer conversation secret redaction, Unicode-safe parser, and modernized OpenAI Realtime GA + Gemini Live bridges (permanent API keys never exposed to browser JS, URLs, or argv).

---

## Platform Support Matrix

| Platform | Status | Capture Backend | Notes |
| :--- | :---: | :--- | :--- |
| **Windows** | **Production** | `wgc_gpu_60fps` -> `dxgi_desktop_duplication` -> `gdi_bitblt_dib` | Lazy on-demand 60 FPS GPU pool, auto-idle stop (`0.0 MB` RAM), `WH_KEYBOARD_LL`/`WH_MOUSE_LL` hardware hooks, checked `SendInput`, `WDA_EXCLUDEFROMCAPTURE` HUD, `OpenInputDesktop` lock gate |
| **Linux** | *Experimental* | `linux_experimental_pipe` (`grim -t png -` / `import png:-`) | Non-60-FPS RAM stdout pipes; unique `0600` zero-wiped temp fallback for `scrot` |
| **macOS** | *Experimental* | `macos_experimental_screencapture` | Non-60-FPS capture via unique `0600` zero-wiped temp files inside `~/.machdive/tmp` |

---

## Honest Self-Measured Benchmarks (`N = 5` trials, `1920x1080`)

Measured by `python benchmarks/bench_suite.py` (self-measured, not an independent audit; full stats with `stdev`, `min`, `max`, `p50`, `p95`, `p99` in [`benchmarks/results/V3_BENCHMARK_REPORT.md`](benchmarks/results/V3_BENCHMARK_REPORT.md) and [`benchmarks/results/windows-live-benchmark.json`](benchmarks/results/windows-live-benchmark.json)). WebSocket FPS below is a single `2.5 s` sample, distinct from the `N = 5` multi-run trials.

<p align="center">
  <img src="assets/benchmark-comparison.png" alt="MachDive v3.2.0 Multi-Run Latency Breakdown" width="96%" />
</p>

| Metric | n | Mean | p50 | p95 | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Native WGC Capture** (`60f` avg) | 5 | **`16.28 ms`** | `16.29 ms` | `16.33 ms` | Capture loop only (not E2E encode) |
| **Redaction + 16x16 Tile Diff** | 5 | **`0.25 ms`** | `0.25 ms` | `0.25 ms` | Ingress RAM masking + tile differ |
| **Cold Idle -> Active Wake** | 5 | **`235.49 ms`** | `229.60 ms` | `268.09 ms` | Includes backend init + privacy refresh + frame #1 |
| **Idle vs Active Ring Memory** | 5 | **`0.00 MB`** | `0.00 MB` | `0.00 MB` | Zeroized on idle (`7.91 MB` at frame #1) |
| **`telemetry_only` (warm IPC)** | 30 | **`2.36 ms`** | `2.14 ms` | `4.00 ms` | Zero image encode |
| **`delta_patch` (default `q=78`)** | 30 | **`5.98 ms`** | `5.04 ms` | `17.77 ms` | `8,915 B` mean payload (`-97.4%` vs full JPEG) |
| **`delta_patch` (fresh `q=82`)** | 10 | **`4.99 ms`** | `5.09 ms` | `5.62 ms` | Cache explicitly bypassed |
| **`foveal` (`q=78`, `5/30` hits)** | 30 | **`34.27 ms`** | `38.85 ms` | `48.75 ms` | `2.89 ms` min on cache hit; `105,879 B` mean |
| **`full` (`1.0x`, `q=85` JPEG)** | 5 | **`98.11 ms`** | `96.15 ms` | `105.37 ms` | `338,478 B` mean payload |
| **Binary WS Live Video** | 2.5s | **`30.76 FPS`** | — | — | `77` frames, `48.1 ms` mean age, `24` dropped |
| **E2E Live GUI Task (Notepad)** | 5 | **`1,221.78 ms`** | `846.15 ms` | `2,726.60 ms` | **`5/5` (`100.0%`) success rate**, `381.9 ms` `h264_nvenc` (`960x540`) |

---

## Architecture

<p align="center">
  <img src="assets/architecture-diagram.png" alt="MachDive v3.2.0 Sentinel Live Architecture" width="96%" />
</p>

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

| Layer | Status in `v3.2.1` |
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
machdive reflex --json '{"trigger":{"kind":"window_appear","process_name":"notepad.exe"},"then_steps":[{"op":"focus","app":"Notepad"},{"op":"paste","text":"Hello from MachDive v3.1.1!","enter":true}]}'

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
- [v3.x Multi-Run Benchmark Report (baseline)](benchmarks/results/V3_BENCHMARK_REPORT.md)
- [Security, Threat Model & Idle Checklist](docs/SECURITY_MODEL.md)
- [Architecture Deep Dive](docs/ARCHITECTURE.md)
- [Benchmark Methodology](docs/BENCHMARKS.md)
- [Cross-Agent Compatibility](docs/AGENT_COMPATIBILITY.md)
- [Changelog](CHANGELOG.md) • [Security Policy](SECURITY.md) • [MIT License](LICENSE)
