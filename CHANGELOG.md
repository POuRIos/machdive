# Changelog

## v3.1.0 ("Sentinel Hardened")
### Security Audit Remediation (P1 & P2)
- **P1 Multi-Monitor Privacy Alignment:** Every captured frame (`WgcState`, `DxgiState`, `GdiState`) now carries its virtual-desktop monitor origin `(origin_x, origin_y)` into `FrameSlot`. Global window bounds, cursor overlays, and UIA elements are translated into frame-local coordinates before in-RAM ingress redaction (`apply_privacy_masks_in_frame` / `apply_allowlist_mask_in_frame`). Verified by pixel-level unit tests covering right `(+1920, 0)`, left `(-1920, 0)`, top `(0, -1080)`, bottom `(0, +1080)`, and border-straddling windows in both `blocklist` and `allowlist` modes.
- **P1 Full Structured Approval Previews & XSS-Safe Cockpit:** Replaced truncated op-only summaries with complete immutable `steps_preview` entries (exact commands, args, target windows, combos, held-key destructive flags, coordinates, and `text`/`paste` payloads up to 2048 chars with truncation flag), `reason`, and full 64-char SHA-256 `steps_hash`. Sentinel Cockpit now renders approvals strictly via `document.createElement` + `textContent` (zero dynamic `innerHTML`), and `machdive approve` supports `--list` and prints full previews before deciding.
- **P1 Fail-Closed Session ACLs & Atomic Replacement:** `write_session_file_secure` now enforces and verifies owner-only ACLs (`icacls /inheritance:r` rejecting `Everyone`, `BUILTIN\Users`, `Authenticated Users`, and any inherited/non-owner ACE; `0700`/`0600` on Unix) **before** writing secrets and again on the final file, replacing `session.json` atomically via `MoveFileExW` without deleting the prior file first. Any ACL failure aborts persistence.
- **P1 Fail-Closed Desktop Lock Detection:** Introduced `DesktopLockState::{Unlocked, Locked, Unknown}` so `GetUserObjectInformationW` failures, empty names, or unrecognized desktop names fail closed (`is_locked() == true`) and block actions/reflexes.
- **P1 Native Security & SDK CI Gates:** Added real Windows execution of `tests/test_security_and_reliability.py` (16 tests) and `tests/test_python_sdk.py` to `.github/workflows/ci.yml`, plus a dedicated `.github/workflows/release.yml` generating `SHA256SUMS.txt`, `PROVENANCE.json`, and GitHub build provenance attestations (`actions/attest-build-provenance@v2`).
- **P2 Audit Sink Health Reporting:** Tracked `write_errors`, `last_error`, `degraded`, and `configured` on `AuditLog`; exposed `audit_degraded` / `audit_write_errors` / `audit_sink` in `/status`, `/audit`, `machdive_audit`, and Cockpit `security_posture`.
- **P2 Broken Symlink Rejection & Atomic Clip Staging:** `validate_clip_path` and `verify_canonical_clip_target` now inspect entries via `symlink_metadata` (catching dangling/broken symlinks), and FFmpeg encodes to a unique `create_new(true)` staging file before finalizing the target path.
- **P2 Hardware Hook Degraded Posture & Bounded Retry:** Replaced `OnceLock` with bounded retry state (max 3 attempts, 2s cooldown), recorded thread spawn and `SetWindowsHookExW` errors, surfaced `hardware_hooks_degraded` / `security_posture: "degraded"`, disabled visual reflexes when hooks are degraded, and blocked non-Admin synthetic `ESC` injection.
- **P2 Honest Privacy & Benchmark Scope:** Documented that blocklist matches window titles/process names (not pixels/OCR) and recommended `--privacy-mode allowlist` for sensitive workflows; clarified that benchmarks are self-measured and WebSocket FPS is a single 2.5s sample distinct from `N = 5` trials.

## v3.0.0 ("Sentinel") *(Pre-Release)*
### Security & Privilege Separation
- **Out-of-Band Admin Isolation:** Removed `admin` token from `~/.machdive/session.json` completely. Admin operations strictly require `MACHDIVE_ADMIN_TOKEN` (or `--print-admin-token` emitted once to `stderr`).
- **Removed Agent `allow_destructive` Self-Approval:** Stripped `allow_destructive` from MCP tool schemas (`machdive_act`, `machdive_reflex`) and rejected operator self-approval (`403 Forbidden`). Added SHA-256-bound single-use out-of-band human approval workflow (`/approval/request`, `/approval/pending`, `/approval/decide`, `/approval/status`, `machdive approve`).
- **Low-Level Hardware Hooks (Windows):** Added `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks with `MACHDIVE_INPUT_MAGIC` (`dwExtraInfo`) tagging to distinguish genuine physical `ESC` / mouse takeover / `Ctrl+Alt+Shift+R` resume from synthetic `SendInput` events. Added strict `SendInput` return count checking (UIPI/elevated-window detection) and `OpenInputDesktop` workstation-lock fail-closed gating.
- **Renewable Sessions & Sliding TTL:** Added `POST /session/refresh` (rotates `observer`/`operator`/`refresh_token` only; recovers seamlessly after idle TTL expiry without Admin).
- **Hardened Privacy Masking:** Expanded default blocklist (27 keywords), added opt-in `--privacy-mode allowlist`, added `16 px` drag-safe padding with `250 ms` trail, and applied `WDA_EXCLUDEFROMCAPTURE` to MachHUD's own window.
- **Cross-Platform Capture Hygiene:** Eliminated fixed `/tmp/machdive_*_cap.png` paths; Linux captures via RAM stdout pipes (`grim -t png -` / `import png:-`) and macOS uses unique `0600` zero-wiped temp files inside `~/.machdive/tmp`. Both are honestly labeled as `experimental`.
- **Canonical `LaunchPolicy` & `validate_clip_path`:** Enforced canonical full-path executable allowlisting, expanded shell/LOLBin blocklist, rejected whitespace/args inside `command`, and blocked UNC/device/ADS/symlink/reparse-point clip paths.
- **Hardened Visual Reflexes & Audit Log:** Enforced single-shot (`max_fires = 1`), unconditionally blocked `launch`/`close_window`/destructive combos inside `then_steps`, added exact `process_name` matching for `window_appear`, and added 11th MCP tool `machdive_audit` + `GET /audit`.
- **Real `zeroize` Crate, Minimal `/health` & Per-Client Rate Limiting:** Replaced manual volatile loop with `zeroize` crate (`Zeroizing<String>`), minimized `/health` to strictly `{"ok": true}`, and keyed rate limiter buckets per client/role.

### Architecture, Lazy/Idle Mode & Process
- **Lazy / On-Demand Capture + Auto-Idle Stop:** MCP mode starts idle with zero GPU usage and no OS capture border (`--idle-stop-secs 20` default), wakes on demand with synchronous privacy-cache refresh, holds `CaptureLease` for active reflexes/watches, and zeroizes/frees ring buffers on idle. Supports `--wgc-border hide|show`.
- **Modular Refactor:** Split monolithic `daemon.rs` into `daemon/{mod,session,pipeline,handlers,actions,reflex,mcp_dispatch}.rs` and `windows.rs` into `platform/windows/{mod,hooks,capture,input,a11y,hud}.rs` with `// SAFETY:` comments on every `unsafe` block.
- **CI, Parity & Release Engineering:** Added `cargo fmt --check`, `cargo clippy -- -D warnings`, `rustsec/audit-check`, `tests/test_fallback_parity.py`, `.github/dependabot.yml`, and `scripts/build_release.ps1` with `SHA256SUMS.txt`.
- **Honest Claims & Multi-Run Benchmarks:** Removed overstated latency and apples-to-oranges comparison claims; added explicit Threat Model, 5-trial stats (`mean`, `stdev`, `min`, `max`, `p50`, `p95`, `p99`), cold idle wake latency, and 5-trial E2E GUI task success rate.

## v2.1.0
- Hardened security, privacy redaction, RBAC, rate limiting, and honest benchmark methodology.

## v2.0.0 ("HyperLive")
- Persistent WGC 60 FPS GPU capture pool, RAM pre-encoded caches, `delta_patch`, `machdive_events`, `machdive_reflex`, binary WebSocket video, and keep-alive HTTP client.

## v1.0.0
- Initial public release.
