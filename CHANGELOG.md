# Changelog

## v3.0.0 ("Sentinel")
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
