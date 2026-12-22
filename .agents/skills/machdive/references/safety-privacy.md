# MachDive v3.0.0 Safety, Privacy & RBAC Reference

- **Out-of-Band Admin Isolation:** `~/.machdive/session.json` contains ONLY `observer`, `operator`, and `refresh_token` (owner-only ACLs). `admin_token` is never written to disk (`MACHDIVE_ADMIN_TOKEN` env var or `--print-admin-token`).
- **Renewable Sessions:** Active `observer`/`operator` tokens slide forward within `--max-session-secs` (default 7 days). Expired idle sessions recover via `POST /session/refresh` without Admin intervention.
- **Minimal `/health`:** Unauthenticated probe returns strictly `{"ok": true}`.
- **Windows Hardware Hooks:** `WH_KEYBOARD_LL` / `WH_MOUSE_LL` ignore injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED` / `MACHDIVE_INPUT_MAGIC`), so physical `ESC` triggers emergency stop without synthetic false positives, and physical `Ctrl+Alt+Shift+R` resumes safely. `SendInput` verifies returned event counts (detecting UIPI drops). Locked desktops fail closed (`OpenInputDesktop`).
- **Privacy Redaction:** Expanded 27-keyword default blocklist plus opt-in `--privacy-mode allowlist --privacy-allowlist "app1,app2"`. Masked rects are padded by `16 px` with a `250 ms` drag trail. MachHUD sets `WDA_EXCLUDEFROMCAPTURE`.
- **Canonical Launch & Clip Validation:** `LaunchPolicy` resolves and matches canonical full executable paths and blocks shells/LOLBins (`cmd`, `powershell`, `pwsh`, `python`, `node`, `wsl`, `certutil`, `msiexec`, `curl`, etc.). `validate_clip_path` blocks UNC, `\\?\`, ADS, NUL, `..`, non-`.mp4`, symlinks, and Windows reparse points.
- **Audit Log:** Bounded 512-entry ring exposed via `GET /audit` and `machdive_audit` (optional `--audit-log <path>` JSONL sink). Never records bearer tokens, approval tokens, or typed text.
