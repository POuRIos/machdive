# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by opening a private security advisory on GitHub (`POuRIos/machdive/security/advisories/new`) or contacting the maintainer via GitHub.

## Security Guarantees (v3.0.0 "Sentinel")
- **Out-of-Band Admin Isolation:** `~/.machdive/session.json` stores ONLY `observer`, `operator`, and `refresh_token` with owner-only ACLs (`icacls` current SID on Windows; `0700`/`0600` on Unix). The `admin` token is **never** written to disk (`MACHDIVE_ADMIN_TOKEN` env var or `--print-admin-token` emitted once to `stderr`).
- **No Agent Self-Approval:** `allow_destructive` is removed from MCP tool schemas and rejected for `Operator` callers (`403 Forbidden`). Destructive actions require either out-of-band `Admin` auth or a single-use SHA-256-bound human `approval_token` (`/approval/request` -> human `/approval/decide`).
- **Hardware Input Separation (Windows):** Low-level `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks ignore injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED` and `MACHDIVE_INPUT_MAGIC` `dwExtraInfo`) so physical `ESC` and `Ctrl+Alt+Shift+R` resume cannot be spoofed or false-triggered by synthetic `SendInput`. All `SendInput` return counts are verified (detecting UIPI/elevated-window drops), and locked desktops fail closed.
- **Renewable Sessions & Minimal `/health`:** Active non-admin sessions slide forward and recover from idle TTL expiry via `POST /session/refresh` without Admin intervention. Unauthenticated `/health` returns strictly `{"ok": true}`.
- **Ingress Privacy Redaction & Safe Temp Handling:** Expanded 27-keyword default blocklist + opt-in `--privacy-mode allowlist`, `16 px` drag-safe mask padding with `250 ms` trail, `WDA_EXCLUDEFROMCAPTURE` on MachHUD, and elimination of fixed `/tmp` capture files on Linux/macOS.
- **Hardened Reflexes, Launch, Clip Paths & Audit Log:** Canonical full-path `LaunchPolicy` with expanded shell/LOLBin blocklist; canonical symlink/UNC/ADS-safe `validate_clip_path`; single-shot non-destructive visual reflexes with optional exact `process_name` matching; and structured `GET /audit` / `machdive_audit` logging.

See [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) for the explicit threat model and idle lifecycle checklist.
