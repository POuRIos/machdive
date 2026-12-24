# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by opening a private security advisory on GitHub (`POuRIos/machdive/security/advisories/new`) or contacting the maintainer via GitHub.

## Security Guarantees (v3.2.0 "Sentinel Live")
- **Out-of-Band Admin Isolation & Fail-Closed ACLs:** `~/.machdive/session.json` stores ONLY `observer`, `operator`, and `refresh_token` with strictly verified owner-only ACLs (`icacls /inheritance:r` rejecting broad/inherited ACEs on Windows; `0700`/`0600` on Unix) enforced **before** writing secrets and verified again after atomic `MoveFileExW` / `rename` replacement. The `admin` token is **never** written to disk (`MACHDIVE_ADMIN_TOKEN` env var or `--print-admin-token` emitted once to `stderr`).
- **Durable Write-Ahead Strict Audit (`--strict-audit`):** Sensitive mutations (`approval_grant`, `session_rotate`, `session_refresh`, `safety_resume`, `set_blocklist`, and destructive/`launch`/approval-consuming `/act` batches) execute under a serialized two-phase `INTENT -> mutate -> COMMITTED|FAILED` protocol using `flush()` + `sync_data()` durability barriers and owner-only ACL re-verification on every write. Pre-existing insecure audit files fail startup closed; unresolved `INTENT` records are recovered and exposed in `unresolved_audit_transactions`. Defensive `pause`, `deny`, `revoke`, and `stop` remain available when degraded.
- **No Agent Self-Approval & Untruncated Preview:** `allow_destructive` is removed from all **12 MCP tool schemas** (including `machdive_interact`) and rejected for `Operator` callers (`403 Forbidden`). Destructive intents — including those arriving via the first experimental real-time voice layer, provider-agnostic by design — automatically create an out-of-band approval request with **100% untruncated** `steps_preview` payloads (`text`, `text_len`, `text_bytes`, `text_sha256`, `truncated: false`).
- **Fail-Closed Privacy Redaction & Mixed-DPI Alignment:** Window enumeration failures or stale mask caches (`> 250 ms`) immediately zeroize/suppress frames (`HTTP 503` on `/observe`) instead of publishing unredacted pixels. Every captured frame carries live-refreshed `GetMonitorInfoW` origins and real `GetDpiForMonitor` scaling.
- **Hardware Input Separation & Fail-Closed Lock (Windows):** Low-level `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks ignore injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED` and `MACHDIVE_INPUT_MAGIC` `dwExtraInfo`) so physical `ESC` and `Ctrl+Alt+Shift+R` resume cannot be spoofed. Hook failures surface `hardware_hooks_degraded: true` and `security_posture: "degraded"`. `OpenInputDesktop` / `GetUserObjectInformationW` failures fail closed as `unknown`/`locked`.
- **Honest Fallback Boundaries:** `python/machdive/fallback_daemon.py` is explicitly classified as `experimental_restricted_fallback` (no native hooks, no WAL `--strict-audit`, rejects unsupported `/act` ops with `HTTP 501`). `MachDiveClient` defaults to `allow_fallback=False` and refuses silent downgrades.

## Release Integrity & Signing Posture
- **Provided:** `SHA256SUMS.txt`, `PROVENANCE.json`, GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance@v2`), strict no-`--clobber` release workflow (refusing to overwrite existing tags), and **GitHub Immutable Releases** enabled on `POuRIos/machdive`.
- **Not Yet Implemented:** Developer GPG Git commit/tag signing and Windows Authenticode EV code signing.

See [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) for the explicit threat model, 4 audit tiers, and idle lifecycle checklist.
