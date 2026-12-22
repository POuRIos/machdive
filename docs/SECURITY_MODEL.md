# Security, Threat Model, Privacy & Idle Lifecycle (MachDive v3.0.0 "Sentinel")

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
- **`session.json` NEVER stores `admin_token`:** Only `observer`, `operator`, and `refresh_token` are written to `~/.machdive/session.json` (atomically, with owner-only ACLs: `icacls /inheritance:r` on Windows, `0700`/`0600` on Unix).
- **Admin Token Delivery:** Provided out-of-band via `MACHDIVE_ADMIN_TOKEN` env var (or emitted once to `stderr` when `--print-admin-token` is passed).
- **Sliding Renewal & Idle Recovery:** Active `observer`/`operator` tokens slide forward within `--max-session-secs` (default 7 days). If TTL expires during long idle, `POST /session/refresh` rotates `observer`/`operator`/`refresh_token` without Admin intervention and NEVER reveals or alters `admin_token`.
- **Minimal `/health`:** Returns strictly `{"ok": true}` without leaking backend, port, or frame metadata unauthenticated.
- **Zeroization & Constant-Time Auth:** Powered by the `zeroize` crate (`Zeroizing<String>`) and constant-time comparison (`ct_eq`). Query-string `?token=` is rejected with `401`. Browser streams exchange Bearer auth for single-use 30-second tickets.

## 3. Out-of-Band Human Approval & Destructive Action Gates
- **`allow_destructive` Removed from MCP:** Agents using MCP (`machdive_act`, `machdive_reflex`) cannot see or pass `allow_destructive`.
- **No Operator Self-Approval:** `Operator` requests with `allow_destructive: true` on `close_window`, non-allowlisted `launch`, or canonical destructive key combos (including held-key sequences) are rejected with `403 Forbidden`.
- **Single-Use SHA-256 Approval Tokens:** Operators call `POST /approval/request` with exact steps; a human approves out-of-band via Admin API, `machdive approve <id>`, or the Sentinel Cockpit UI. The returned token is single-use, expires in 60s, and is cryptographically bound to the SHA-256 hash of those exact steps.

## 4. Physical vs Synthetic Input Separation (Low-Level Hardware Hooks)
- On Windows, every MachDive `SendInput` event is tagged with `dwExtraInfo = MACHDIVE_INPUT_MAGIC` (`0x4D445633`) and verified against `SendInput`'s returned event count (reporting explicit UIPI/elevated-target errors on short writes).
- Dedicated `WH_KEYBOARD_LL` / `WH_MOUSE_LL` hooks ignore injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED` or matching magic):
  - **Physical `ESC`** immediately latches emergency stop (agent's own synthetic `ESC` does NOT false-trigger).
  - **Physical `Ctrl+Alt+Shift+R`** clears emergency stop without requiring an Admin token on disk.
  - **Workstation Lock (`OpenInputDesktop`)** fails closed on `/act` and `/reflex` when Windows is locked (`Win+L`) or on a secure desktop (`Winlogon`).

## 5. Ingress Privacy Redaction, Allowlist Mode & OS Limits
- **Expanded Default Blocklist:** Password managers, 2FA authenticators, crypto wallets, banking keywords, private browsing, credential managers, and common secret/key titles.
- **Opt-In Allowlist Mode:** `--privacy-mode allowlist --privacy-allowlist "app1,app2"` masks the entire desktop outside explicitly allowed windows.
- **Drag-Safe Padding:** Masked rectangles are padded by `16 px` and held in a `250 ms` trail to minimize edge leakage while dragging sensitive windows.
- **MachHUD Exclusion:** MachDive sets `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on its own overlay window. *OS Limitation:* Windows does not allow external processes to set `WDA_EXCLUDEFROMCAPTURE` on foreign windows without injection, so foreign windows rely on fast in-RAM ingress masking.
- **Cross-Platform Capture Hygiene:** Linux (`experimental`) captures directly via stdout pipes (`grim -t png -` / `import png:-`) with unique `0600` zero-wiped temp fallback for `scrot`; macOS (`experimental`) uses unique `0600` zero-wiped temp files inside `~/.machdive/tmp` (never fixed `/tmp` paths).

## 6. Hardened Launch, Clip Paths, Visual Reflexes & Audit Log
- **`LaunchPolicy`:** Resolves executables to canonical full paths on disk, rejects embedded arguments/whitespace, expands shell/LOLBin blocklist (`cmd`, `powershell`, `pwsh`, `python`, `node`, `wsl`, `certutil`, `msiexec`, `curl`, `bash`, etc.), and matches `--launch-allowlist` strictly by **canonical full path** (never basename-only).
- **`validate_clip_path`:** Rejects UNC (`\\`), extended (`\\?\`), ADS (`:`), NUL, `..`, non-`.mp4`, symlinks, and Windows reparse points, verifying canonicalized ancestors before and after directory creation.
- **Visual Reflex Hardening:** Single-shot (`max_fires = 1`), rejects `allow_destructive`, `launch`, `close_window`, and destructive combos unconditionally, supports exact `process_name` matching for `window_appear`, and audits every arm/fire/reject/timeout.
- **Structured Audit Log (`GET /audit` / `machdive_audit`):** Bounded 512-entry ring with optional `--audit-log <path>` JSONL sink (never logs tokens or typed/clipboard text).

## 7. Lazy / Idle Mode Behavior Checklist
1. **Definition:** Tool-inactivity idle (no visual tool call, `CaptureLease`, or stream subscriber for `--idle-stop-secs`), NOT "user away from PC".
2. **Reflex/Watch Leases:** Active `machdive_reflex` and `machdive_watch` hold an RAII `CaptureLease` so capture never stops while waiting.
3. **Privacy Cache on Wake:** `window_cache` refreshes **synchronously before frame #1** on every wake (never stale) and within `33 ms` while active.
4. **Token Lifecycle:** Handled via sliding renewal + `POST /session/refresh` without manual Admin intervention after idle.
5. **Memory Release:** Ring buffers and recycled BGRA pool are zeroized and dropped (`clear_and_zeroize()`) when parked (`0.0 MB` idle).
6. **Safety Watchdog:** `machdive-safety-watch` and Win32 low-level hooks **stay active** during idle so physical `ESC` is never missed.
7. **Workstation Lock:** Idle never weakens authorization; locked desktops fail closed on input actions.
8. **Verification:** Covered by unit and live tests (concurrent wake burst, active reflex past idle timeout, idle -> active -> idle -> re-wake).
