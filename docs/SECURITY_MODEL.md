# Security, Safety & Privacy Model (MachDive v2.1.0)

## 1. Session & Token Protection
- **Loopback Only:** The daemon binds strictly to `127.0.0.1` and enforces strict `Host` and `Origin` header validation (rejecting DNS rebinding and cross-site WebSocket/HTTP requests with `403 Forbidden`).
- **Owner-Only `session.json`:** Written atomically (`session.json.tmp.<pid>` -> replace) inside `~/.machdive/` with owner-only ACLs (`icacls /inheritance:r /grant:r "*<SID>:(F)"` on Windows; `0700`/`0600` on Unix).
- **Scoped Least-Privilege RBAC Tokens:** Each session issues three distinct 256-bit tokens (`observer`, `operator`, `admin`) with explicit TTL (`--token-ttl-secs`, default `28800s` / 8h).
  - `observer`: read-only observation, window metadata (redacted), telemetry, events, WebSocket/MJPEG streaming.
  - `operator`: observer permissions plus `/act`, `/reflex`, `/clip` (safe directory only), `/hud`, `pause`, and append-only `add_blocklist`.
  - `admin`: full control including `resume` after pause/takeover, `set_blocklist`, `/session/rotate`, `/session/revoke`, and `/stop`.
- **Constant-Time Verification & Zero Query-String Tokens:** Bearer tokens are checked unconditionally in constant time via `Authorization: Bearer <token>`. Query-string `?token=` is **rejected with `401`**. Browser clients exchange their Bearer token for a **single-use 30-second stream ticket** (`POST /auth/ws-ticket`).
- **Rotation, Revocation & Redaction:** Tokens are securely zeroized in RAM on rotation, revocation, or shutdown. The Python SDK scrubs bearer tokens from error messages.

## 2. Ingress Privacy Redaction & Data Retention
- **Pre-Ring-Buffer Masking:** On every captured frame, MachDive refreshes window metadata immediately on foreground changes (and at 100 ms background intervals), then paints privacy masks over visible blocklisted windows **in-place BEFORE** the frame enters `VideoRingBuffer`, `TileGrid`, `DeltaPatch`, `PreEncodedCache`, WebSocket streaming, or H.264 MP4 export.
- **Metadata & UIA Filtering:** Window titles and process names matching the blocklist are replaced with `[REDACTED]` in `/windows`, `active_window`, and `machdive_windows`. Accessibility element queries (`/elements`, `include_elements`) return empty `[]` when targeting or focusing a blocklisted window.
- **Buffer Zeroization:** Evicted ring-buffer BGRA buffers are securely zeroized (`write_volatile` + `SeqCst` fence) before reuse or drop.
- **Clip Output Restriction & Retention:** `/clip` validates paths against traversal (`..`), NUL bytes, and non-`.mp4` extensions, confining writes to `~/.machdive/clips/` or the OS temp directory (unless `--allow-arbitrary-clip-paths` is explicitly passed). Managed clips older than `--clip-retention-secs` (default `3600s`) are automatically removed.
- **Zero Unsolicited Telemetry:** MachDive never transmits frames or logs externally unless you explicitly run an opt-in bridge in `bridges/`.

## 3. ReflexBus Security & Hardware Emergency Stop
- **Serialized Execution & Rate Limiting:** All `POST /act` batches are serialized via an async mutex so concurrent calls never interleave `SendInput` or cursor state. Per-endpoint token buckets return `429 Too Many Requests` (`Retry-After`) under bursts. Body payloads are capped at `256 KB` (HTTP) and `64 KB` per line (stdio MCP).
- **Pre-Validated Bounds & Fail-Closed Gates:**
  - `steps.len() <= 64`, coordinates validated against virtual screen bounds, durations/sleeps/text sizes strictly bounded.
  - Destructive key combos are normalized to canonical key sets (blocking aliases and reversed orders like `f4+lalt`, `super+r`, `del+shift`, `ctrl+alt+del`, `ctrl+shift+esc`, `win+l`, `win+x`, `ctrl+alt+end`).
  - Multi-step held-key bypasses (`key_down("lalt")` + `press("f4")`) are tracked and blocked unless `allow_destructive: true`.
  - `close_window` requires `allow_destructive: true`.
  - `launch` is fail-closed via `--launch-allowlist`: shells/interpreters are blocked unless explicitly allowlisted, non-allowlisted launches require `admin` + `allow_destructive: true`.
- **Independent 200 Hz Emergency Stop:** A dedicated `machdive-safety-watch` thread monitors latched `VK_ESCAPE` (`0x8001` bitmask catches quick taps) and cursor divergence (`>28 px`) every `5 ms`, flipping a lock-free `AtomicBool` checked inside `Move`, `Drag`, `Hover`, `Type`, `Sleep`, `watch`, and `reflex`. All held keys/buttons are released immediately. Resuming requires `admin` role.
