# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by opening a private security advisory on GitHub (`POuRIos/machdive/security/advisories/new`) or contacting the maintainer via GitHub.

## Security Guarantees (v2.1.0)
- **Strict Loopback & Anti-Rebinding:** Binds strictly to `127.0.0.1`, validates `Host` and `Origin` headers, and caps HTTP bodies at `256 KB` (`64 KB`/line on stdio MCP).
- **Owner-Only Scoped Sessions:** `~/.machdive/session.json` is written atomically with owner-only ACLs (`icacls` current SID on Windows; `0700`/`0600` on Unix) containing distinct `observer`, `operator`, and `admin` 256-bit tokens with TTL, rotation (`POST /session/rotate`), revocation (`POST /session/revoke`), constant-time verification, and single-use 30-second WebSocket/MJPEG tickets (`POST /auth/ws-ticket`). Query-string `?token=` is rejected.
- **Ingress Privacy Redaction:** Blocklisted windows are masked in RAM **before** frames enter the ring buffer, tile diff, cache, WebSocket stream, or MP4 clip encoder. Metadata (`title`, `process_name`) is redacted to `[REDACTED]`, UIA element queries are blocked for sensitive windows, and evicted buffers are zeroized before reuse/drop.
- **Hardened ReflexBus & 200 Hz Emergency Stop:** Serialized execution, token-bucket rate limits, fail-closed `LaunchPolicy`, canonical + multi-step destructive combo blocking, `close_window` gating, safe MP4 clip path validation, and a dedicated 200 Hz hardware ESC/cursor-divergence watchdog requiring `admin` role to resume.

See [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) for full details.
