# MachDive v2.1.0 Safety, Privacy & RBAC Reference

- **Scoped Roles:** Use `observer` for passive monitoring/streaming, `operator` for UI control (`act`, `reflex`, `clip`, `pause`, `add_blocklist`), and `admin` only for privileged recovery (`resume`, `set_blocklist`, `rotate`, `revoke`, `stop`).
- **Ingress Privacy Redaction:** Blocklisted windows are masked in RAM before entering the ring buffer, tile diff, cache, WebSocket stream, or MP4 clips. Titles/process names are returned as `[REDACTED]` and UIA queries return empty `[]`.
- **Emergency Stop:** Dedicated 200 Hz hardware watchdog monitors latched `ESC` and cursor divergence (`>28 px`) even mid-step. Resuming requires `admin`.
- **ReflexBus Gates:** Reversed/aliased destructive combos, multi-step `key_down` bypasses, `close_window`, and un-allowlisted `launch` calls are blocked by default.
- **No Query-String Tokens:** Connect WebSockets using `Authorization: Bearer <token>` or a single-use ticket from `POST /auth/ws-ticket`.
