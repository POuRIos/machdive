# MachDive v3.0.0 ReflexBus & Batch Spec

`POST /act` and `machdive_act` accept up to 64 atomic steps serialized by an async mutex so concurrent callers never interleave `SendInput`.

- `settle_after` defaults to `false` for instant dispatch. Add `{"op": "wait_settle", "quiet_ms": 90}` explicitly when waiting for UI animations.
- `verify_change` checks whether `dirty_tiles > 0` after mutating steps.
- `approval_token` (optional): single-use 60s token bound to the exact SHA-256 fingerprint of `steps`, obtained out-of-band from a human via `POST /approval/request` -> Admin `POST /approval/decide` (`machdive approve <id>`).
- `allow_destructive` is **removed** from MCP schemas and rejected for `Operator` callers with HTTP `403 Forbidden`.

## Single-Shot Visual Reflexes (`machdive_reflex`)
- `max_fires` is enforced to `1` (single-shot).
- `then_steps` is capped at 16 steps and **unconditionally rejects** `launch`, `close_window`, `allow_destructive`, and destructive key combos.
- For `window_appear`, prefer `"process_name": "notepad.exe"` (exact case-insensitive match) over spoofable window title substrings.
