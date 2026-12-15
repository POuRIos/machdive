# Safety, Human Takeover & Privacy Redaction

1. **Hardware Human-Takeover Preemption**
   - Before every step in a `ReflexBus` batch, MachDive reads the real OS cursor position and hardware `VK_ESCAPE` state.
   - If the cursor moved more than `28 px` from the last synthetic cursor coordinate or `ESC` is pressed, MachDive immediately:
     - Aborts remaining batch steps
     - Releases all held mouse buttons and modifier keys (`RAII` guard)
     - Sets `paused_by_human: true`
   - Resume only with explicit user confirmation via `machdive_safety(action="resume")`.

2. **Destructive Hotkey Guardrail**
   - `alt+f4`, `shift+delete`, `win+r`, and `ctrl+alt+delete` are rejected by default unless `allow_destructive: true` is passed explicitly.

3. **Sensitive-Window RAM Privacy Redaction**
   - Visible windows whose title or process name matches the privacy blocklist (`1password`, `bitwarden`, `keepass`, `lastpass`, `dashlane`, `keychain`) are masked directly in RAM before JPEG/PNG encoding, MJPEG streaming, or MP4 clip export.

4. **Localhost-Only Bearer Auth**
   - The daemon binds exclusively to `127.0.0.1` and requires a per-session 256-bit bearer token stored in `~/.machdive/session.json`.
