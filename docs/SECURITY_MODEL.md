# Security, Safety & Privacy Model

1. **Localhost Binding & Ephemeral Token:** The daemon binds strictly to `127.0.0.1` and generates a fresh 256-bit random bearer token per session in `~/.machdive/session.json`.
2. **Hardware Human-Takeover Preemption:** Before every step in a `ReflexBus` batch, MachDive checks physical cursor divergence (`>28 px` from last synthetic coordinate) and hardware `VK_ESCAPE`. Any human takeover aborts the batch, releases all held keys/buttons via RAII, and pauses the agent.
3. **Destructive Action Gate:** High-consequence combinations (`alt+f4`, `shift+delete`, `win+r`, `ctrl+alt+delete`) are blocked unless `allow_destructive: true` is explicitly provided.
4. **In-RAM Sensitive Window Redaction:** Windows matching the privacy blocklist (`1password`, `bitwarden`, `keepass`, `lastpass`, `dashlane`, `keychain`) are masked in RAM before any image encoding, MJPEG streaming, or MP4 export.
5. **Zero Unsolicited Telemetry:** MachDive never transmits screen frames, audio, or logs to any external server unless you explicitly run one of the opt-in bridges in `bridges/`.
