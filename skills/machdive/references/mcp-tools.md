# MachDive v3.0.0 MCP Tools Reference (11 Tools)

All 11 tools are exposed identically over `stdio` (`machdive mcp`) and Streamable HTTP (`POST /mcp`).

| Tool | Role | Purpose |
| :--- | :---: | :--- |
| `machdive_status` | Observer | Capture state (`active`/`idle`), backend, FPS, ring depth/memory, `last_wake_ms`, `hardware_hooks_active`, `workstation_locked`, `privacy_mode`, role, TTL & safety state. |
| `machdive_observe` | Observer | Live observation (`delta_patch`, `foveal`, `filmstrip`, `annotated`, `full`, `telemetry_only`). |
| `machdive_watch` | Observer | Async `Notify`-driven wait (`settle`, `motion`, `region_change`). |
| `machdive_events` | Observer | Live optical event timeline (`since_id`, `limit`) without decoding images. |
| `machdive_audit` | Observer | Structured security & control audit log (`since_id`, `limit`). |
| `machdive_windows` | Observer | Cached displays, redacted windows, and optional UIA elements. |
| `machdive_act` | Operator | Up to 64 atomic window/pointer/keyboard/paste/wait steps. `allow_destructive` is **not** exposed to agents; pass an out-of-band human `approval_token` when required. |
| `machdive_reflex` | Operator | Single-shot closed-loop visual trigger -> safe non-destructive `then_steps` (`process_name` supported for `window_appear`). |
| `machdive_clip` | Operator | H.264 MP4 micro-clip from ingress-redacted RAM ring buffer (canonical path validated). |
| `machdive_hud` | Operator | Transparent click-through MachHUD overlay (`WDA_EXCLUDEFROMCAPTURE` on Windows). |
| `machdive_safety` | Obs/Op/Admin | `status` (Observer), `pause` / `add_blocklist` (Operator), `resume` / `set_blocklist` (Admin or physical `Ctrl+Alt+Shift+R` for resume). |
