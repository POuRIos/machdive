# MachDive v3.2.6 ("Sentinel Trust") MCP Tools Reference (12 Tools)

All 12 tools are exposed identically over `stdio` (`machdive mcp`) and Streamable HTTP (`POST /mcp`). All top-level `inputSchema` objects enforce `additionalProperties: false`.

| Tool | Role | Purpose |
| :--- | :---: | :--- |
| `machdive_status` | Observer | Capture state (`active`/`idle`), backend, FPS, ring depth/memory, `last_wake_ms`, `hardware_hooks_active`, `workstation_locked`, `privacy_mode`, `audit_degraded`, `unresolved_audit_transactions`, role, TTL & safety state. |
| `machdive_observe` | Observer | Live observation (`delta_patch`, `foveal`, `filmstrip`, `annotated`, `full`, `telemetry_only`) plus optional `region: {x, y, w, h}`. |
| `machdive_watch` | Observer | Async `Notify`-driven wait (`settle`, `motion`, `region_change` using 16x16 tile-mask intersection). |
| `machdive_events` | Observer | Live optical event timeline (`since_id`, `limit`) without decoding images. |
| `machdive_audit` | Observer | Structured security & control audit log (`since_id`, `limit`). |
| `machdive_windows` | Observer | Cached displays, redacted windows, and optional UIA elements. |
| `machdive_act` | Operator | Up to 64 atomic window/pointer/keyboard/paste/wait steps. `allow_destructive` is **not** exposed to agents; pass an out-of-band human `approval_token` when required. Keyboard ops (`type`, `paste`, `press`, `key_down`, `key_up`) require exact `target_process` (step-level or batch-level; H4). Supports `idempotency_key` deduplication (mandatory on HTTP `/act`; H3, `GET /tx/status`). |
| `machdive_reflex` | Operator | Single-shot closed-loop visual trigger -> safe non-destructive `then_steps` (`process_name` supported for `window_appear`; blocks system shell combos). |
| `machdive_clip` | Operator | H.264 MP4 micro-clip from ingress-redacted RAM ring buffer (canonical path validated; `idempotency_key` supported). |
| `machdive_hud` | Operator | Transparent click-through MachHUD overlay (`WDA_EXCLUDEFROMCAPTURE` on Windows; displays redacted approval prompts for H5 physical confirmation; `idempotency_key` supported). |
| `machdive_safety` | Obs/Op/Admin | `status` (Observer), `pause` / `add_blocklist` (Operator), `resume` / `set_blocklist` / `set_allowlist` / `set_privacy_mode` (Admin or physical `Ctrl+Alt+Shift+R` for resume). All policy mutations bump `policy_epoch`. Mutating actions require `idempotency_key` on HTTP. |
| `machdive_interact` | Operator | Unified typed or voice conversational turn on the same session, RBAC (capped at `Operator` for voice), approval store (metadata-only responses; raw `type`/`paste` payloads redacted from `Observer`), foreground `target_process` binding (H4), HUD-bound physical approval registration (H5), and strict-audit engine. Supports `idempotency_key` (H3). |
