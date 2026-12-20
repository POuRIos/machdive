# MachDive v2.0 MCP Tools Reference (10 Tools)

All 10 tools are exposed over both `stdio` (`machdive mcp`) and Streamable HTTP (`POST /mcp`).

| Tool | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `machdive_status` | Daemon health, GPU backend (`wgc_gpu_60fps`), FPS, ring depth, safety | None |
| `machdive_observe` | Pre-encoded RAM observation | `mode` (`delta_patch` \| `foveal` \| `filmstrip` \| `full` \| `annotated` \| `telemetry_only`), `scale`, `quality`, `include_elements`, `app_filter`, `filmstrip_frames`, `filmstrip_seconds`, `draw_grid` |
| `machdive_events` | Read live optical event timeline | `since_id`, `limit` |
| `machdive_reflex` | Closed-loop visual trigger → immediate action | `trigger` (`kind`, `min_changed_ratio`, `quiet_ms`, `region`, `app`), `then_steps`, `timeout_ms`, `allow_destructive`, `return_observation` |
| `machdive_watch` | Sub-ms `Notify`-driven async wait | `event` (`settle` \| `motion` \| `region_change`), `timeout_ms`, `quiet_ms`, `region` |
| `machdive_act` | Execute up to 64 `ReflexBus` steps | `steps`, `verify_change`, `allow_destructive`, `settle_after` (default `false`), `settle_quiet_ms`, `return_observation` |
| `machdive_clip` | Fast 2x-downscaled H.264 MP4 micro-clip | `seconds` (default `2.0`), `fps` (default `30`), `out_path` |
| `machdive_windows` | Cached displays, windows, and optional UIA elements | `include_elements`, `app_filter` |
| `machdive_hud` | Control transparent desktop HUD overlay | `action` (`on` \| `off` \| `clear` \| `annotate`), `rect`, `label`, `color`, `ttl_ms` |
| `machdive_safety` | Manage human-takeover pause & privacy masks | `action` (`status` \| `pause` \| `resume` \| `set_blocklist`), `blocklist` |
