# MachDive MCP Tools Reference

All 8 tools are exposed over both `stdio` (`machdive mcp`) and Streamable HTTP (`POST /mcp`).

| Tool | Purpose | Key Parameters |
| :--- | :--- | :--- |
| `machdive_status` | Daemon health, capture backend, FPS, ring depth, safety | None |
| `machdive_observe` | Instant frame from RAM ring buffer | `mode` (`foveal` \| `filmstrip` \| `full` \| `annotated` \| `telemetry_only`), `scale`, `quality`, `include_elements`, `app_filter`, `filmstrip_frames`, `filmstrip_seconds`, `draw_grid` |
| `machdive_watch` | Async wait on live GPU stream | `event` (`settle` \| `motion` \| `region_change`), `timeout_ms`, `quiet_ms`, `region` (`{x,y,w,h}`) |
| `machdive_act` | Execute up to 64 `ReflexBus` steps | `steps` (array), `verify_change`, `allow_destructive`, `settle_after`, `settle_quiet_ms`, `return_observation` |
| `machdive_clip` | Export H.264 MP4 micro-clip from RAM | `seconds` (default `2.0`), `fps` (default `30`), `out_path` |
| `machdive_windows` | List displays, windows, and UIA elements | `include_elements`, `app_filter` |
| `machdive_hud` | Control transparent desktop HUD overlay | `action` (`on` \| `off` \| `clear` \| `annotate`), `rect`, `label`, `color`, `ttl_ms` |
| `machdive_safety` | Manage human-takeover pause & privacy masks | `action` (`status` \| `pause` \| `resume` \| `set_blocklist`), `blocklist` |

## Image + Telemetry Response Format
`machdive_observe` and `machdive_act` (when `return_observation: true`) return two MCP content blocks:
1. `{"type": "image", "data": "<base64>", "mimeType": "image/jpeg"}`
2. `{"type": "text", "text": "<compact JSON telemetry with screen size, foveal_crop_rect, cursor, motion, active_window, elements>"}`
