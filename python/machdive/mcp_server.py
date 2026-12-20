"""Universal MCP stdio server for MachDive v2.0 (10 tools, native proxy or Python fallback)."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, Dict

from .client import MachDiveClient, find_native_binary

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "machdive_status",
        "description": "Check MachDive HyperLive daemon health, GPU capture backend (WGC/DXGI/GDI), FPS, ring-buffer depth, and safety state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "machdive_observe",
        "description": "Instant observation from pre-encoded RAM cache (foveal | delta_patch | filmstrip | full | annotated | telemetry_only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["foveal", "delta_patch", "filmstrip", "full", "annotated", "telemetry_only"], "default": "foveal"},
                "scale": {"type": "number", "default": 0.55},
                "quality": {"type": "integer", "default": 78},
                "include_elements": {"type": "boolean", "default": False},
                "app_filter": {"type": "string"},
                "filmstrip_frames": {"type": "integer", "default": 4},
                "filmstrip_seconds": {"type": "number", "default": 1.5},
                "draw_grid": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "machdive_watch",
        "description": "Wait asynchronously on live 60 FPS GPU video stream for UI settle, motion, or region change.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "event": {"type": "string", "enum": ["settle", "motion", "region_change"], "default": "settle"},
                "timeout_ms": {"type": "integer", "default": 3000},
                "quiet_ms": {"type": "integer", "default": 90},
                "region": {"type": "object"},
            },
        },
    },
    {
        "name": "machdive_act",
        "description": "Execute a multi-step ReflexBus batch of mouse, keyboard, clipboard paste, window, HUD, and visual-wait actions.",
        "inputSchema": {
            "type": "object",
            "required": ["steps"],
            "properties": {
                "steps": {"type": "array", "items": {"type": "object"}},
                "verify_change": {"type": "boolean", "default": False},
                "allow_destructive": {"type": "boolean", "default": False},
                "settle_after": {"type": "boolean", "default": False},
                "settle_quiet_ms": {"type": "integer", "default": 90},
                "return_observation": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "machdive_reflex",
        "description": "Closed-loop sub-20ms visual reflex: watches live GPU video for a trigger and fires then_steps immediately with zero LLM round-trip.",
        "inputSchema": {
            "type": "object",
            "required": ["trigger", "then_steps"],
            "properties": {
                "trigger": {"type": "object"},
                "then_steps": {"type": "array", "items": {"type": "object"}},
                "timeout_ms": {"type": "integer", "default": 5000},
                "allow_destructive": {"type": "boolean", "default": False},
                "return_observation": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "machdive_events",
        "description": "Read the live optical event timeline without taking a screenshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "since_id": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 40},
            },
        },
    },
    {
        "name": "machdive_clip",
        "description": "Encode a fast H.264 MP4 micro-clip from the RAM video ring buffer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "seconds": {"type": "number", "default": 2.0},
                "fps": {"type": "integer", "default": 30},
                "out_path": {"type": "string"},
            },
        },
    },
    {
        "name": "machdive_windows",
        "description": "List visible desktop windows and optional interactive UIA elements.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_elements": {"type": "boolean", "default": False},
                "app_filter": {"type": "string"},
            },
        },
    },
    {
        "name": "machdive_hud",
        "description": "Control the transparent click-through MachHUD desktop overlay.",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {"type": "string", "enum": ["on", "off", "clear", "annotate"]},
                "rect": {"type": "object"},
                "label": {"type": "string"},
                "color": {"type": "string"},
                "ttl_ms": {"type": "integer"},
            },
        },
    },
    {
        "name": "machdive_safety",
        "description": "Inspect, pause, or resume MachDive safety state or update privacy-redacted keywords.",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": {
                "action": {"type": "string", "enum": ["status", "pause", "resume", "set_blocklist"]},
                "blocklist": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
]


def _handle_tool(client: MachDiveClient, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "machdive_status":
        return {"content": [{"type": "text", "text": json.dumps(client.status(), indent=2)}]}
    if name == "machdive_observe":
        resp = client.observe(**args)
        content = []
        if resp.get("image_base64"):
            content.append({"type": "image", "data": resp["image_base64"], "mimeType": resp["mime_type"]})
        summary = {k: v for k, v in resp.items() if k != "image_base64"}
        content.append({"type": "text", "text": json.dumps(summary)})
        return {"content": content}
    if name == "machdive_watch":
        return {"content": [{"type": "text", "text": json.dumps(client.watch(**args))}]}
    if name == "machdive_act":
        resp = client.act(**args)
        content = []
        obs = resp.get("observation")
        if isinstance(obs, dict) and obs.get("image_base64"):
            content.append({"type": "image", "data": obs["image_base64"], "mimeType": obs["mime_type"]})
        summary = {k: v for k, v in resp.items() if k != "observation"}
        content.append({"type": "text", "text": json.dumps(summary)})
        return {"content": content}
    if name == "machdive_reflex":
        return {"content": [{"type": "text", "text": json.dumps(client.reflex(**args))}]}
    if name == "machdive_events":
        return {"content": [{"type": "text", "text": json.dumps(client.events(**args))}]}
    if name == "machdive_clip":
        return {"content": [{"type": "text", "text": json.dumps(client.clip(**args))}]}
    if name == "machdive_windows":
        data = client.windows()
        if args.get("include_elements"):
            data["elements"] = client.elements(args.get("app_filter")).get("elements", [])
        return {"content": [{"type": "text", "text": json.dumps(data)}]}
    if name == "machdive_hud":
        return {"content": [{"type": "text", "text": json.dumps(client.hud(**args))}]}
    if name == "machdive_safety":
        return {"content": [{"type": "text", "text": json.dumps(client.safety(**args))}]}
    raise ValueError(f"Unknown tool: {name}")


def main() -> None:
    if "--python-only" not in sys.argv:
        native = find_native_binary()
        if native:
            proc = subprocess.run([str(native), "mcp"])
            sys.exit(proc.returncode)

    client = MachDiveClient()
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as e:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}) + "\n")
            sys.stdout.flush()
            continue

        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            res = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "machdive", "version": "2.0.0"},
            }
            out = {"jsonrpc": "2.0", "id": req_id, "result": res}
        elif method in ("notifications/initialized", "ping"):
            if req_id is None:
                continue
            out = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        elif method == "tools/list":
            out = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            try:
                res = _handle_tool(client, params.get("name", ""), params.get("arguments") or {})
            except Exception as exc:
                res = {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
            out = {"jsonrpc": "2.0", "id": req_id, "result": res}
        else:
            out = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

        if req_id is not None:
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
