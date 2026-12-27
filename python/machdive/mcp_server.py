"""Universal MCP stdio server for MachDive v3.2.2 (12 tools, RBAC & no agent allow_destructive)."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, Dict, Set

from .client import MachDiveClient, find_native_binary

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_STDIN_LINE_BYTES = 65_536

TOOLS = [
    {
        "name": "machdive_status",
        "description": "Check MachDive Sentinel daemon health, lazy/on-demand capture state, GPU capture backend (WGC/DXGI/GDI), FPS, ring-buffer depth/memory, hardware hooks, workstation lock, token TTL, auth role, and safety state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "machdive_observe",
        "description": "Instant observation from ingress-redacted RAM cache (foveal | delta_patch | filmstrip | full | annotated | telemetry_only).",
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
                "region": {
                    "type": "object",
                    "description": "Optional screen-coordinate Region of Interest (ROI) for ultra-fast 1:1 chart/orderbook scanning.",
                    "properties": {
                        "x": {"type": "integer"},
                        "y": {"type": "integer"},
                        "w": {"type": "integer"},
                        "h": {"type": "integer"},
                    },
                },
            },
        },
    },
    {
        "name": "machdive_watch",
        "description": "Wait asynchronously on live GPU video stream for UI settle, motion, or region change.",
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
        "description": "Execute a multi-step ReflexBus batch of mouse, keyboard, clipboard paste, window, HUD, and visual-wait actions. Destructive actions cannot be self-approved; supply an out-of-band human approval_token when required.",
        "inputSchema": {
            "type": "object",
            "required": ["steps", "idempotency_key"],
            "properties": {
                "steps": {"type": "array", "items": {"type": "object"}},
                "verify_change": {"type": "boolean", "default": False},
                "approval_token": {"type": "string"},
                "settle_after": {"type": "boolean", "default": False},
                "settle_quiet_ms": {"type": "integer", "default": 90},
                "return_observation": {"type": "boolean", "default": False},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
                "target_process": {"type": "string", "maxLength": 256},
                "target_app": {"type": "string", "maxLength": 256},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "machdive_reflex",
        "description": "Single-shot closed-loop visual reflex: watches live GPU video for a trigger and fires safe non-destructive then_steps immediately inside the daemon.",
        "inputSchema": {
            "type": "object",
            "required": ["trigger", "then_steps", "idempotency_key"],
            "properties": {
                "trigger": {"type": "object"},
                "then_steps": {"type": "array", "items": {"type": "object"}},
                "timeout_ms": {"type": "integer", "default": 5000},
                "max_fires": {"type": "integer", "default": 1},
                "return_observation": {"type": "boolean", "default": False},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "additionalProperties": False,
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
        "name": "machdive_audit",
        "description": "Read the structured security and control audit log.",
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
        "description": "Encode a fast H.264 MP4 micro-clip from the ingress-redacted RAM video ring buffer (operator role required).",
        "inputSchema": {
            "type": "object",
            "required": ["idempotency_key"],
            "properties": {
                "seconds": {"type": "number", "default": 2.0},
                "fps": {"type": "integer", "default": 30},
                "out_path": {"type": "string"},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "machdive_windows",
        "description": "List visible desktop windows (blocked windows redacted) and optional interactive UIA elements.",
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
        "description": "Control the transparent click-through MachHUD desktop overlay (operator role required).",
        "inputSchema": {
            "type": "object",
            "required": ["action", "idempotency_key"],
            "properties": {
                "action": {"type": "string", "enum": ["on", "off", "clear", "annotate"]},
                "rect": {"type": "object"},
                "label": {"type": "string"},
                "color": {"type": "string"},
                "ttl_ms": {"type": "integer"},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "machdive_safety",
        "description": "Inspect, pause, resume, or update MachDive privacy policy (resume, set_blocklist, set_allowlist, and set_privacy_mode require out-of-band admin role; operators may use pause or add_blocklist).",
        "inputSchema": {
            "type": "object",
            "required": ["action", "idempotency_key"],
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "status",
                        "pause",
                        "resume",
                        "add_blocklist",
                        "set_blocklist",
                        "set_allowlist",
                        "set_privacy_mode",
                    ],
                },
                "blocklist": {"type": "array", "items": {"type": "string"}},
                "allowlist": {"type": "array", "items": {"type": "string"}},
                "privacy_mode": {"type": "string", "enum": ["blocklist", "allowlist"]},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "machdive_interact",
        "description": "Unified typed or voice conversational turn operating on the exact same MachDive session, task context, RBAC permissions, approval store, and safety controls. Destructive intents automatically route to out-of-band human approval.",
        "inputSchema": {
            "type": "object",
            "required": ["text", "idempotency_key"],
            "properties": {
                "text": {"type": "string"},
                "mode": {"type": "string", "enum": ["typed", "voice"], "default": "typed"},
                "execute": {"type": "boolean", "default": True},
                "observe_context": {"type": "boolean", "default": True},
                "approval_token": {"type": "string"},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "additionalProperties": False,
        },
    },
]

_ALLOWED_KEYS: Dict[str, Set[str]] = {
    t["name"]: set(t["inputSchema"].get("properties", {}).keys()) for t in TOOLS
}


_MUTATING_TOOLS: Set[str] = {
    "machdive_act",
    "machdive_reflex",
    "machdive_clip",
    "machdive_hud",
    "machdive_interact",
}


def _filter_args(name: str, args: Any) -> Dict[str, Any]:
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be a JSON object")
    allowed = _ALLOWED_KEYS.get(name)
    if allowed is None:
        raise ValueError(f"Unknown tool: {name}")
    unknown = set(args.keys()) - allowed
    if unknown:
        raise ValueError(f"Unexpected argument(s) for {name}: {sorted(unknown)}")
    needs_key = name in _MUTATING_TOOLS or (
        name == "machdive_safety" and args.get("action", "status") != "status"
    )
    if needs_key:
        idem = args.get("idempotency_key")
        if not isinstance(idem, str) or not idem.strip() or len(idem.strip()) > 128:
            raise ValueError(f"idempotency_key_required: {name} requires a non-empty idempotency_key")
    return args


def _handle_tool(client: MachDiveClient, name: str, raw_args: Any) -> Dict[str, Any]:
    args = _filter_args(name, raw_args)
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
    if name == "machdive_audit":
        return {"content": [{"type": "text", "text": json.dumps(client.audit(**args))}]}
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
    if name == "machdive_interact":
        return {"content": [{"type": "text", "text": json.dumps(client.interact(**args))}]}
    raise ValueError(f"Unknown tool: {name}")


def main() -> None:
    role = "operator"
    passthrough: list[str] = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--role" and i + 1 < len(args):
            role = args[i + 1]
            i += 2
        elif a in ("--idle-stop-secs", "--wgc-border", "--privacy-mode", "--privacy-allowlist") and i + 1 < len(args):
            passthrough.extend([a, args[i + 1]])
            i += 2
        else:
            i += 1

    if "--python-only" not in sys.argv:
        native = find_native_binary()
        if native:
            proc = subprocess.run([str(native), "mcp", "--role", role, *passthrough])
            sys.exit(proc.returncode)

    client = MachDiveClient(role=role)
    for raw in sys.stdin:
        if len(raw.encode("utf-8")) > MAX_STDIN_LINE_BYTES:
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Request line exceeds 64 KB limit"},
            }) + "\n")
            sys.stdout.flush()
            continue

        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("JSON-RPC payload must be an object")
        except (json.JSONDecodeError, ValueError) as e:
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": str(e)},
            }) + "\n")
            sys.stdout.flush()
            continue

        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "initialize":
            res = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "machdive", "version": "3.2.5"},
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
