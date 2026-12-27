"""Shared strict tool schemas, async dispatch, health telemetry, and bidirectional PCM16 audio I/O
for MachDive v3.2.6 voice bridges (first experimental real-time voice layer, provider-agnostic by design).

Security & reliability invariants:
- Zero `allow_destructive` anywhere in schemas or forwarded payloads.
- Strict client-side schema validation (defense-in-depth; server-side validation remains authoritative).
- Non-blocking `AsyncToolDispatcher` with bounded concurrency, deadlines, jittered backoff,
  429 Retry-After handling, provider `call_id` idempotency, and cancellation outcome queries.
- Non-blocking `AsyncTranscriptWriter` with redacted error telemetry (never silent `pass`).
- Real speaker output playback via `WinMMWaveOutSink` (Windows) or `SubprocessAudioOutSink`
  (Linux/macOS) with bounded queues and immediate barge-in reset.
"""

from __future__ import annotations

import array
import asyncio
import copy
import ctypes
import ctypes.wintypes as wintypes
import inspect
import json
import math
import os
import queue
import random
import shutil
import statistics
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict, deque
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

from machdive import MachDiveClient, MachDiveError
from machdive.client import AsyncMachDiveClient

MAX_ARG_DEPTH = 8
MAX_TOOL_STEPS = 64
MAX_STRING_LEN = 4096
MAX_PASTE_LEN = 65536
COORD_MIN = -32768
COORD_MAX = 32768

ALLOWED_ACTION_OPS: Set[str] = {
    "focus",
    "launch",
    "minimize",
    "maximize",
    "restore",
    "close_window",
    "move",
    "hover",
    "click",
    "rclick",
    "dblclick",
    "triple_click",
    "mouse_down",
    "mouse_up",
    "drag",
    "scroll",
    "type",
    "paste",
    "press",
    "key_down",
    "key_up",
    "wait_motion",
    "wait_settle",
    "wait_region_change",
    "sleep",
    "hud_annotate",
    "hud_clear",
}

ACTION_STEP_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "focus": {"required": ["app"], "props": {"app": ("str", 1, 256)}},
    "minimize": {"required": ["app"], "props": {"app": ("str", 1, 256)}},
    "maximize": {"required": ["app"], "props": {"app": ("str", 1, 256)}},
    "restore": {"required": ["app"], "props": {"app": ("str", 1, 256)}},
    "close_window": {"required": ["app"], "props": {"app": ("str", 1, 256)}},
    "launch": {"required": ["command"], "props": {"command": ("str", 1, 512), "args": ("str_list", 0, 32)}},
    "move": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX), "smooth_ms": ("int", 0, 5000)}},
    "hover": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX), "duration_ms": ("int", 0, 5000)}},
    "click": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX)}},
    "rclick": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX)}},
    "dblclick": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX)}},
    "triple_click": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX)}},
    "mouse_down": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX), "button": ("enum", ["left", "right", "middle"])}},
    "mouse_up": {"required": ["x", "y"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX), "button": ("enum", ["left", "right", "middle"])}},
    "drag": {
        "required": ["from_x", "from_y", "to_x", "to_y"],
        "props": {
            "from_x": ("int", COORD_MIN, COORD_MAX),
            "from_y": ("int", COORD_MIN, COORD_MAX),
            "to_x": ("int", COORD_MIN, COORD_MAX),
            "to_y": ("int", COORD_MIN, COORD_MAX),
            "duration_ms": ("int", 0, 5000),
        },
    },
    "scroll": {"required": ["x", "y", "delta"], "props": {"x": ("int", COORD_MIN, COORD_MAX), "y": ("int", COORD_MIN, COORD_MAX), "delta": ("int", -120, 120)}},
    "type": {
        "required": ["text", "target_process"],
        "props": {
            "text": ("str", 0, MAX_STRING_LEN),
            "enter": ("bool",),
            "target_app": ("str", 1, 256),
            "target_process": ("str", 1, 256),
        },
    },
    "paste": {
        "required": ["text", "target_process"],
        "props": {
            "text": ("str", 0, MAX_PASTE_LEN),
            "enter": ("bool",),
            "restore_clipboard": ("bool",),
            "target_app": ("str", 1, 256),
            "target_process": ("str", 1, 256),
        },
    },
    "press": {
        "required": ["combo", "target_process"],
        "props": {
            "combo": ("str", 1, 128),
            "target_app": ("str", 1, 256),
            "target_process": ("str", 1, 256),
        },
    },
    "key_down": {
        "required": ["key", "target_process"],
        "props": {
            "key": ("str", 1, 64),
            "target_app": ("str", 1, 256),
            "target_process": ("str", 1, 256),
        },
    },
    "key_up": {
        "required": ["key", "target_process"],
        "props": {
            "key": ("str", 1, 64),
            "target_app": ("str", 1, 256),
            "target_process": ("str", 1, 256),
        },
    },
    "wait_motion": {"required": [], "props": {"timeout_ms": ("int", 50, 30000)}},
    "wait_settle": {"required": [], "props": {"quiet_ms": ("int", 10, 10000), "timeout_ms": ("int", 50, 30000)}},
    "wait_region_change": {"required": ["region"], "props": {"region": ("rect",), "timeout_ms": ("int", 50, 30000)}},
    "sleep": {"required": ["ms"], "props": {"ms": ("int", 0, 15000)}},
    "hud_annotate": {"required": ["rect", "label"], "props": {"rect": ("rect",), "label": ("str", 0, 128), "color": ("str", 1, 32), "ttl_ms": ("int", 100, 30000)}},
    "hud_clear": {"required": [], "props": {}},
}

REGION_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["x", "y", "w", "h"],
    "properties": {
        "x": {"type": "integer", "minimum": COORD_MIN, "maximum": COORD_MAX},
        "y": {"type": "integer", "minimum": COORD_MIN, "maximum": COORD_MAX},
        "w": {"type": "integer", "minimum": 1, "maximum": 16384},
        "h": {"type": "integer", "minimum": 1, "maximum": 16384},
    },
}

VOICE_TOOL_SPECS: List[Dict[str, Any]] = [
    {
        "name": "machdive_status",
        "description": "Inspect MachDive daemon posture, capture state, privacy health, and WAL strict-audit status.",
        "read_only": True,
        "parameters": {"type": "object", "additionalProperties": False, "properties": {}},
    },
    {
        "name": "machdive_windows",
        "description": "List visible redacted desktop windows and optionally accessibility elements.",
        "read_only": True,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "include_elements": {"type": "boolean"},
                "app_filter": {"type": "string", "minLength": 1, "maxLength": 256},
            },
        },
    },
    {
        "name": "machdive_observe",
        "description": "Inspect current live desktop telemetry and motion metadata.",
        "read_only": True,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["telemetry_only", "delta_patch", "foveal"],
                },
                "include_elements": {"type": "boolean"},
                "include_image": {"type": "boolean"},
                "app_filter": {"type": "string", "minLength": 1, "maxLength": 256},
                "region": REGION_SCHEMA,
            },
        },
    },
    {
        "name": "machdive_events",
        "description": "Read recent optical desktop events without encoding screenshots.",
        "read_only": True,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "since_id": {"type": "integer", "minimum": 0, "maximum": 2**53},
                "limit": {"type": "integer", "minimum": 1, "maximum": 256},
            },
        },
    },
    {
        "name": "machdive_audit",
        "description": "Read recent security audit log entries and WAL sink health.",
        "read_only": True,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "since_id": {"type": "integer", "minimum": 0, "maximum": 2**53},
                "limit": {"type": "integer", "minimum": 1, "maximum": 256},
            },
        },
    },
    {
        "name": "machdive_watch",
        "description": "Wait for UI motion to settle or start on the live video stream.",
        "read_only": True,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "event": {"type": "string", "enum": ["settle", "motion", "region_change"]},
                "timeout_ms": {"type": "integer", "minimum": 50, "maximum": 30000},
                "quiet_ms": {"type": "integer", "minimum": 10, "maximum": 10000},
                "min_changed_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                "region": REGION_SCHEMA,
            },
        },
    },
    {
        "name": "machdive_hud",
        "description": "Toggle or clear the transparent click-through MachHUD overlay.",
        "read_only": False,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {"type": "string", "enum": ["on", "off", "clear", "status"]},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["action", "idempotency_key"],
        },
    },
    {
        "name": "machdive_safety",
        "description": "Check safety state, engage emergency pause, or append privacy blocklist entries.",
        "read_only": False,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "action": {"type": "string", "enum": ["status", "pause", "add_blocklist"]},
                "blocklist": {
                    "type": "array",
                    "minItems": 0,
                    "maxItems": 64,
                    "items": {"type": "string", "minLength": 1, "maxLength": 128},
                },
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["action", "idempotency_key"],
        },
    },
    {
        "name": "machdive_act",
        "description": (
            "Execute safe desktop pointer/window actions. Input-injecting (type/paste/press) and "
            "destructive steps automatically route to out-of-band human approval."
        ),
        "read_only": False,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_TOOL_STEPS,
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {"type": "string", "enum": sorted(ALLOWED_ACTION_OPS)},
                        },
                        "required": ["op"],
                    },
                },
                "verify_change": {"type": "boolean"},
                "settle_after": {"type": "boolean"},
                "settle_quiet_ms": {"type": "integer", "minimum": 10, "maximum": 5000},
                "return_observation": {"type": "boolean"},
                "approval_token": {"type": "string", "minLength": 8, "maxLength": 256},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
                "target_process": {"type": "string", "minLength": 1, "maxLength": 256},
                "target_app": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            "required": ["steps", "idempotency_key"],
        },
    },
    {
        "name": "machdive_interact",
        "description": "Run a unified voice-mode conversational command through MachDive.",
        "read_only": False,
        "parameters": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "text": {"type": "string", "minLength": 1, "maxLength": MAX_STRING_LEN},
                "execute": {"type": "boolean"},
                "observe_context": {"type": "boolean"},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["text", "idempotency_key"],
        },
    },
]

_TOOL_SPEC_BY_NAME: Dict[str, Dict[str, Any]] = {spec["name"]: spec for spec in VOICE_TOOL_SPECS}


class ToolValidationError(ValueError):
    """Raised when provider-generated tool arguments violate strict schema constraints (F-04)."""


def _strip_gemini_unsupported(schema: Any) -> Any:
    """Projects strict JSON Schema to Gemini Live `functionDeclarations` compatible keywords."""
    if isinstance(schema, list):
        return [_strip_gemini_unsupported(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    drop_keys = {"additionalProperties", "minLength", "maxLength", "minItems", "maxItems"}
    return {k: _strip_gemini_unsupported(v) for k, v in schema.items() if k not in drop_keys}


def get_openai_realtime_tools() -> List[Dict[str, Any]]:
    """Returns strict OpenAI Realtime GA function tool definitions (zero allow_destructive)."""
    return [
        {
            "type": "function",
            "name": spec["name"],
            "description": spec["description"],
            "parameters": copy.deepcopy(spec["parameters"]),
        }
        for spec in VOICE_TOOL_SPECS
    ]


def get_gemini_live_function_declarations() -> List[Dict[str, Any]]:
    """Returns Google Gemini Live functionDeclarations (zero allow_destructive)."""
    return [
        {
            "name": spec["name"],
            "description": spec["description"],
            "parameters": _strip_gemini_unsupported(spec["parameters"]),
        }
        for spec in VOICE_TOOL_SPECS
    ]


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_ARG_DEPTH:
        raise ToolValidationError(f"Tool arguments exceed max nesting depth {MAX_ARG_DEPTH}")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, depth + 1)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_num(val: Any) -> bool:
    return (isinstance(val, (int, float)) and not isinstance(val, bool)) and math.isfinite(float(val))


def _validate_rect(val: Any, ctx: str) -> Dict[str, int]:
    if not isinstance(val, dict):
        raise ToolValidationError(f"{ctx} must be an object with x, y, w, h")
    allowed = {"x", "y", "w", "h"}
    extra = set(val.keys()) - allowed
    if extra:
        raise ToolValidationError(f"{ctx} contains unknown keys: {sorted(extra)}")
    for k in allowed:
        if k not in val or not _is_strict_int(val[k]):
            raise ToolValidationError(f"{ctx}.{k} must be an integer")
    x, y, w, h = int(val["x"]), int(val["y"]), int(val["w"]), int(val["h"])
    if not (COORD_MIN <= x <= COORD_MAX and COORD_MIN <= y <= COORD_MAX):
        raise ToolValidationError(f"{ctx} coordinates out of bounds")
    if not (1 <= w <= 16384 and 1 <= h <= 16384):
        raise ToolValidationError(f"{ctx} width/height out of bounds")
    return {"x": x, "y": y, "w": w, "h": h}


def _validate_action_step(step: Any, idx: int) -> Dict[str, Any]:
    if not isinstance(step, dict):
        raise ToolValidationError(f"steps[{idx}] must be an object")
    if "allow_destructive" in step:
        raise ToolValidationError(f"steps[{idx}].allow_destructive is forbidden")
    op = step.get("op")
    if not isinstance(op, str) or op not in ACTION_STEP_SCHEMAS:
        raise ToolValidationError(f"steps[{idx}].op '{op}' is not an allowed action")
    spec = ACTION_STEP_SCHEMAS[op]
    allowed_keys = {"op"} | set(spec["props"].keys())
    extra = set(step.keys()) - allowed_keys
    if extra:
        raise ToolValidationError(f"steps[{idx}] ({op}) contains unknown keys: {sorted(extra)}")
    out: Dict[str, Any] = {"op": op}
    for req_k in spec["required"]:
        if req_k not in step:
            raise ToolValidationError(f"steps[{idx}] ({op}) missing required key '{req_k}'")
    for k, rule in spec["props"].items():
        if k not in step:
            continue
        v = step[k]
        kind = rule[0]
        if kind == "int":
            if not _is_strict_int(v) or not (rule[1] <= v <= rule[2]):
                raise ToolValidationError(f"steps[{idx}].{k} must be int in [{rule[1]}, {rule[2]}]")
            out[k] = int(v)
        elif kind == "str":
            if not isinstance(v, str) or not (rule[1] <= len(v) <= rule[2]):
                raise ToolValidationError(f"steps[{idx}].{k} must be str len in [{rule[1]}, {rule[2]}]")
            out[k] = v
        elif kind == "bool":
            if not isinstance(v, bool):
                raise ToolValidationError(f"steps[{idx}].{k} must be bool")
            out[k] = v
        elif kind == "enum":
            if not isinstance(v, str) or v not in rule[1]:
                raise ToolValidationError(f"steps[{idx}].{k} must be one of {rule[1]}")
            out[k] = v
        elif kind == "rect":
            out[k] = _validate_rect(v, f"steps[{idx}].{k}")
        elif kind == "str_list":
            if not isinstance(v, list) or not (rule[1] <= len(v) <= rule[2]):
                raise ToolValidationError(f"steps[{idx}].{k} must be list len in [{rule[1]}, {rule[2]}]")
            for i, s in enumerate(v):
                if not isinstance(s, str) or len(s) > 1024:
                    raise ToolValidationError(f"steps[{idx}].{k}[{i}] must be str len <= 1024")
            out[k] = list(v)
    return out


def validate_tool_arguments(name: str, arguments: Any) -> Dict[str, Any]:
    """Strictly validates provider-generated tool arguments against `VOICE_TOOL_SPECS` (F-04)."""
    spec = _TOOL_SPEC_BY_NAME.get(name)
    if spec is None:
        raise ToolValidationError(f"Unknown or disallowed voice tool '{name}'")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ToolValidationError(f"Arguments for '{name}' must be a JSON object")
    _check_depth(arguments)

    schema = spec["parameters"]
    props = schema.get("properties", {})
    required = schema.get("required", [])
    cleaned: Dict[str, Any] = {}

    for k in arguments.keys():
        if k == "allow_destructive":
            raise ToolValidationError("allow_destructive is forbidden at the provider boundary")
        if k not in props:
            raise ToolValidationError(f"Unknown argument '{k}' for tool '{name}'")

    for rk in required:
        if rk not in arguments:
            raise ToolValidationError(f"Missing required argument '{rk}' for tool '{name}'")

    for k, v in arguments.items():
        ps = props[k]
        ptype = ps.get("type")
        if ptype == "boolean":
            if not isinstance(v, bool):
                raise ToolValidationError(f"{name}.{k} must be boolean")
            cleaned[k] = v
        elif ptype == "integer":
            if not _is_strict_int(v):
                raise ToolValidationError(f"{name}.{k} must be integer")
            if "minimum" in ps and v < ps["minimum"]:
                raise ToolValidationError(f"{name}.{k} below minimum {ps['minimum']}")
            if "maximum" in ps and v > ps["maximum"]:
                raise ToolValidationError(f"{name}.{k} above maximum {ps['maximum']}")
            cleaned[k] = int(v)
        elif ptype == "number":
            if not _is_strict_num(v):
                raise ToolValidationError(f"{name}.{k} must be a finite number")
            fv = float(v)
            if "minimum" in ps and fv < ps["minimum"]:
                raise ToolValidationError(f"{name}.{k} below minimum {ps['minimum']}")
            if "maximum" in ps and fv > ps["maximum"]:
                raise ToolValidationError(f"{name}.{k} above maximum {ps['maximum']}")
            cleaned[k] = fv
        elif ptype == "string":
            if not isinstance(v, str):
                raise ToolValidationError(f"{name}.{k} must be string")
            if "enum" in ps and v not in ps["enum"]:
                raise ToolValidationError(f"{name}.{k} must be one of {ps['enum']}")
            if "minLength" in ps and len(v) < ps["minLength"]:
                raise ToolValidationError(f"{name}.{k} shorter than minLength {ps['minLength']}")
            if "maxLength" in ps and len(v) > ps["maxLength"]:
                raise ToolValidationError(f"{name}.{k} longer than maxLength {ps['maxLength']}")
            cleaned[k] = v
        elif ptype == "object":
            if name in ("machdive_observe", "machdive_watch") and k == "region":
                cleaned[k] = _validate_rect(v, f"{name}.{k}")
            else:
                raise ToolValidationError(f"Unsupported object field {name}.{k}")
        elif ptype == "array":
            if not isinstance(v, list):
                raise ToolValidationError(f"{name}.{k} must be array")
            if "minItems" in ps and len(v) < ps["minItems"]:
                raise ToolValidationError(f"{name}.{k} requires >= {ps['minItems']} items")
            if "maxItems" in ps and len(v) > ps["maxItems"]:
                raise ToolValidationError(f"{name}.{k} exceeds maxItems {ps['maxItems']}")
            if name == "machdive_act" and k == "steps":
                cleaned[k] = [_validate_action_step(st, i) for i, st in enumerate(v)]
            elif name == "machdive_safety" and k == "blocklist":
                out_list: List[str] = []
                for i, item in enumerate(v):
                    if not isinstance(item, str) or not (1 <= len(item) <= 128):
                        raise ToolValidationError(f"{name}.blocklist[{i}] must be str len 1..=128")
                    out_list.append(item)
                cleaned[k] = out_list
            else:
                cleaned[k] = list(v)
    return cleaned


def is_read_only_tool(name: str) -> bool:
    spec = _TOOL_SPEC_BY_NAME.get(name)
    return bool(spec and spec.get("read_only", False))


def redact_secrets(text: str, secrets: Iterable[Optional[str]]) -> str:
    out = text
    for sec in secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    return out


_FORBIDDEN_WS_QUERY_PARAMS: Set[str] = {
    "key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "auth",
    "authorization",
    "secret",
}


def validate_bridge_ws_url(
    url: str,
    allowed_hosts: Tuple[str, ...],
    allow_insecure_localhost: bool = False,
) -> str:
    """Validates a voice bridge WebSocket URL before connecting.

    Enforces:
    - Non-empty, no whitespace/control chars, no fragment, no embedded userinfo.
    - No credential-bearing query parameters (`?key=`, `?token=`, etc.).
    - Strict `wss://` scheme (except loopback `ws://` ONLY when `allow_insecure_localhost=True`).
    - Hostname strictly in `allowed_hosts` (plus optional `MACHDIVE_ALLOWED_BRIDGE_HOSTS` opt-in).
    """
    if not isinstance(url, str):
        raise ValueError("Bridge WebSocket URL must be a string")
    raw = url.strip()
    if not raw:
        raise ValueError("Bridge WebSocket URL must be non-empty")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("Bridge WebSocket URL contains forbidden whitespace or control characters")

    parsed = urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if parsed.fragment:
        raise ValueError("Bridge WebSocket URL must not contain a fragment")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Bridge WebSocket URL must not contain embedded userinfo credentials")

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Bridge WebSocket URL must include a valid hostname")

    for k, _v in parse_qsl(parsed.query, keep_blank_values=True):
        if k.strip().lower() in _FORBIDDEN_WS_QUERY_PARAMS:
            raise ValueError(
                f"Bridge WebSocket URL must not pass credential query parameter '{k}'"
            )

    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    if scheme == "wss":
        pass
    elif scheme == "ws" and allow_insecure_localhost and is_loopback:
        return raw
    else:
        raise ValueError(f"Bridge WebSocket URL must use wss:// (got scheme '{scheme}')")

    extra_env = os.environ.get("MACHDIVE_ALLOWED_BRIDGE_HOSTS", "")
    extra_hosts = {h.strip().lower() for h in extra_env.split(",") if h.strip()}
    allowlist = {h.lower() for h in allowed_hosts} | extra_hosts
    if host not in allowlist:
        raise ValueError(
            f"Bridge WebSocket host '{host}' is not in allowed hosts {sorted(allowlist)}"
        )

    return raw


def _supports_idempotency_kwargs(fn: Callable[..., Any]) -> bool:
    """Inspects `voice_tool_call` signature upfront so we NEVER retry on TypeError."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return True
    return "call_id" in params and "idempotency_key" in params


def dispatch_validated_tool_call(
    client: MachDiveClient,
    name: str,
    arguments: Dict[str, Any],
    call_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper validating arguments before `/voice/tool-call`.

    Never catches `TypeError` to silently retry tool execution.
    """
    try:
        safe_args = validate_tool_arguments(name, arguments)
    except ToolValidationError as exc:
        return {"ok": False, "error": str(exc), "error_class": "ToolValidationError"}
    fn = client.voice_tool_call
    eff_key = call_id or (str(uuid.uuid4()) if not is_read_only_tool(name) else None)
    try:
        if _supports_idempotency_kwargs(fn):
            return fn(name, safe_args, call_id=eff_key, idempotency_key=eff_key)
        return fn(name, safe_args)
    except Exception as exc:
        return {"ok": False, "error": str(exc), "error_class": type(exc).__name__}


# ---------------------------------------------------------------------------
# Unified operational health model (F-06, F-15)
# ---------------------------------------------------------------------------


class BridgeHealth:
    """Unified sanitized health state for provider, mic, speaker, transcript, tool, and video."""

    def __init__(self, provider: str, secrets: Iterable[Optional[str]] = ()) -> None:
        self.provider = provider
        self._secrets = tuple(s for s in secrets if s)
        self._lock = threading.Lock()
        self.provider_state = "idle"
        self.provider_ready = False
        self.reconnect_count = 0
        self.last_error_class: Optional[str] = None
        self.last_error: Optional[str] = None
        self.tool_dispatched = 0
        self.tool_deduplicated = 0
        self.tool_failed = 0
        self.tool_retries = 0
        self.tool_cancelled = 0
        self.tool_in_flight = 0
        self.transcript_written = 0
        self.transcript_failed = 0
        self.transcript_dropped = 0
        self.transcript_required_failed = False
        self.transcript_last_error_class: Optional[str] = None
        self.transcript_last_error: Optional[str] = None
        self.video_frames_accepted = 0
        self.video_stale_rejected = 0
        self.video_last_epoch: Optional[int] = None
        self.video_privacy_healthy = True

    def _scrub(self, text: str) -> str:
        return redact_secrets(text, self._secrets)[:256]

    def set_error(self, exc_or_msg: Any, cls_name: Optional[str] = None) -> None:
        with self._lock:
            self.last_error_class = cls_name or type(exc_or_msg).__name__
            self.last_error = self._scrub(str(exc_or_msg))

    def record_transcript_error(self, exc: Exception, required: bool = False) -> None:
        with self._lock:
            self.transcript_failed += 1
            if required:
                self.transcript_required_failed = True
            self.transcript_last_error_class = type(exc).__name__
            self.transcript_last_error = self._scrub(str(exc))

    def snapshot(self, audio_health: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self._lock:
            ah = audio_health or {}
            degraded = (
                self.transcript_failed > 0
                or self.transcript_required_failed
                or ah.get("input_state") in ("error", "unavailable")
                or ah.get("output_state") in ("error", "unavailable")
                or not self.video_privacy_healthy
            )
            return {
                "provider": self.provider,
                "degraded": degraded,
                "provider_state": self.provider_state,
                "provider_ready": self.provider_ready,
                "reconnect_count": self.reconnect_count,
                "last_error_class": self.last_error_class,
                "last_error": self.last_error,
                "audio": ah,
                "transcript": {
                    "written": self.transcript_written,
                    "failed": self.transcript_failed,
                    "dropped": self.transcript_dropped,
                    "required_failed": self.transcript_required_failed,
                    "last_error_class": self.transcript_last_error_class,
                    "last_error": self.transcript_last_error,
                },
                "tools": {
                    "dispatched": self.tool_dispatched,
                    "deduplicated": self.tool_deduplicated,
                    "failed": self.tool_failed,
                    "retries": self.tool_retries,
                    "cancelled": self.tool_cancelled,
                    "in_flight": self.tool_in_flight,
                },
                "video": {
                    "frames_accepted": self.video_frames_accepted,
                    "stale_rejected": self.video_stale_rejected,
                    "last_epoch": self.video_last_epoch,
                    "privacy_healthy": self.video_privacy_healthy,
                },
            }


# ---------------------------------------------------------------------------
# Non-blocking async tool dispatcher & transcript writer (F-03, F-06, F-07, F-11)
# ---------------------------------------------------------------------------


class AsyncToolDispatcher:
    """Async, bounded-concurrency, idempotent tool dispatcher with deadline & retry policy."""

    def __init__(
        self,
        client: Any,
        health: BridgeHealth,
        max_concurrency: int = 4,
        default_timeout_secs: float = 10.0,
        max_retries: int = 2,
        backoff_base_secs: float = 0.05,
    ) -> None:
        self._client = client
        self._async_client: Optional[AsyncMachDiveClient] = (
            AsyncMachDiveClient(client, max_pool=max(2, max_concurrency))
            if isinstance(client, MachDiveClient)
            else None
        )
        self._health = health
        self._sem = asyncio.Semaphore(max(1, max_concurrency))
        self._timeout = max(0.1, default_timeout_secs)
        self._max_retries = max(0, max_retries)
        self._backoff_base = max(0.005, backoff_base_secs)
        self._dedup: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._in_flight: Dict[str, asyncio.Task[Dict[str, Any]]] = {}
        self._sent_keys: "OrderedDict[str, float]" = OrderedDict()
        self._lock = asyncio.Lock()

    async def _invoke_once(
        self,
        name: str,
        safe_args: Dict[str, Any],
        call_id: Optional[str],
        timeout_secs: float,
    ) -> Dict[str, Any]:
        if self._async_client is not None:
            return await self._async_client.voice_tool_call(
                name,
                safe_args,
                call_id=call_id,
                idempotency_key=call_id,
                timeout=timeout_secs,
            )

        def _call_sync() -> Dict[str, Any]:
            fn = self._client.voice_tool_call
            if _supports_idempotency_kwargs(fn):
                return fn(name, safe_args, call_id=call_id, idempotency_key=call_id)
            return fn(name, safe_args)

        return await asyncio.wait_for(asyncio.to_thread(_call_sync), timeout=timeout_secs)

    async def _query_tx_status(self, call_id: str) -> Optional[Dict[str, Any]]:
        try:
            if self._async_client is not None:
                return await self._async_client.tx_status(idempotency_key=call_id, timeout=2.0)
            if hasattr(self._client, "tx_status"):
                return await asyncio.wait_for(
                    asyncio.to_thread(self._client.tx_status, idempotency_key=call_id),
                    timeout=2.0,
                )
        except Exception:
            return None
        return None

    async def dispatch(
        self,
        name: str,
        arguments: Any,
        call_id: Optional[str] = None,
        timeout_secs: Optional[float] = None,
    ) -> Dict[str, Any]:
        read_only = is_read_only_tool(name)
        dedup_key = (call_id or "").strip()
        if not dedup_key and not read_only:
            # H3: Every mutating bridge call carries an explicit UUIDv4 idempotency_key.
            dedup_key = str(uuid.uuid4())
        if not read_only and isinstance(arguments, dict) and not arguments.get("idempotency_key"):
            arguments = dict(arguments)
            arguments["idempotency_key"] = dedup_key
        try:
            safe_args = validate_tool_arguments(name, arguments)
        except ToolValidationError as exc:
            self._health.tool_failed += 1
            return {"ok": False, "error": str(exc), "error_class": "ToolValidationError"}
        if dedup_key:
            async with self._lock:
                if dedup_key in self._dedup:
                    self._health.tool_deduplicated += 1
                    cached = dict(self._dedup[dedup_key])
                    cached["client_deduplicated"] = True
                    return cached
                existing_task = self._in_flight.get(dedup_key)
                if existing_task is not None:
                    self._health.tool_deduplicated += 1
                    task_to_wait = existing_task
                else:
                    task_to_wait = None
            if task_to_wait is not None:
                return dict(await asyncio.shield(task_to_wait))

        eff_timeout = timeout_secs if timeout_secs is not None else self._timeout
        safe_retry = read_only or bool(dedup_key)

        async def _reconcile_before_retry(err: Exception) -> Tuple[bool, Optional[Dict[str, Any]]]:
            """H3: Returns `(should_retry, recovered_or_terminal_result)` after querying `/tx/status`."""
            if read_only or not dedup_key:
                return True, None
            tx = await self._query_tx_status(dedup_key)
            if not tx or not isinstance(tx.get("transaction"), dict):
                return True, None
            trec = tx["transaction"]
            state = str(trec.get("state") or "")
            if state in ("committed", "result_delivered") and isinstance(trec.get("result"), dict):
                return False, dict(trec["result"])
            if state in ("executing", "prepared", "outcome_unknown", "finalization_failed"):
                return False, {
                    "ok": False,
                    "error": self._health._scrub(
                        f"Ambiguous error ({err}); server tx state={state}, refusing unsafe retry"
                    ),
                    "error_class": type(err).__name__,
                    "tx_id": trec.get("tx_id"),
                    "tx_state": state,
                    "action_executed": trec.get("action_executed"),
                }
            return True, None

        async def _execute() -> Dict[str, Any]:
            self._health.tool_in_flight += 1
            self._health.tool_dispatched += 1
            deadline = time.monotonic() + eff_timeout
            last_exc: Optional[Exception] = None
            try:
                async with self._sem:
                    for attempt in range(self._max_retries + 1):
                        rem = deadline - time.monotonic()
                        if rem <= 0.01:
                            raise asyncio.TimeoutError(f"Tool '{name}' deadline exceeded")
                        if dedup_key:
                            self._sent_keys[dedup_key] = time.monotonic()
                            while len(self._sent_keys) > 512:
                                self._sent_keys.popitem(last=False)
                        try:
                            res = await self._invoke_once(name, safe_args, dedup_key or None, rem)
                            return res
                        except asyncio.CancelledError:
                            raise
                        except MachDiveError as exc:
                            last_exc = exc
                            status = exc.status_code or 0
                            payload = exc.payload if isinstance(exc.payload, dict) else {}
                            msg_lc = str(exc).lower()
                            non_retryable_503 = (
                                status == 503
                                and (
                                    payload.get("tx_state") == "finalization_failed"
                                    or bool(payload.get("audit_degraded"))
                                    or "privacy" in msg_lc
                                    or "finalization_failed" in msg_lc
                                )
                            )
                            retryable = safe_retry and status in (429, 502, 503, 504) and not non_retryable_503
                            if not retryable or attempt >= self._max_retries:
                                break
                            if status >= 500 and exc.payload is None:
                                should_retry, rec = await _reconcile_before_retry(exc)
                                if not should_retry and rec is not None:
                                    return rec
                            self._health.tool_retries += 1
                            base_wait = exc.retry_after if (status == 429 and exc.retry_after) else (
                                self._backoff_base * (2**attempt)
                            )
                            jitter = random.uniform(0.0, 0.025)
                            wait_s = min(base_wait + jitter, max(0.01, deadline - time.monotonic()))
                            if wait_s <= 0.01:
                                break
                            await asyncio.sleep(wait_s)
                        except (OSError, TimeoutError, asyncio.TimeoutError) as exc:
                            last_exc = exc
                            if not safe_retry or attempt >= self._max_retries:
                                break
                            should_retry, rec = await _reconcile_before_retry(exc)
                            if not should_retry and rec is not None:
                                return rec
                            self._health.tool_retries += 1
                            wait_s = min(
                                self._backoff_base * (2**attempt) + random.uniform(0.0, 0.02),
                                max(0.01, deadline - time.monotonic()),
                            )
                            if wait_s <= 0.01:
                                break
                            await asyncio.sleep(wait_s)
                        except Exception as exc:
                            last_exc = exc
                            break

                self._health.tool_failed += 1
                self._health.set_error(last_exc or "Tool dispatch failed")
                err_out: Dict[str, Any] = {
                    "ok": False,
                    "error": self._health._scrub(str(last_exc or "Tool dispatch failed")),
                    "error_class": type(last_exc).__name__ if last_exc else "DispatchError",
                }
                if isinstance(last_exc, MachDiveError):
                    if last_exc.status_code is not None:
                        err_out["status_code"] = last_exc.status_code
                    if isinstance(last_exc.payload, dict):
                        for field in ("tx_id", "tx_state", "wal_tx_id", "action_executed", "executed_steps"):
                            if field in last_exc.payload:
                                err_out[field] = last_exc.payload[field]
                elif isinstance(last_exc, (TimeoutError, asyncio.TimeoutError)) and dedup_key:
                    tx = await self._query_tx_status(dedup_key)
                    if tx and isinstance(tx.get("transaction"), dict):
                        trec = tx["transaction"]
                        err_out["tx_state"] = trec.get("state")
                        err_out["action_executed"] = trec.get("action_executed")
                        err_out["tx_id"] = trec.get("tx_id")
                    else:
                        err_out["tx_state"] = "unknown_timeout"
                return err_out
            finally:
                self._health.tool_in_flight = max(0, self._health.tool_in_flight - 1)

        task = asyncio.create_task(_execute())
        if dedup_key:
            async with self._lock:
                self._in_flight[dedup_key] = task
        try:
            result = await task
        except asyncio.CancelledError:
            self._health.tool_cancelled += 1
            if dedup_key and dedup_key in self._sent_keys:
                tx = await self._query_tx_status(dedup_key)
                if tx and isinstance(tx.get("transaction"), dict):
                    trec = tx["transaction"]
                    st = trec.get("state")
                    if trec.get("action_executed"):
                        return {
                            "ok": False,
                            "cancelled": False,
                            "cancel_state": (
                                "finalization_failed"
                                if st == "finalization_failed"
                                else "committed_before_cancel"
                            ),
                            "tx_id": trec.get("tx_id"),
                            "tx_state": st,
                            "action_executed": True,
                        }
                return {
                    "ok": False,
                    "cancelled": False,
                    "cancel_state": "in_progress_uncertain",
                    "action_executed": None,
                }
            return {"ok": False, "cancelled": True, "cancel_state": "cancelled_before_start", "action_executed": False}
        finally:
            if dedup_key:
                async with self._lock:
                    self._in_flight.pop(dedup_key, None)

        if dedup_key:
            async with self._lock:
                self._dedup[dedup_key] = dict(result)
                while len(self._dedup) > 512:
                    self._dedup.popitem(last=False)
        return result

    async def cancel_call(self, call_id: str) -> Dict[str, Any]:
        """Cancels an in-flight call and queries the server as source of truth for its outcome (H3)."""
        cid = call_id.strip()
        async with self._lock:
            task = self._in_flight.get(cid)
            sent = cid in self._sent_keys
        if task is not None and not task.done():
            task.cancel()
            try:
                return await task
            except asyncio.CancelledError:
                pass
        if cid:
            tx = await self._query_tx_status(cid)
            if tx and isinstance(tx.get("transaction"), dict):
                trec = tx["transaction"]
                return {
                    "ok": True,
                    "cancel_state": (
                        "committed_before_cancel"
                        if trec.get("action_executed")
                        else "not_executed"
                    ),
                    "tx_state": trec.get("state"),
                    "action_executed": trec.get("action_executed"),
                }
            if sent:
                return {"ok": False, "cancel_state": "in_progress_uncertain"}
        return {"ok": True, "cancel_state": "cancelled_before_start", "action_executed": False}

    async def close(self) -> None:
        async with self._lock:
            tasks = list(self._in_flight.values())
            self._in_flight.clear()
        for t in tasks:
            if not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._async_client is not None:
            await self._async_client.close()


class AsyncTranscriptWriter:
    """Bounded async transcript persistence queue with explicit redacted error telemetry (F-06)."""

    def __init__(
        self,
        client: Any,
        health: BridgeHealth,
        policy: str = "best_effort",
        max_queue: int = 128,
    ) -> None:
        self._client = client
        self._async_client: Optional[AsyncMachDiveClient] = (
            AsyncMachDiveClient(client, max_pool=2) if isinstance(client, MachDiveClient) else None
        )
        self._health = health
        self.policy = policy if policy in ("best_effort", "required") else "best_effort"
        self._queue: asyncio.Queue[Optional[Tuple[str, str, Optional[str]]]] = asyncio.Queue(
            maxsize=max(4, max_queue)
        )
        self._worker: Optional[asyncio.Task[None]] = None
        self._closed = False

    def start(self) -> None:
        if self._worker is None or self._worker.done():
            self._closed = False
            self._worker = asyncio.create_task(self._drain_loop())

    def enqueue(self, speaker: str, text: str, intent: Optional[str] = None) -> None:
        clean = text.strip() if text else ""
        if not clean or self._closed:
            return
        self.start()
        item = (speaker, clean, intent)
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            self._health.transcript_dropped += 1
            print(
                json.dumps(
                    {
                        "event": "transcript_dropped",
                        "provider": self._health.provider,
                        "reason": "queue_full",
                    }
                )
            )

    async def _write_one(self, speaker: str, text: str, intent: Optional[str]) -> None:
        if self._async_client is not None:
            await self._async_client.record_voice_turn(
                speaker=speaker,
                text=text,
                mode="voice",
                intent=intent,
                timeout=3.0,
            )
            return
        await asyncio.wait_for(
            asyncio.to_thread(
                self._client.record_voice_turn,
                speaker=speaker,
                text=text,
                mode="voice",
                intent=intent,
            ),
            timeout=3.0,
        )

    async def _drain_loop(self) -> None:
        while True:
            item = await self._queue.get()
            if item is None:
                self._queue.task_done()
                break
            speaker, text, intent = item
            try:
                await self._write_one(speaker, text, intent)
                self._health.transcript_written += 1
            except Exception as exc:
                self._health.record_transcript_error(exc, required=(self.policy == "required"))
                print(
                    json.dumps(
                        {
                            "event": "transcript_write_failed",
                            "provider": self._health.provider,
                            "error_class": type(exc).__name__,
                            "policy": self.policy,
                        }
                    )
                )
            finally:
                self._queue.task_done()

    async def flush_and_close(self, timeout_secs: float = 2.0) -> None:
        self._closed = True
        if self._worker is not None and not self._worker.done():
            try:
                await asyncio.wait_for(self._queue.put(None), timeout=0.5)
                await asyncio.wait_for(self._worker, timeout=timeout_secs)
            except Exception:
                self._worker.cancel()
        if self._async_client is not None:
            await self._async_client.close()


# ---------------------------------------------------------------------------
# PCM16 resampling & real bidirectional speaker playback (F-01, F-08, F-09)
# ---------------------------------------------------------------------------


def resample_pcm16_mono(pcm16: bytes, src_rate: int, dst_rate: int) -> bytes:
    """Fast stdlib linear-interpolation resampler for mono signed 16-bit little-endian PCM."""
    if not pcm16 or src_rate <= 0 or dst_rate <= 0 or src_rate == dst_rate:
        return pcm16
    even_len = len(pcm16) & ~1
    if even_len == 0:
        return b""
    src = array.array("h")
    src.frombytes(pcm16[:even_len])
    if sys.byteorder != "little":
        src.byteswap()
    n_in = len(src)
    if n_in == 1:
        n_out = max(1, int(round(dst_rate / src_rate)))
        dst = array.array("h", [src[0]] * n_out)
    else:
        n_out = max(1, int(round(n_in * (dst_rate / src_rate))))
        step = (n_in - 1) / max(1, n_out - 1)
        dst = array.array("h", [0] * n_out)
        for i in range(n_out):
            pos = i * step
            idx = int(pos)
            frac = pos - idx
            s0 = src[idx]
            s1 = src[idx + 1] if idx + 1 < n_in else s0
            val = int(round(s0 + (s1 - s0) * frac))
            if val > 32767:
                val = 32767
            elif val < -32768:
                val = -32768
            dst[i] = val
    if sys.byteorder != "little":
        dst.byteswap()
    return dst.tobytes()


class AudioOutputSink:
    """Abstract real-time PCM16 speaker output device."""

    def open(self, sample_rate: int, channels: int = 1) -> None:
        return None

    def write(self, pcm16: bytes) -> None:
        return None

    def reset(self) -> None:
        return None

    def close(self) -> None:
        return None

    def health(self) -> Dict[str, Any]:
        return {"sink": type(self).__name__, "state": "ok"}


class FakeAudioOutSink(AudioOutputSink):
    """Deterministic fake/loopback output sink for automated tests & contract suites."""

    def __init__(self, max_recorded_chunks: int = 4096) -> None:
        self.sample_rate = 24000
        self.channels = 1
        self.opened = False
        self.closed = False
        self.chunks: List[bytes] = []
        self.total_bytes = 0
        self.reset_count = 0
        self.max_recorded_chunks = max_recorded_chunks
        self._lock = threading.Lock()

    def open(self, sample_rate: int, channels: int = 1) -> None:
        with self._lock:
            self.sample_rate = sample_rate
            self.channels = channels
            self.opened = True
            self.closed = False

    def write(self, pcm16: bytes) -> None:
        if not pcm16:
            return
        with self._lock:
            if not self.opened:
                self.opened = True
            self.total_bytes += len(pcm16)
            if len(self.chunks) < self.max_recorded_chunks:
                self.chunks.append(pcm16)

    def reset(self) -> None:
        with self._lock:
            self.reset_count += 1

    def close(self) -> None:
        with self._lock:
            self.closed = True

    def health(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "sink": "fake",
                "state": "closed" if self.closed else ("ready" if self.opened else "idle"),
                "sample_rate": self.sample_rate,
                "total_bytes": self.total_bytes,
                "reset_count": self.reset_count,
            }


if sys.platform == "win32":

    class _WAVEFORMATEX(ctypes.Structure):
        _fields_ = [
            ("wFormatTag", wintypes.WORD),
            ("nChannels", wintypes.WORD),
            ("nSamplesPerSec", wintypes.DWORD),
            ("nAvgBytesPerSec", wintypes.DWORD),
            ("nBlockAlign", wintypes.WORD),
            ("wBitsPerSample", wintypes.WORD),
            ("cbSize", wintypes.WORD),
        ]

    class _WAVEHDR(ctypes.Structure):
        _fields_ = [
            ("lpData", ctypes.c_void_p),
            ("dwBufferLength", wintypes.DWORD),
            ("dwBytesRecorded", wintypes.DWORD),
            ("dwUser", ctypes.c_size_t),
            ("dwFlags", wintypes.DWORD),
            ("dwLoops", wintypes.DWORD),
            ("lpNext", ctypes.c_void_p),
            ("reserved", ctypes.c_size_t),
        ]

    class _WAVEOUTCAPSW(ctypes.Structure):
        _fields_ = [
            ("wMid", wintypes.WORD),
            ("wPid", wintypes.WORD),
            ("vDriverVersion", wintypes.UINT),
            ("szPname", wintypes.WCHAR * 32),
            ("dwFormats", wintypes.DWORD),
            ("wChannels", wintypes.WORD),
            ("wReserved1", wintypes.WORD),
            ("dwSupport", wintypes.DWORD),
        ]


class WinMMWaveOutSink(AudioOutputSink):
    """Zero-dependency Windows speaker output via `winmm.dll` waveOut with instant `waveOutReset`."""

    WAVE_MAPPER = 0xFFFFFFFF
    WAVE_FORMAT_PCM = 1
    WHDR_DONE = 0x00000001
    WHDR_PREPARED = 0x00000002

    def __init__(self, device: str = "default", max_inflight: int = 16) -> None:
        self.device = device
        self.max_inflight = max(4, max_inflight)
        self.sample_rate = 24000
        self.channels = 1
        self._hwo = ctypes.c_void_p()
        self._winmm: Any = None
        self._inflight: List[Tuple[_WAVEHDR, Any]] = []
        self._lock = threading.Lock()
        self.state = "idle"
        self.last_error: Optional[str] = None
        self.total_bytes = 0
        self.reset_count = 0
        self.cold_reset_ms: Optional[float] = None
        self._reset_latencies_ms: deque[float] = deque(maxlen=64)

    def warmup(self, cycles: int = 3) -> List[float]:
        """Wakes Windows Audio Engine (WASAPI/AudioSrv) with silent buffers before measurement."""
        silence = b"\x00\x00" * max(240, self.sample_rate // 20)
        timings: List[float] = []
        for _ in range(max(1, cycles)):
            self.write(silence)
            t0 = time.perf_counter()
            self.reset()
            timings.append(round((time.perf_counter() - t0) * 1000.0, 4))
        return timings

    def _resolve_device_id(self, winmm: Any) -> int:
        count = int(winmm.waveOutGetNumDevs())
        if count <= 0:
            raise RuntimeError("No Windows waveOut audio output devices detected")
        dev = (self.device or "default").strip()
        if not dev or dev.lower() == "default":
            return self.WAVE_MAPPER
        if dev.isdigit():
            idx = int(dev)
            if 0 <= idx < count:
                return idx
            raise RuntimeError(f"waveOut device index {idx} out of range (0..{count - 1})")
        needle = dev.lower()
        for idx in range(count):
            caps = _WAVEOUTCAPSW()
            if winmm.waveOutGetDevCapsW(idx, ctypes.byref(caps), ctypes.sizeof(caps)) == 0:
                if needle in caps.szPname.lower():
                    return idx
        raise RuntimeError(f"waveOut output device matching '{dev}' not found")

    def _configure_winmm(self, winmm: Any) -> None:
        winmm.waveOutGetNumDevs.restype = ctypes.c_uint32
        winmm.waveOutGetNumDevs.argtypes = []
        winmm.waveOutGetDevCapsW.restype = ctypes.c_uint32
        winmm.waveOutGetDevCapsW.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_uint32]
        winmm.waveOutOpen.restype = ctypes.c_uint32
        winmm.waveOutOpen.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.c_uint32,
        ]
        winmm.waveOutPrepareHeader.restype = ctypes.c_uint32
        winmm.waveOutPrepareHeader.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        winmm.waveOutWrite.restype = ctypes.c_uint32
        winmm.waveOutWrite.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        winmm.waveOutUnprepareHeader.restype = ctypes.c_uint32
        winmm.waveOutUnprepareHeader.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        winmm.waveOutReset.restype = ctypes.c_uint32
        winmm.waveOutReset.argtypes = [ctypes.c_void_p]
        winmm.waveOutClose.restype = ctypes.c_uint32
        winmm.waveOutClose.argtypes = [ctypes.c_void_p]

    def _open_locked(self, sample_rate: int, channels: int = 1) -> None:
        if sys.platform != "win32":
            self.state = "unavailable"
            self.last_error = "WinMMWaveOutSink is Windows-only"
            raise RuntimeError(self.last_error)
        if self._hwo.value:
            return
        try:
            winmm = ctypes.WinDLL("winmm")
            self._configure_winmm(winmm)
            dev_id = self._resolve_device_id(winmm)
            self.sample_rate = sample_rate
            self.channels = channels
            block_align = channels * 2
            wfx = _WAVEFORMATEX(
                wFormatTag=self.WAVE_FORMAT_PCM,
                nChannels=channels,
                nSamplesPerSec=sample_rate,
                nAvgBytesPerSec=sample_rate * block_align,
                nBlockAlign=block_align,
                wBitsPerSample=16,
                cbSize=0,
            )
            hwo = ctypes.c_void_p()
            rc = int(winmm.waveOutOpen(ctypes.byref(hwo), dev_id, ctypes.byref(wfx), 0, 0, 0))
            if rc != 0:
                raise RuntimeError(f"waveOutOpen failed with MMRESULT={rc}")
            self._winmm = winmm
            self._hwo = hwo
            self.state = "ready"
            self.last_error = None
        except Exception as exc:
            self.state = "error"
            self.last_error = str(exc)
            raise

    def open(self, sample_rate: int, channels: int = 1) -> None:
        with self._lock:
            self._open_locked(sample_rate, channels)

    def _reap_locked(self, force_all: bool = False) -> None:
        if not self._hwo.value or self._winmm is None:
            self._inflight.clear()
            return
        remaining: List[Tuple[_WAVEHDR, Any]] = []
        for hdr, buf in self._inflight:
            if force_all or (hdr.dwFlags & self.WHDR_DONE):
                if hdr.dwFlags & self.WHDR_PREPARED:
                    rc = int(
                        self._winmm.waveOutUnprepareHeader(
                            self._hwo, ctypes.byref(hdr), ctypes.sizeof(hdr)
                        )
                    )
                    if rc == 33:  # WAVERR_STILLPLAYING: retain buffer to prevent UAF
                        remaining.append((hdr, buf))
            else:
                remaining.append((hdr, buf))
        self._inflight = remaining

    def write(self, pcm16: bytes) -> None:
        if not pcm16:
            return
        with self._lock:
            if not self._hwo.value:
                self._open_locked(self.sample_rate, self.channels)
            self._reap_locked(force_all=False)
            deadline = time.monotonic() + 2.0
            while len(self._inflight) >= self.max_inflight:
                if time.monotonic() >= deadline:
                    self.state = "error"
                    self.last_error = "WinMM audio output stalled"
                    raise RuntimeError(self.last_error)
                self._lock.release()
                time.sleep(0.004)
                self._lock.acquire()
                self._reap_locked(force_all=False)
                if not self._hwo.value:
                    return
            buf = ctypes.create_string_buffer(pcm16, len(pcm16))
            hdr = _WAVEHDR(lpData=ctypes.cast(buf, ctypes.c_void_p), dwBufferLength=len(pcm16))
            rc = int(self._winmm.waveOutPrepareHeader(self._hwo, ctypes.byref(hdr), ctypes.sizeof(hdr)))
            if rc != 0:
                self.state = "error"
                self.last_error = f"waveOutPrepareHeader failed: MMRESULT={rc}"
                raise RuntimeError(self.last_error)
            rc = int(self._winmm.waveOutWrite(self._hwo, ctypes.byref(hdr), ctypes.sizeof(hdr)))
            if rc != 0:
                self._winmm.waveOutUnprepareHeader(self._hwo, ctypes.byref(hdr), ctypes.sizeof(hdr))
                self.state = "error"
                self.last_error = f"waveOutWrite failed: MMRESULT={rc}"
                raise RuntimeError(self.last_error)
            self._inflight.append((hdr, buf))
            self.total_bytes += len(pcm16)

    def reset(self) -> None:
        with self._lock:
            self.reset_count += 1
            if self._hwo.value and self._winmm is not None:
                t0 = time.perf_counter()
                self._winmm.waveOutReset(self._hwo)
                self._reap_locked(force_all=True)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if self.cold_reset_ms is None:
                    self.cold_reset_ms = round(dt_ms, 4)
                self._reset_latencies_ms.append(round(dt_ms, 4))

    def close(self) -> None:
        with self._lock:
            if self._hwo.value and self._winmm is not None:
                try:
                    self._winmm.waveOutReset(self._hwo)
                    self._reap_locked(force_all=True)
                    self._winmm.waveOutClose(self._hwo)
                finally:
                    self._hwo = ctypes.c_void_p()
            self.state = "closed"

    def health(self) -> Dict[str, Any]:
        with self._lock:
            samples = list(self._reset_latencies_ms)
            warm_p50 = round(statistics.median(samples), 4) if samples else None
            warm_max = round(max(samples), 4) if samples else None
            return {
                "sink": "winmm_waveout",
                "device": self.device,
                "state": self.state,
                "sample_rate": self.sample_rate,
                "inflight_buffers": len(self._inflight),
                "total_bytes": self.total_bytes,
                "reset_count": self.reset_count,
                "cold_reset_ms": self.cold_reset_ms,
                "warm_reset_p50_ms": warm_p50,
                "warm_reset_max_ms": warm_max,
                "last_error": self.last_error,
            }


class SubprocessAudioOutSink(AudioOutputSink):
    """Cross-platform fallback speaker sink using `pw-play`/`paplay`/`aplay` (Linux) or `ffplay`."""

    def __init__(self, device: str = "default") -> None:
        self.device = device
        self.sample_rate = 24000
        self.channels = 1
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._lock = threading.Lock()
        self.state = "idle"
        self.last_error: Optional[str] = None
        self.total_bytes = 0
        self.reset_count = 0

    def _build_cmd(self, sample_rate: int, channels: int) -> List[str]:
        if sys.platform.startswith("linux"):
            if shutil.which("pw-play"):
                cmd = ["pw-play", "--rate", str(sample_rate), "--channels", str(channels), "--format", "s16", "-"]
                return cmd
            if shutil.which("aplay"):
                cmd = ["aplay", "-q", "-f", "S16_LE", "-r", str(sample_rate), "-c", str(channels)]
                if self.device and self.device != "default":
                    cmd.extend(["-D", self.device])
                return cmd
        ffplay = shutil.which("ffplay")
        if ffplay:
            return [
                ffplay,
                "-loglevel",
                "quiet",
                "-nodisp",
                "-autoexit",
                "-f",
                "s16le",
                "-ar",
                str(sample_rate),
                "-ac",
                str(channels),
                "-i",
                "pipe:0",
            ]
        raise RuntimeError("No supported audio playback binary found (pw-play, aplay, or ffplay)")

    def _open_locked(self, sample_rate: int, channels: int = 1) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        self.sample_rate = sample_rate
        self.channels = channels
        try:
            cmd = self._build_cmd(sample_rate, channels)
            creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation,
            )
            self.state = "ready"
            self.last_error = None
        except Exception as exc:
            self.state = "unavailable"
            self.last_error = str(exc)
            raise

    def open(self, sample_rate: int, channels: int = 1) -> None:
        with self._lock:
            self._open_locked(sample_rate, channels)

    def write(self, pcm16: bytes) -> None:
        if not pcm16:
            return
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                self._open_locked(self.sample_rate, self.channels)
            assert self._proc is not None and self._proc.stdin is not None
            try:
                self._proc.stdin.write(pcm16)
                self._proc.stdin.flush()
                self.total_bytes += len(pcm16)
            except Exception as exc:
                self.state = "error"
                self.last_error = str(exc)
                self._stop_locked()
                raise

    def _stop_locked(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin is not None:
                    self._proc.stdin.close()
                self._proc.terminate()
                self._proc.wait(timeout=1.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            finally:
                self._proc = None

    def reset(self) -> None:
        with self._lock:
            self.reset_count += 1
            self._stop_locked()

    def close(self) -> None:
        with self._lock:
            self._stop_locked()
            self.state = "closed"

    def health(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "sink": "subprocess_audio",
                "device": self.device,
                "state": self.state,
                "sample_rate": self.sample_rate,
                "total_bytes": self.total_bytes,
                "reset_count": self.reset_count,
                "last_error": self.last_error,
            }


def create_default_output_sink(device: str = "default") -> AudioOutputSink:
    if sys.platform == "win32":
        return WinMMWaveOutSink(device=device)
    return SubprocessAudioOutSink(device=device)


class AudioBridgeIO:
    """Abstract bidirectional PCM16 audio transport for voice bridges."""

    async def read_input_chunk(self) -> Optional[bytes]:
        return None

    async def write_output_chunk(self, pcm16: bytes, sample_rate: Optional[int] = None) -> None:
        return None

    def flush_output(self) -> None:
        return None

    def health(self) -> Dict[str, Any]:
        return {"input_state": "idle", "output_state": "idle"}

    async def close(self) -> None:
        return None


class AsyncQueueAudioIO(AudioBridgeIO):
    """Deterministic bounded in-memory PCM16 audio I/O for embedding and integration tests."""

    def __init__(
        self,
        on_flush: Optional[Callable[[], None]] = None,
        max_output_chunks: int = 512,
        output_sink: Optional[AudioOutputSink] = None,
        output_rate: int = 24000,
    ) -> None:
        self.input_queue: asyncio.Queue[Optional[bytes]] = asyncio.Queue()
        self.output_chunks: List[bytes] = []
        self.max_output_chunks = max(1, max_output_chunks)
        self.dropped_output_chunks = 0
        self.output_sink = output_sink
        self.output_rate = output_rate
        self.flushes = 0
        self.closed = False
        self._on_flush = on_flush

    async def read_input_chunk(self) -> Optional[bytes]:
        if self.closed:
            return None
        return await self.input_queue.get()

    async def write_output_chunk(self, pcm16: bytes, sample_rate: Optional[int] = None) -> None:
        if self.closed or not pcm16:
            return
        routed = (
            resample_pcm16_mono(pcm16, sample_rate, self.output_rate)
            if sample_rate and sample_rate != self.output_rate
            else pcm16
        )
        if len(self.output_chunks) >= self.max_output_chunks:
            self.output_chunks.pop(0)
            self.dropped_output_chunks += 1
        self.output_chunks.append(routed)
        if self.output_sink is not None:
            self.output_sink.write(routed)

    def flush_output(self) -> None:
        self.flushes += 1
        self.output_chunks.clear()
        if self.output_sink is not None:
            self.output_sink.reset()
        if self._on_flush is not None:
            self._on_flush()

    def health(self) -> Dict[str, Any]:
        return {
            "input_state": "closed" if self.closed else "ready",
            "output_state": "closed" if self.closed else "ready",
            "output_queue_depth": len(self.output_chunks),
            "output_queue_capacity": self.max_output_chunks,
            "output_chunks_dropped": self.dropped_output_chunks,
            "flushes": self.flushes,
            "output_sink": self.output_sink.health() if self.output_sink is not None else None,
        }

    async def close(self) -> None:
        self.closed = True
        if self.output_sink is not None:
            self.output_sink.close()
        await self.input_queue.put(None)


def detect_ffmpeg_input_backend(requested: str = "auto") -> Tuple[str, str]:
    """Resolves platform-appropriate FFmpeg audio capture backend and default device syntax."""
    req = (requested or "auto").strip().lower()
    if req != "auto":
        return req, "default"
    if sys.platform == "win32":
        return "dshow", "default"
    if sys.platform == "darwin":
        return "avfoundation", ":0"
    if shutil.which("pactl") or os.environ.get("PULSE_SERVER"):
        return "pulse", "default"
    return "alsa", "default"


class FFmpegAudioIO(AudioBridgeIO):
    """Bidirectional PCM16 audio adapter: platform-aware FFmpeg mic capture + real bounded speaker playback."""

    def __init__(
        self,
        input_rate: int = 24000,
        output_rate: int = 24000,
        audio_device: Optional[str] = None,
        output_device: str = "default",
        input_backend: str = "auto",
        chunk_bytes: int = 4800,
        max_output_chunks: int = 64,
        output_sink: Optional[AudioOutputSink] = None,
    ) -> None:
        self.input_rate = input_rate
        self.output_rate = output_rate
        self.input_backend, default_in_dev = detect_ffmpeg_input_backend(input_backend)
        self.audio_device = audio_device or default_in_dev
        self.output_device = output_device
        self.chunk_bytes = chunk_bytes
        self.max_output_chunks = max(4, max_output_chunks)
        self.output_sink: AudioOutputSink = output_sink or create_default_output_sink(device=output_device)

        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._input_state = "idle"
        self._last_input_error: Optional[str] = None
        self._output_state = "idle"
        self._last_output_error: Optional[str] = None

        self._out_queue: queue.Queue[Optional[Tuple[int, bytes]]] = queue.Queue(
            maxsize=self.max_output_chunks
        )
        self._generation = 0
        self._gen_lock = threading.Lock()
        self._play_thread: Optional[threading.Thread] = None
        self._closed = False
        self.output_chunks_dropped = 0
        self.output_bytes_queued = 0
        self.flushes = 0

    def _build_ffmpeg_input_cmd(self, ffmpeg: str) -> List[str]:
        if self.input_backend == "dshow":
            spec = self.audio_device if self.audio_device.startswith("audio=") else f"audio={self.audio_device}"
        else:
            spec = self.audio_device
        return [
            ffmpeg,
            "-loglevel",
            "error",
            "-f",
            self.input_backend,
            "-i",
            spec,
            "-ar",
            str(self.input_rate),
            "-ac",
            "1",
            "-f",
            "s16le",
            "pipe:1",
        ]

    def _ensure_input_started(self) -> bool:
        if self._closed:
            return False
        if self._proc is not None and self._proc.poll() is None:
            return True
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            self._input_state = "unavailable"
            self._last_input_error = "ffmpeg executable not found in PATH"
            return False
        cmd = self._build_ffmpeg_input_cmd(ffmpeg)
        creation = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=creation,
            )
            self._input_state = "ready"
            self._last_input_error = None
            return True
        except OSError as exc:
            self._input_state = "error"
            self._last_input_error = f"{type(exc).__name__}: {exc}"
            return False

    def _ensure_output_started(self) -> None:
        if self._play_thread is not None and self._play_thread.is_alive():
            return
        self._play_thread = threading.Thread(target=self._playback_loop, name="machdive-audio-out", daemon=True)
        self._play_thread.start()

    def _playback_loop(self) -> None:
        try:
            self.output_sink.open(self.output_rate, 1)
            self._output_state = "ready"
            self._last_output_error = None
        except Exception as exc:
            self._output_state = "error"
            self._last_output_error = f"{type(exc).__name__}: {exc}"
            # Drain queued chunks so producer never blocks indefinitely.
        while not self._closed:
            try:
                item = self._out_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            if item is None:
                self._out_queue.task_done()
                break
            gen, pcm = item
            with self._gen_lock:
                cur_gen = self._generation
            if gen != cur_gen or not pcm:
                self._out_queue.task_done()
                continue
            if self._output_state == "error":
                self._out_queue.task_done()
                continue
            try:
                self.output_sink.write(pcm)
            except Exception as exc:
                self._output_state = "error"
                self._last_output_error = f"{type(exc).__name__}: {exc}"
            finally:
                self._out_queue.task_done()

    async def read_input_chunk(self) -> Optional[bytes]:
        if not self._ensure_input_started() or self._proc is None or self._proc.stdout is None:
            await asyncio.sleep(0.1)
            return None
        data = await asyncio.to_thread(self._proc.stdout.read, self.chunk_bytes)
        if not data and self._proc.poll() is not None:
            err_msg = ""
            if self._proc.stderr is not None:
                try:
                    err_msg = self._proc.stderr.read(512).decode("utf-8", "replace").strip()
                except Exception:
                    pass
            self._input_state = "error"
            self._last_input_error = err_msg or f"ffmpeg exited with code {self._proc.returncode}"
            self._proc = None
            return None
        return data or None

    async def write_output_chunk(self, pcm16: bytes, sample_rate: Optional[int] = None) -> None:
        if self._closed or not pcm16:
            return
        self._ensure_output_started()
        routed = (
            resample_pcm16_mono(pcm16, sample_rate, self.output_rate)
            if sample_rate and sample_rate != self.output_rate
            else pcm16
        )
        with self._gen_lock:
            gen = self._generation
        item = (gen, routed)
        for _ in range(4):
            try:
                self._out_queue.put_nowait(item)
                self.output_bytes_queued += len(routed)
                break
            except queue.Full:
                try:
                    self._out_queue.get_nowait()
                    self._out_queue.task_done()
                    self.output_chunks_dropped += 1
                except queue.Empty:
                    continue

    def flush_output(self) -> None:
        self.flushes += 1
        with self._gen_lock:
            self._generation += 1
        while True:
            try:
                self._out_queue.get_nowait()
                self._out_queue.task_done()
            except queue.Empty:
                break
        try:
            self.output_sink.reset()
        except Exception as exc:
            self._output_state = "error"
            self._last_output_error = f"{type(exc).__name__}: {exc}"

    def health(self) -> Dict[str, Any]:
        return {
            "input_backend": self.input_backend,
            "input_device": self.audio_device,
            "input_rate": self.input_rate,
            "input_state": self._input_state,
            "last_input_error": self._last_input_error,
            "output_rate": self.output_rate,
            "output_device": self.output_device,
            "output_state": self._output_state,
            "last_output_error": self._last_output_error,
            "output_queue_depth": self._out_queue.qsize(),
            "output_queue_capacity": self.max_output_chunks,
            "output_chunks_dropped": self.output_chunks_dropped,
            "output_bytes_queued": self.output_bytes_queued,
            "flushes": self.flushes,
            "output_sink": self.output_sink.health(),
        }

    async def close(self) -> None:
        self._closed = True
        self.flush_output()
        try:
            self._out_queue.put_nowait(None)
        except queue.Full:
            pass
        if self._play_thread is not None and self._play_thread.is_alive():
            await asyncio.to_thread(self._play_thread.join, 2.0)
        try:
            self.output_sink.close()
        except Exception:
            pass
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            finally:
                for pipe in (self._proc.stdout, self._proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except Exception:
                            pass
                self._proc = None
