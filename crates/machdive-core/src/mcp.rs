use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Returns the canonical MCP tool definitions exposed by MachDive across all agents.
pub fn mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "machdive_status",
                "description": "Check MachDive HyperLive daemon health, GPU capture backend (WGC/DXGI/GDI), FPS, ring-buffer depth/memory, capture health, token TTL, auth role, and safety state.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_observe",
                "description": "Capture an instant observation from the live 60 FPS GPU ring buffer. Use mode='foveal' (default) for ultra-low-token peripheral overview + 1:1 native-res crop of changed pixels, 'filmstrip' for temporal motion frames, 'annotated' for SoM + dirty-region overlay, 'full', or 'telemetry_only'.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": ["foveal", "delta_patch", "filmstrip", "full", "annotated", "telemetry_only"],
                            "default": "foveal"
                        },
                        "scale": { "type": "number", "default": 0.55 },
                        "quality": { "type": "integer", "default": 78 },
                        "include_elements": { "type": "boolean", "default": false },
                        "app_filter": { "type": "string" },
                        "filmstrip_frames": { "type": "integer", "default": 4 },
                        "filmstrip_seconds": { "type": "number", "default": 1.5 },
                        "draw_grid": { "type": "boolean", "default": true }
                    }
                }
            },
            {
                "name": "machdive_watch",
                "description": "Wait asynchronously on the live GPU video stream for UI motion to settle ('settle'), new motion to start ('motion'), or a specific screen region to change ('region_change') without polling.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "event": {
                            "type": "string",
                            "enum": ["settle", "motion", "region_change"],
                            "default": "settle"
                        },
                        "timeout_ms": { "type": "integer", "default": 3000 },
                        "quiet_ms": { "type": "integer", "default": 90 },
                        "region": {
                            "type": "object",
                            "properties": {
                                "x": { "type": "integer" },
                                "y": { "type": "integer" },
                                "w": { "type": "integer" },
                                "h": { "type": "integer" }
                            }
                        }
                    }
                }
            },
            {
                "name": "machdive_act",
                "description": "Execute a multi-step ReflexBus batch of mouse, keyboard, clipboard paste, window, HUD, and visual-wait actions in a single zero-cold-start call with hardware human-takeover protection.",
                "inputSchema": {
                    "type": "object",
                    "required": ["steps"],
                    "properties": {
                        "steps": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["op"],
                                "properties": {
                                    "op": { "type": "string" }
                                },
                                "additionalProperties": true
                            }
                        },
                        "verify_change": { "type": "boolean", "default": false },
                        "allow_destructive": { "type": "boolean", "default": false },
                        "settle_after": { "type": "boolean", "default": true },
                        "settle_quiet_ms": { "type": "integer", "default": 90 },
                        "return_observation": { "type": "boolean", "default": true }
                    }
                }
            },
            {
                "name": "machdive_clip",
                "description": "Encode an H.264 MP4 micro-clip directly from the RAM video ring buffer (last N seconds) for multimodal video inspection or debugging.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "seconds": { "type": "number", "default": 2.0 },
                        "fps": { "type": "integer", "default": 30 },
                        "out_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "machdive_windows",
                "description": "List visible desktop windows and optionally inspect interactive UIA accessibility elements with exact screen coordinates.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_elements": { "type": "boolean", "default": false },
                        "app_filter": { "type": "string" }
                    }
                }
            },
            {
                "name": "machdive_hud",
                "description": "Control the transparent click-through MachHUD desktop overlay (toggle on/off, draw target bounding box & label, or clear).",
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["on", "off", "clear", "annotate"]
                        },
                        "rect": {
                            "type": "object",
                            "properties": {
                                "x": { "type": "integer" },
                                "y": { "type": "integer" },
                                "w": { "type": "integer" },
                                "h": { "type": "integer" }
                            }
                        },
                        "label": { "type": "string" },
                        "color": { "type": "string", "default": "#00E5FF" },
                        "ttl_ms": { "type": "integer", "default": 2500 }
                    }
                }
            },
            {
                "name": "machdive_safety",
                "description": "Inspect, pause, or resume MachDive human-takeover safety state (resume and full set_blocklist require admin role; operators may pause or use add_blocklist).",
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["status", "pause", "resume", "add_blocklist", "set_blocklist"]
                        },
                        "blocklist": {
                            "type": "array",
                            "items": { "type": "string" }
                        }
                    }
                }
            },
            {
                "name": "machdive_reflex",
                "description": "Closed-loop sub-20ms visual reflex: watches the live 60 FPS GPU stream for a trigger (motion, settle, region_change, popup, window_appear) and fires then_steps immediately inside the daemon with zero LLM round-trip.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trigger", "then_steps"],
                    "properties": {
                        "trigger": {
                            "type": "object",
                            "properties": {
                                "kind": { "type": "string", "enum": ["motion", "settle", "region_change", "popup", "window_appear"], "default": "motion" },
                                "min_changed_ratio": { "type": "number", "default": 0.002 },
                                "quiet_ms": { "type": "integer", "default": 90 },
                                "region": { "type": "object" },
                                "app": { "type": "string" }
                            }
                        },
                        "then_steps": { "type": "array", "items": { "type": "object" } },
                        "timeout_ms": { "type": "integer", "default": 5000 },
                        "allow_destructive": { "type": "boolean", "default": false },
                        "return_observation": { "type": "boolean", "default": false }
                    }
                }
            },
            {
                "name": "machdive_events",
                "description": "Read the live optical event timeline (window_focus_changed, popup_appeared, region_mutated, motion_started, ui_settled, reflex_fired) without taking a screenshot.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "since_id": { "type": "integer", "default": 0 },
                        "limit": { "type": "integer", "default": 40 }
                    }
                }
            }
        ]
    })
}

pub fn mcp_initialize_result() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": { "listChanged": false }
        },
        "serverInfo": {
            "name": "machdive",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_tools_list_contains_all_ten_tools() {
        let v = mcp_tools_list();
        let tools = v["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 10);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"machdive_observe"));
        assert!(names.contains(&"machdive_act"));
        assert!(names.contains(&"machdive_clip"));
        assert!(names.contains(&"machdive_reflex"));
        assert!(names.contains(&"machdive_events"));
    }
}
