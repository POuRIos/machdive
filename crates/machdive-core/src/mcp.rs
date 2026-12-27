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
                "description": "Check MachDive HyperLive daemon health, lazy/on-demand capture state (capture_active, capture_state, idle_stop_secs, wgc_border_hidden), GPU capture backend (WGC/DXGI/GDI), FPS, ring-buffer depth/memory, token TTL, auth role, and safety state.",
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
                        "draw_grid": { "type": "boolean", "default": true },
                        "region": {
                            "type": "object",
                            "description": "Optional screen-coordinate Region of Interest (ROI) for ultra-fast 1:1 chart/orderbook scanning.",
                            "properties": {
                                "x": { "type": "integer" },
                                "y": { "type": "integer" },
                                "w": { "type": "integer" },
                                "h": { "type": "integer" }
                            }
                        }
                    },
                    "additionalProperties": false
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
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_act",
                "description": "Execute a multi-step ReflexBus batch of mouse, keyboard, clipboard paste, window, HUD, and visual-wait actions in a single call with hardware human-takeover protection. Destructive actions cannot be self-approved by agents; pass an out-of-band human approval_token when required.",
                "inputSchema": {
                    "type": "object",
                    "required": ["steps", "idempotency_key"],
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
                        "approval_token": { "type": "string" },
                        "settle_after": { "type": "boolean", "default": true },
                        "settle_quiet_ms": { "type": "integer", "default": 90 },
                        "return_observation": { "type": "boolean", "default": true },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "target_process": { "type": "string", "maxLength": 256 },
                        "target_app": { "type": "string", "maxLength": 256 }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_clip",
                "description": "Encode an H.264 MP4 micro-clip directly from the RAM video ring buffer (last N seconds) for multimodal video inspection or debugging.",
                "inputSchema": {
                    "type": "object",
                    "required": ["idempotency_key"],
                    "properties": {
                        "seconds": { "type": "number", "default": 2.0 },
                        "fps": { "type": "integer", "default": 30 },
                        "out_path": { "type": "string" },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "additionalProperties": false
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
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_hud",
                "description": "Control the transparent click-through MachHUD desktop overlay (toggle on/off, draw target bounding box & label, or clear).",
                "inputSchema": {
                    "type": "object",
                    "required": ["action", "idempotency_key"],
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
                        "ttl_ms": { "type": "integer", "default": 2500 },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_safety",
                "description": "Inspect, pause, resume, or update MachDive privacy policy atomically under WAL strict audit (resume, set_blocklist, set_allowlist, and set_privacy_mode require admin role; operators may pause or add_blocklist).",
                "inputSchema": {
                    "type": "object",
                    "required": ["action", "idempotency_key"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["status", "pause", "resume", "add_blocklist", "set_blocklist", "set_allowlist", "set_privacy_mode"]
                        },
                        "blocklist": {
                            "type": "array",
                            "items": { "type": "string" }
                        },
                        "allowlist": {
                            "type": "array",
                            "items": { "type": "string" }
                        },
                        "privacy_mode": {
                            "type": "string",
                            "enum": ["blocklist", "allowlist"]
                        },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_reflex",
                "description": "Single-shot closed-loop visual reflex: watches the live 60 FPS GPU stream for a trigger (motion, settle, region_change, popup, window_appear) and fires safe non-destructive then_steps immediately inside the daemon with zero LLM round-trip. Destructive, close_window, and launch steps are unconditionally rejected.",
                "inputSchema": {
                    "type": "object",
                    "required": ["trigger", "then_steps", "idempotency_key"],
                    "properties": {
                        "trigger": {
                            "type": "object",
                            "properties": {
                                "kind": { "type": "string", "enum": ["motion", "settle", "region_change", "popup", "window_appear"], "default": "motion" },
                                "min_changed_ratio": { "type": "number", "default": 0.002 },
                                "quiet_ms": { "type": "integer", "default": 90 },
                                "region": { "type": "object" },
                                "app": { "type": "string" },
                                "process_name": { "type": "string" }
                            }
                        },
                        "then_steps": { "type": "array", "items": { "type": "object" } },
                        "timeout_ms": { "type": "integer", "default": 5000 },
                        "max_fires": { "type": "integer", "default": 1 },
                        "return_observation": { "type": "boolean", "default": false },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "additionalProperties": false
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
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_audit",
                "description": "Read the structured security and control audit log (auth events, destructive denials, human approvals, reflex arm/fire/reject, safety takeovers, idle transitions, WAL transactions).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "since_id": { "type": "integer", "default": 0 },
                        "limit": { "type": "integer", "default": 40 }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "machdive_interact",
                "description": "Unified typed or voice conversational turn operating on the exact same MachDive session, task context, RBAC permissions, approval store, and safety controls. Destructive intents automatically route to out-of-band human approval.",
                "inputSchema": {
                    "type": "object",
                    "required": ["text", "idempotency_key"],
                    "properties": {
                        "text": { "type": "string" },
                        "mode": { "type": "string", "enum": ["typed", "voice"], "default": "typed" },
                        "execute": { "type": "boolean", "default": true },
                        "observe_context": { "type": "boolean", "default": true },
                        "approval_token": { "type": "string" },
                        "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "additionalProperties": false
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
    fn mcp_tools_list_contains_twelve_tools_without_allow_destructive() {
        let v = mcp_tools_list();
        let tools = v["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 12);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"machdive_observe"));
        assert!(names.contains(&"machdive_act"));
        assert!(names.contains(&"machdive_clip"));
        assert!(names.contains(&"machdive_reflex"));
        assert!(names.contains(&"machdive_events"));
        assert!(names.contains(&"machdive_audit"));
        assert!(names.contains(&"machdive_interact"));

        let serialized = serde_json::to_string(&v).unwrap();
        assert!(!serialized.contains("allow_destructive"));

        // Every tool's top-level inputSchema must enforce additionalProperties: false (H3/H4).
        for tool in tools {
            let tname = tool["name"].as_str().unwrap();
            assert_eq!(
                tool["inputSchema"]["additionalProperties"],
                json!(false),
                "{tname} must enforce additionalProperties: false"
            );
        }
        let act_tool = tools.iter().find(|t| t["name"] == "machdive_act").unwrap();
        assert!(act_tool["inputSchema"]["properties"]["target_process"].is_object());
        assert!(act_tool["inputSchema"]["properties"]["idempotency_key"].is_object());
        let interact_tool = tools
            .iter()
            .find(|t| t["name"] == "machdive_interact")
            .unwrap();
        assert!(interact_tool["inputSchema"]["properties"]["idempotency_key"].is_object());

        // H3 (3b): all 6 mutating tools MUST require idempotency_key with minLength >= 1.
        for req_tool in [
            "machdive_act",
            "machdive_clip",
            "machdive_hud",
            "machdive_safety",
            "machdive_reflex",
            "machdive_interact",
        ] {
            let t = tools
                .iter()
                .find(|t| t["name"] == req_tool)
                .unwrap_or_else(|| panic!("missing tool {req_tool}"));
            let req = t["inputSchema"]["required"].as_array().unwrap();
            assert!(
                req.iter().any(|v| v.as_str() == Some("idempotency_key")),
                "{req_tool} must require idempotency_key"
            );
            assert_eq!(
                t["inputSchema"]["properties"]["idempotency_key"]["minLength"],
                json!(1),
                "{req_tool} must set minLength: 1 on idempotency_key"
            );
        }
        for ro_tool in [
            "machdive_status",
            "machdive_observe",
            "machdive_watch",
            "machdive_windows",
            "machdive_events",
            "machdive_audit",
        ] {
            let t = tools
                .iter()
                .find(|t| t["name"] == ro_tool)
                .unwrap_or_else(|| panic!("missing tool {ro_tool}"));
            let has_req = t["inputSchema"]["required"]
                .as_array()
                .map(|arr| arr.iter().any(|v| v.as_str() == Some("idempotency_key")))
                .unwrap_or(false);
            assert!(!has_req, "{ro_tool} must not require idempotency_key");
        }
    }
}
