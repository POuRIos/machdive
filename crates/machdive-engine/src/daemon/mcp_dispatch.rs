use crate::daemon::actions::{act_internal, act_requires_capture, ActValidationError};
use crate::daemon::handlers::{build_status, observe_internal, watch_internal};
use crate::daemon::pipeline::get_cached_windows;
use crate::daemon::reflex::reflex_internal;
use crate::daemon::voice::interact_internal;
use crate::daemon::{ensure_capture_active, AppState};
use crate::video_clip::encode_ring_clip;
use machdive_core::mcp::{mcp_initialize_result, mcp_tools_list, JsonRpcRequest, JsonRpcResponse};
use machdive_core::protocol::{
    ActBatchRequest, ClipRequest, ObserveRequest, Rect, ReflexRequest, WatchEvent, WatchRequest,
};
use machdive_core::security::{validate_clip_path, verify_canonical_clip_target, Role};
use serde_json::{json, Value};
use std::sync::Arc;

pub async fn dispatch_mcp_request(
    state: &Arc<AppState>,
    req: JsonRpcRequest,
    role: Role,
) -> JsonRpcResponse {
    match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(req.id, mcp_initialize_result()),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(req.id, json!({})),
        "tools/list" => JsonRpcResponse::ok(req.id, mcp_tools_list()),
        "tools/call" => {
            let name = req.params["name"].as_str().unwrap_or("");
            let args = req.params["arguments"].clone();
            match execute_mcp_tool(state, name, args, role).await {
                Ok(val) => JsonRpcResponse::ok(req.id, val),
                Err(msg) => JsonRpcResponse::ok(
                    req.id,
                    json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": msg }]
                    }),
                ),
            }
        }
        other => JsonRpcResponse::err(req.id, -32601, format!("Method not found: {other}")),
    }
}

async fn execute_mcp_tool(
    state: &Arc<AppState>,
    name: &str,
    args: Value,
    role: Role,
) -> Result<Value, String> {
    match name {
        "machdive_status" => {
            let st = build_status(state, role);
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&st).unwrap_or_default() }]
            }))
        }
        "machdive_observe" => {
            let _lease = ensure_capture_active(state, 4000).await?;
            let req: ObserveRequest = serde_json::from_value(args).unwrap_or_default();
            let st_obs = state.clone();
            let resp = tokio::task::spawn_blocking(move || observe_internal(&st_obs, req))
                .await
                .map_err(|e| format!("observe task join error: {e}"))??;
            let mut content = Vec::new();
            if let Some(b64) = &resp.image_base64 {
                content.push(json!({
                    "type": "image",
                    "data": b64,
                    "mimeType": resp.mime_type
                }));
            }
            let summary = json!({
                "mode": resp.mode,
                "screen": [resp.screen_width, resp.screen_height],
                "image": [resp.image_width, resp.image_height],
                "payload_bytes": resp.payload_bytes,
                "foveal_crop_rect": resp.foveal_crop_rect,
                "cursor": resp.cursor,
                "motion": resp.motion,
                "active_window": resp.active_window,
                "elements": resp.elements,
                "redacted_windows": resp.redacted_windows,
                "encode_ms": resp.encode_ms,
                "processing_ms": resp.processing_ms,
                "cache_hit": resp.cache_hit,
                "frame_seq": resp.frame_seq,
                "latest_seq": resp.latest_seq,
                "frame_age_ms": resp.frame_age_ms,
                "stale": resp.stale,
                "recent_events": resp.recent_events
            });
            content.push(json!({ "type": "text", "text": serde_json::to_string(&summary).unwrap_or_default() }));
            Ok(json!({ "content": content }))
        }
        "machdive_watch" => {
            let _lease = ensure_capture_active(state, 4000).await?;
            let req: WatchRequest = serde_json::from_value(args).unwrap_or(WatchRequest {
                event: WatchEvent::Settle,
                timeout_ms: 3000,
                quiet_ms: 90,
                min_changed_ratio: 0.002,
                region: None,
            });
            let resp = watch_internal(state, req).await?;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
        }
        "machdive_act" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_act".to_string());
            }
            let mut req: ActBatchRequest =
                serde_json::from_value(args).map_err(|e| format!("invalid act args: {e}"))?;
            let idem_key = machdive_core::idempotency::normalize_idempotency_key(
                req.idempotency_key.as_deref(),
            )
            .ok_or_else(|| {
                "idempotency_key_required: machdive_act requires a non-empty idempotency_key"
                    .to_string()
            })?;
            req.idempotency_key = Some(idem_key);
            // Security invariant: agents calling MCP can NEVER self-approve destructive actions.
            req.allow_destructive = false;
            let _lease = if act_requires_capture(&req) {
                Some(ensure_capture_active(state, 4000).await?)
            } else {
                None
            };
            let resp = act_internal(state, req, role)
                .await
                .map_err(ActValidationError::into_message)?;
            let mut content = Vec::new();
            if let Some(obs) = &resp.observation {
                if let Some(b64) = &obs.image_base64 {
                    content.push(json!({
                        "type": "image",
                        "data": b64,
                        "mimeType": obs.mime_type
                    }));
                }
            }
            content.push(json!({
                "type": "text",
                "text": serde_json::to_string(&json!({
                    "ok": resp.ok,
                    "executed_steps": resp.executed_steps,
                    "total_duration_ms": resp.total_duration_ms,
                    "paused_by_human": resp.paused_by_human,
                    "blocked_reason": resp.blocked_reason,
                    "results": resp.results
                })).unwrap_or_default()
            }));
            Ok(json!({ "content": content }))
        }
        "machdive_reflex" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_reflex".to_string());
            }
            let mut req: ReflexRequest =
                serde_json::from_value(args).map_err(|e| format!("invalid reflex args: {e}"))?;
            let idem_key = machdive_core::idempotency::normalize_idempotency_key(
                req.idempotency_key.as_deref(),
            )
            .ok_or_else(|| {
                "idempotency_key_required: machdive_reflex requires a non-empty idempotency_key"
                    .to_string()
            })?;
            req.idempotency_key = Some(idem_key);
            req.allow_destructive = false;
            let _lease = ensure_capture_active(state, 4000).await?;
            let resp = reflex_internal(state, req, role).await?;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
        }
        "machdive_events" => {
            let _lease = ensure_capture_active(state, 4000).await?;
            let since_id = args["since_id"].as_u64().unwrap_or(0);
            let limit = args["limit"].as_u64().unwrap_or(40).clamp(1, 256) as usize;
            let events = state.events.since(since_id, limit);
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({
                    "latest_id": state.events.latest_id(),
                    "events": events
                })).unwrap_or_default() }]
            }))
        }
        "machdive_audit" => {
            let since_id = args["since_id"].as_u64().unwrap_or(0);
            let limit = args["limit"].as_u64().unwrap_or(40).clamp(1, 256) as usize;
            let entries = state.audit.since(since_id, limit);
            let sink = state.audit.sink_status();
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({
                    "latest_id": state.audit.latest_id(),
                    "audit_degraded": sink.degraded,
                    "audit_write_errors": sink.write_errors,
                    "audit_sink": sink,
                    "entries": entries
                })).unwrap_or_default() }]
            }))
        }
        "machdive_clip" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_clip".to_string());
            }
            let req: ClipRequest =
                serde_json::from_value(args).map_err(|e| format!("invalid clip args: {e}"))?;
            let _idem_key = machdive_core::idempotency::normalize_idempotency_key(
                req.idempotency_key.as_deref(),
            )
            .ok_or_else(|| {
                "idempotency_key_required: machdive_clip requires a non-empty idempotency_key"
                    .to_string()
            })?;
            let tmp_root = std::env::temp_dir();
            let target_path = validate_clip_path(
                req.out_path.as_deref(),
                &state.managed_clips_dir,
                Some(&tmp_root),
                state.allow_arbitrary_clip_paths,
            )?;
            if let Some(parent) = target_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            verify_canonical_clip_target(
                &target_path,
                &state.managed_clips_dir,
                Some(&tmp_root),
                state.allow_arbitrary_clip_paths,
            )?;
            let _lease = ensure_capture_active(state, 4000).await?;
            let epoch = crate::daemon::pipeline::privacy_stream_epoch(state)
                .map_err(|r| format!("Clip suppressed: privacy check failed ({r})"))?;
            let Ok(_permit) = state.clip_semaphore.clone().try_acquire_owned() else {
                return Err("Maximum concurrent clip encodes reached".to_string());
            };
            let frames = state
                .ring
                .window_seconds_for_epoch(req.seconds.clamp(0.1, 10.0), epoch);
            let fps = req.fps;
            let out_path_check = target_path.clone();
            let resp =
                tokio::task::spawn_blocking(move || encode_ring_clip(&frames, fps, target_path))
                    .await
                    .map_err(|e| format!("clip task join error: {e}"))??;
            if crate::daemon::pipeline::privacy_stream_epoch(state) != Ok(epoch) {
                let _ = std::fs::remove_file(&out_path_check);
                return Err("Clip suppressed: privacy policy changed during encode".to_string());
            }
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
        }
        "machdive_windows" => {
            let include_elements = args["include_elements"].as_bool().unwrap_or(false);
            let app_filter = args["app_filter"].as_str();
            let (displays, raw_windows) = get_cached_windows(state);
            let windows = state.safety.redact_windows(&raw_windows);
            let elements = if include_elements
                && !state.safety.should_block_elements(&raw_windows, app_filter)
            {
                state.a11y.list_elements(app_filter, 50)
            } else {
                Vec::new()
            };
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({
                    "displays": displays,
                    "windows": windows,
                    "elements": elements
                })).unwrap_or_default() }]
            }))
        }
        "machdive_hud" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_hud".to_string());
            }
            let _idem_key = machdive_core::idempotency::normalize_idempotency_key(
                args["idempotency_key"].as_str(),
            )
            .ok_or_else(|| {
                "idempotency_key_required: machdive_hud requires a non-empty idempotency_key"
                    .to_string()
            })?;
            let action = args["action"].as_str().unwrap_or("status");
            match action {
                "on" => state.hud.set_enabled(true),
                "off" => state.hud.set_enabled(false),
                "clear" => state.hud.clear(),
                "annotate" => {
                    let rect: Rect = serde_json::from_value(args["rect"].clone())
                        .unwrap_or_else(|_| Rect::new(100, 100, 200, 80));
                    let label: String = args["label"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .take(128)
                        .collect();
                    let color = args["color"].as_str().unwrap_or("#00E5FF").to_string();
                    let ttl = args["ttl_ms"].as_u64().unwrap_or(2500).clamp(100, 30_000);
                    state.hud.set_enabled(true);
                    state.hud.annotate(rect, label, color, ttl);
                }
                other => return Err(format!("Unknown hud action: {other}")),
            }
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({ "ok": true, "hud_enabled": state.hud.is_enabled() })).unwrap_or_default() }]
            }))
        }
        "machdive_safety" => {
            let action = args["action"].as_str().unwrap_or("status");
            if action != "status" {
                let _idem_key = machdive_core::idempotency::normalize_idempotency_key(
                    args["idempotency_key"].as_str(),
                )
                .ok_or_else(|| {
                    "idempotency_key_required: mutating machdive_safety requires a non-empty idempotency_key"
                        .to_string()
                })?;
            }
            let blocklist = serde_json::from_value::<Vec<String>>(args["blocklist"].clone()).ok();
            let allowlist = serde_json::from_value::<Vec<String>>(args["allowlist"].clone()).ok();
            let privacy_mode = args["privacy_mode"].as_str().map(ToOwned::to_owned);
            let st = crate::daemon::handlers::execute_safety_action(
                state,
                action,
                blocklist,
                allowlist,
                privacy_mode,
                role,
                "mcp",
            )
            .await
            .map_err(|(_, msg)| msg)?;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&st).unwrap_or_default() }]
            }))
        }
        "machdive_interact" => {
            let mut req: machdive_core::voice::InteractRequest =
                serde_json::from_value(args).map_err(|e| format!("invalid interact args: {e}"))?;
            let idem_key = machdive_core::idempotency::normalize_idempotency_key(
                req.idempotency_key.as_deref(),
            )
            .ok_or_else(|| {
                "idempotency_key_required: machdive_interact requires a non-empty idempotency_key"
                    .to_string()
            })?;
            req.idempotency_key = Some(idem_key);
            let resp = interact_internal(state, req, role)
                .await
                .map_err(|(_, msg)| msg)?;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
        }
        other => Err(format!("Unknown MCP tool: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::actions::tests::test_state_for_privacy;

    #[tokio::test]
    async fn h3_3b_mcp_rejects_missing_idempotency_key_on_all_mutating_tools() {
        let state = Arc::new(test_state_for_privacy(Arc::new(
            crate::platform::create_a11y_backend(),
        )));
        let cases = [
            ("machdive_act", json!({ "steps": [{ "op": "hud_clear" }] })),
            ("machdive_clip", json!({ "seconds": 1.0 })),
            ("machdive_hud", json!({ "action": "clear" })),
            ("machdive_safety", json!({ "action": "pause" })),
            (
                "machdive_reflex",
                json!({
                    "trigger": { "kind": "motion" },
                    "then_steps": [{ "op": "hud_clear" }]
                }),
            ),
            ("machdive_interact", json!({ "text": "hello" })),
        ];
        for (tool, args) in cases {
            let req = JsonRpcRequest {
                jsonrpc: Some("2.0".to_string()),
                id: Some(json!(1)),
                method: "tools/call".to_string(),
                params: json!({
                    "name": tool,
                    "arguments": args
                }),
            };
            let resp = dispatch_mcp_request(&state, req, Role::Admin).await;
            let result = resp.result.expect("tools/call must return result");
            assert_eq!(
                result["isError"],
                json!(true),
                "{tool} must reject missing idempotency_key"
            );
            let text = result["content"][0]["text"].as_str().unwrap_or("");
            assert!(
                text.contains("idempotency_key_required"),
                "{tool} error must mention idempotency_key_required, got: {text}"
            );
        }
    }
}
