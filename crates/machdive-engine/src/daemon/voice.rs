use crate::daemon::actions::{
    act_internal, act_requires_capture, preview_action_steps, summarize_approval_steps,
    ActValidationError,
};
use crate::daemon::handlers::{build_status, observe_internal};
use crate::daemon::pipeline::get_cached_windows;
use crate::daemon::{ensure_capture_active, AppState};
use axum::http::StatusCode;
use machdive_core::audit::AuditCategory;
use machdive_core::protocol::{ActBatchRequest, ActionStep, ObserveMode, ObserveRequest};
use machdive_core::security::{steps_fingerprint, Role};
use machdive_core::voice::{
    parse_utterance_for_mode, redact_steps_for_response, redact_text_for_conversation,
    InteractRequest, InteractResponse, InteractionMode, ParsedIntent, VoiceSessionState,
};
use serde_json::{json, Value};
use std::sync::Arc;

fn broadcast_event(state: &AppState, payload: Value) {
    let _ = state.voice_tx.send(payload);
}

fn effective_role_for_mode(role: Role, mode: InteractionMode) -> Role {
    // Voice input is capped at Operator even when an Admin token is used in Cockpit,
    // preventing ambient audio from ever exercising Admin-only capabilities.
    if mode == InteractionMode::Voice && role == Role::Admin {
        Role::Operator
    } else {
        role
    }
}

/// Records a provider-transcribed user or assistant turn (from OpenAI Realtime GA or Gemini Live)
/// into the unified `ConversationStore` with secret redaction for Observer safety.
#[allow(clippy::too_many_arguments)]
pub fn record_provider_turn(
    state: &AppState,
    speaker: &str,
    mode: InteractionMode,
    text: &str,
    intent: Option<String>,
    requires_approval: bool,
    approval_request_id: Option<String>,
    executed_steps: Option<usize>,
) -> machdive_core::voice::ConversationTurn {
    let safe_speaker = if speaker == "assistant" {
        "assistant"
    } else {
        "user"
    };
    let parsed = parse_utterance_for_mode(text, mode);
    let display_text = if safe_speaker == "user" {
        redact_text_for_conversation(text, &parsed)
    } else {
        text.trim().to_string()
    };
    let turn = state.conversation.push_turn(
        safe_speaker,
        mode,
        display_text,
        intent,
        requires_approval,
        approval_request_id,
        executed_steps,
    );
    broadcast_event(
        state,
        json!({
            "type": if safe_speaker == "assistant" { "assistant_turn" } else { "user_turn" },
            "mode": mode.as_str(),
            "turn": turn
        }),
    );
    turn
}

/// Executes a validated tool call emitted by a real-time voice provider (OpenAI Realtime GA
/// or Gemini Live). Never trusts model parameters, strips `allow_destructive`, caps authority
/// at `Role::Operator`, and routes destructive or input-injecting steps to human approval.
pub async fn execute_voice_tool_call(
    state: &Arc<AppState>,
    tool_name: &str,
    mut args: Value,
    role: Role,
) -> Result<Value, (StatusCode, String)> {
    let eff_role = effective_role_for_mode(role, InteractionMode::Voice);
    if !eff_role.satisfies(Role::Observer) {
        return Err((StatusCode::FORBIDDEN, "Unauthorized".to_string()));
    }

    // Never honor model-supplied allow_destructive.
    if let Some(obj) = args.as_object_mut() {
        obj.remove("allow_destructive");
    }

    match tool_name {
        "machdive_status" => {
            Ok(serde_json::to_value(build_status(state, eff_role)).unwrap_or_default())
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
                "ok": true,
                "displays": displays,
                "windows": windows,
                "elements": elements
            }))
        }
        "machdive_events" => {
            let _lease = ensure_capture_active(state, 4000)
                .await
                .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            let since_id = args["since_id"].as_u64().unwrap_or(0);
            let limit = args["limit"].as_u64().unwrap_or(40).clamp(1, 256) as usize;
            Ok(json!({
                "ok": true,
                "latest_id": state.events.latest_id(),
                "events": state.events.since(since_id, limit)
            }))
        }
        "machdive_audit" => {
            let since_id = args["since_id"].as_u64().unwrap_or(0);
            let limit = args["limit"].as_u64().unwrap_or(40).clamp(1, 256) as usize;
            let sink = state.audit.sink_status();
            Ok(json!({
                "ok": true,
                "latest_id": state.audit.latest_id(),
                "audit_degraded": sink.degraded,
                "audit_sink": sink,
                "entries": state.audit.since(since_id, limit)
            }))
        }
        "machdive_observe" => {
            let _lease = ensure_capture_active(state, 4000)
                .await
                .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            let req: ObserveRequest = serde_json::from_value(args).unwrap_or_default();
            let resp = observe_internal(state, req).map_err(|e| {
                if e.contains("privacy") {
                    (StatusCode::SERVICE_UNAVAILABLE, e)
                } else {
                    (StatusCode::INTERNAL_SERVER_ERROR, e)
                }
            })?;
            Ok(json!({
                "ok": resp.ok,
                "mode": resp.mode,
                "screen": [resp.screen_width, resp.screen_height],
                "frame_seq": resp.frame_seq,
                "stale": resp.stale,
                "redacted_windows": resp.redacted_windows,
                "active_window": resp.active_window,
                "motion": resp.motion,
                "elements": resp.elements,
                "recent_events": resp.recent_events
            }))
        }
        "machdive_watch" => {
            let _lease = ensure_capture_active(state, 4000)
                .await
                .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            let req = serde_json::from_value(args)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid watch args: {e}")))?;
            let resp = crate::daemon::handlers::watch_internal(state, req)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Ok(serde_json::to_value(resp).unwrap_or_default())
        }
        "machdive_hud" => {
            if !eff_role.satisfies(Role::Operator) {
                return Err((StatusCode::FORBIDDEN, "Operator role required".to_string()));
            }
            match args["action"].as_str().unwrap_or("status") {
                "on" => state.hud.set_enabled(true),
                "off" => state.hud.set_enabled(false),
                "clear" => state.hud.clear(),
                "status" => {}
                other => {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("Unsupported voice HUD action: {other}"),
                    ))
                }
            }
            Ok(json!({ "ok": true, "hud_enabled": state.hud.is_enabled() }))
        }
        "machdive_safety" => {
            let action = args["action"].as_str().unwrap_or("status");
            if !matches!(action, "status" | "pause" | "add_blocklist") {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("Voice tool calls may not invoke admin safety action '{action}'"),
                ));
            }
            let blocklist = serde_json::from_value::<Vec<String>>(args["blocklist"].clone()).ok();
            let safety_state = crate::daemon::handlers::execute_safety_action(
                state,
                action,
                blocklist,
                None,
                None,
                eff_role,
                "voice_tool",
            )
            .await?;
            Ok(json!({ "ok": true, "safety": safety_state }))
        }
        "machdive_act" => {
            if !eff_role.satisfies(Role::Operator) {
                return Err((StatusCode::FORBIDDEN, "Operator role required".to_string()));
            }
            let mut batch: ActBatchRequest = serde_json::from_value(args)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid act args: {e}")))?;
            batch.allow_destructive = false;

            // Voice-originated input injection (type/paste/press) or destructive steps require
            // explicit out-of-band human approval when no approval_token is supplied.
            let needs_voice_approval = batch.steps.iter().any(|s| {
                matches!(
                    s,
                    ActionStep::Type { .. }
                        | ActionStep::Paste { .. }
                        | ActionStep::Press { .. }
                        | ActionStep::KeyDown { .. }
                        | ActionStep::CloseWindow { .. }
                        | ActionStep::Launch { .. }
                )
            });
            if needs_voice_approval && batch.approval_token.is_none() {
                let steps_hash = steps_fingerprint(&batch.steps);
                let steps_preview = preview_action_steps(&batch.steps);
                let summary = summarize_approval_steps(&steps_preview);
                let req_id = uuid::Uuid::new_v4().simple().to_string();
                let view = state
                    .approvals
                    .request(
                        req_id.clone(),
                        steps_hash.clone(),
                        summary,
                        "Voice provider tool call requiring out-of-band human approval".to_string(),
                        steps_preview,
                        60,
                    )
                    .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e))?;
                state.audit.record(
                    AuditCategory::Approval,
                    eff_role.as_str(),
                    "requested",
                    format!("source=voice_tool id={req_id} hash={}", &steps_hash[..12]),
                );
                state
                    .conversation
                    .set_state(VoiceSessionState::AwaitingApproval);
                return Ok(json!({
                    "ok": true,
                    "requires_approval": true,
                    "executed_steps": 0,
                    "approval_request": {
                        "request_id": view.request_id,
                        "steps_hash": view.steps_hash,
                        "step_count": view.step_count,
                        "state": view.state,
                        "expires_in_secs": view.expires_in_secs,
                        "reason": view.reason
                    }
                }));
            }

            let _lease = if act_requires_capture(&batch) {
                Some(
                    ensure_capture_active(state, 4000)
                        .await
                        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?,
                )
            } else {
                None
            };
            let res = act_internal(state, batch, eff_role)
                .await
                .map_err(|e| match e {
                    ActValidationError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
                    ActValidationError::ServiceUnavailable(m) => {
                        (StatusCode::SERVICE_UNAVAILABLE, m)
                    }
                    ActValidationError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
                })?;
            Ok(json!({
                "ok": res.ok,
                "executed_steps": res.executed_steps,
                "paused_by_human": res.paused_by_human,
                "blocked_reason": res.blocked_reason,
                "results": res.results
            }))
        }
        "machdive_interact" => {
            let mut req: InteractRequest = serde_json::from_value(args).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid interact args: {e}"),
                )
            })?;
            req.mode = InteractionMode::Voice;
            let resp = interact_internal(state, req, eff_role).await?;
            Ok(serde_json::to_value(resp).unwrap_or_default())
        }
        other => Err((
            StatusCode::FORBIDDEN,
            format!("Tool '{other}' is not allowed via voice provider router"),
        )),
    }
}

/// Executes a unified typed or voice turn on the exact same MachDive session,
/// task context, RBAC permissions, approval store, strict-audit engine, and safety controls.
pub async fn interact_internal(
    state: &Arc<AppState>,
    req: InteractRequest,
    role: Role,
) -> Result<InteractResponse, (StatusCode, String)> {
    let text = req.text.trim().to_string();
    if text.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Interaction text cannot be empty".to_string(),
        ));
    }
    if text.len() > 4096 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Interaction text exceeds 4096 byte limit".to_string(),
        ));
    }

    let eff_role = effective_role_for_mode(role, req.mode);
    let intent = parse_utterance_for_mode(&text, req.mode);
    let intent_name = intent.name().to_string();
    let redacted_user_text = redact_text_for_conversation(&text, &intent);
    let user_turn = state.conversation.push_turn(
        "user",
        req.mode,
        redacted_user_text.clone(),
        Some(intent_name.clone()),
        false,
        None,
        None,
    );
    state.conversation.set_state(VoiceSessionState::Thinking);
    broadcast_event(
        state,
        json!({
            "type": "voice_state",
            "state": "thinking",
            "mode": req.mode.as_str(),
            "user_turn": user_turn
        }),
    );

    let (_, raw_windows) = get_cached_windows(state);
    let redacted_windows = state.safety.redact_windows(&raw_windows);
    let active_window_title = redacted_windows
        .iter()
        .find(|w| w.is_foreground)
        .map(|w| w.title.clone());

    let reply_text: String;
    let mut requires_approval = false;
    let mut approval_request = None;
    let mut planned_steps = None;
    let mut executed_steps = None;
    let mut next_state = VoiceSessionState::Speaking;

    match intent {
        ParsedIntent::EmergencyPause => {
            state.safety.set_manual_pause(true);
            state.input.release_all_held();
            let _ = state.conversation.record_barge_in();
            state.conversation.set_state(VoiceSessionState::Paused);
            state.audit.record(
                AuditCategory::Safety,
                eff_role.as_str(),
                "manual_pause",
                format!("Emergency pause via {}", req.mode.as_str()),
            );
            broadcast_event(
                state,
                json!({
                    "type": "barge_in",
                    "reason": "emergency_pause",
                    "mode": req.mode.as_str()
                }),
            );
            broadcast_event(
                state,
                json!({
                    "type": "safety_alert",
                    "paused": true,
                    "message": "Emergency pause engaged by user command."
                }),
            );
            reply_text = "Emergency pause engaged. All input actions are halted until an admin or Ctrl+Alt+Shift+R resumes.".to_string();
            next_state = VoiceSessionState::Paused;
        }
        ParsedIntent::RefuseSelfApproval => {
            state.audit.record(
                AuditCategory::Approval,
                eff_role.as_str(),
                "voice_self_approve_denied",
                format!("Rejected approval attempt via {}", req.mode.as_str()),
            );
            reply_text = "I cannot approve destructive actions through voice or agent chat. Please approve out-of-band in Sentinel Cockpit or with `machdive approve` using MACHDIVE_ADMIN_TOKEN.".to_string();
        }
        ParsedIntent::ReportStatus => {
            let st = build_status(state, eff_role);
            reply_text = format!(
                "MachDive {} is online. Posture is {}, capture is {}, privacy is {}, strict audit is {}, and {} pending approval(s).",
                st.version,
                st.safety.security_posture,
                st.capture_state,
                if st.privacy_healthy { "healthy" } else { "fail-closed" },
                if st.strict_audit { "enabled" } else { "off" },
                st.safety.pending_approvals
            );
        }
        ParsedIntent::DescribeScreen => {
            let active_desc = active_window_title
                .as_deref()
                .unwrap_or("no foreground window");
            let mut extra = String::new();
            if req.observe_context {
                if let Ok(_lease) = ensure_capture_active(state, 2000).await {
                    if let Ok(obs) = observe_internal(
                        state,
                        ObserveRequest {
                            mode: ObserveMode::TelemetryOnly,
                            ..Default::default()
                        },
                    ) {
                        extra = format!(
                            " Frame sequence {} shows motion state {:?} with {} redacted window(s).",
                            obs.frame_seq, obs.motion.motion_state, obs.redacted_windows
                        );
                    }
                }
            }
            reply_text = format!(
                "Active window is {active_desc}. There are {} visible window(s).{extra}",
                redacted_windows.len()
            );
        }
        ParsedIntent::ListWindows => {
            let titles: Vec<String> = redacted_windows
                .iter()
                .take(8)
                .map(|w| w.title.clone())
                .collect();
            reply_text = if titles.is_empty() {
                "No visible windows detected.".to_string()
            } else {
                format!("Open windows: {}.", titles.join(", "))
            };
        }
        ParsedIntent::ListAudit => {
            let sink = state.audit.sink_status();
            reply_text = format!(
                "Audit has {} entries in memory. Degraded: {}. Integrity degraded: {}. Unresolved transactions: {}.",
                state.audit.len(),
                sink.degraded,
                sink.integrity_degraded,
                sink.unresolved_transactions.len()
            );
        }
        ParsedIntent::ListApprovals => {
            let count = state.approvals.pending_count();
            reply_text = if count == 0 {
                "There are no pending human approval requests.".to_string()
            } else {
                format!("There are {count} pending approval request(s) awaiting admin review.")
            };
        }
        ParsedIntent::HudToggle(on) => {
            if !eff_role.satisfies(Role::Operator) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Operator role required to toggle MachHUD".to_string(),
                ));
            }
            state.hud.set_enabled(on);
            reply_text = if on {
                "MachHUD overlay enabled.".to_string()
            } else {
                "MachHUD overlay hidden.".to_string()
            };
        }
        ParsedIntent::RecordClip(_) => {
            if !eff_role.satisfies(Role::Operator) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Operator role required to record clips".to_string(),
                ));
            }
            reply_text =
                "To export a video clip, use the clip endpoint or `machdive clip --seconds 2.0`."
                    .to_string();
        }
        ParsedIntent::PlannedBatch {
            label,
            steps,
            destructive,
        } => {
            // Always redact raw Type/Paste text in conversation responses (Observer-safe).
            planned_steps = Some(redact_steps_for_response(&steps));
            if !eff_role.satisfies(Role::Operator) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Operator role required to execute desktop actions".to_string(),
                ));
            }
            if destructive && req.approval_token.is_none() {
                let steps_hash = steps_fingerprint(&steps);
                let steps_preview = preview_action_steps(&steps);
                let summary = summarize_approval_steps(&steps_preview);
                let req_id = uuid::Uuid::new_v4().simple().to_string();
                let view = state
                    .approvals
                    .request(
                        req_id.clone(),
                        steps_hash.clone(),
                        summary,
                        format!("Requested via {}: {redacted_user_text}", req.mode.as_str()),
                        steps_preview,
                        60,
                    )
                    .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e))?;
                state.audit.record(
                    AuditCategory::Approval,
                    eff_role.as_str(),
                    "requested",
                    format!(
                        "source={} id={req_id} hash={}",
                        req.mode.as_str(),
                        &steps_hash[..12]
                    ),
                );
                requires_approval = true;
                approval_request = Some(json!({
                    "request_id": view.request_id,
                    "steps_hash": view.steps_hash,
                    "step_count": view.step_count,
                    "state": view.state,
                    "expires_in_secs": view.expires_in_secs,
                    "reason": view.reason
                }));
                next_state = VoiceSessionState::AwaitingApproval;
                reply_text = format!(
                    "The action '{label}' requires out-of-band human approval. Request {req_id} is now pending in Sentinel Cockpit."
                );
            } else if req.execute {
                let batch = ActBatchRequest {
                    steps,
                    verify_change: false,
                    allow_destructive: false,
                    approval_token: req.approval_token.clone(),
                    settle_after: false,
                    settle_quiet_ms: 80,
                    return_observation: false,
                };
                let _lease = if act_requires_capture(&batch) {
                    Some(
                        ensure_capture_active(state, 4000)
                            .await
                            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?,
                    )
                } else {
                    None
                };
                match act_internal(state, batch, eff_role).await {
                    Ok(res) => {
                        executed_steps = Some(res.executed_steps);
                        if res.ok {
                            reply_text = format!("Done: {label}.");
                        } else if res.paused_by_human {
                            next_state = VoiceSessionState::Paused;
                            reply_text = format!(
                                "Action halted by safety pause: {}.",
                                res.blocked_reason.unwrap_or_else(|| "paused".to_string())
                            );
                        } else {
                            reply_text = format!(
                                "Action '{label}' stopped after {} step(s): {}.",
                                res.executed_steps,
                                res.blocked_reason.unwrap_or_else(|| "failed".to_string())
                            );
                        }
                    }
                    Err(ActValidationError::Forbidden(e)) => {
                        return Err((StatusCode::FORBIDDEN, e));
                    }
                    Err(ActValidationError::ServiceUnavailable(e)) => {
                        return Err((StatusCode::SERVICE_UNAVAILABLE, e));
                    }
                    Err(ActValidationError::BadRequest(e)) => {
                        return Err((StatusCode::BAD_REQUEST, e));
                    }
                }
            } else {
                reply_text = format!("Planned action '{label}' without executing.");
            }
        }
        ParsedIntent::ConversationalQuery => {
            let active_desc = active_window_title.as_deref().unwrap_or("no active window");
            reply_text = format!(
                "I heard you via {} mode while viewing {active_desc}. You can say or type commands like 'status', 'what is on my screen', 'focus Notepad', 'click at 500 400', 'close Notepad' (routes to human approval), or 'emergency stop'.",
                req.mode.as_str()
            );
        }
    }

    let approval_req_id = approval_request
        .as_ref()
        .and_then(|v| v.get("request_id"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    let assistant_turn = state.conversation.push_turn(
        "assistant",
        req.mode,
        &reply_text,
        Some(intent_name.clone()),
        requires_approval,
        approval_req_id,
        executed_steps,
    );
    state.conversation.set_state(next_state);
    state.audit.record(
        AuditCategory::Voice,
        eff_role.as_str(),
        format!("{}:{intent_name}", req.mode.as_str()),
        format!("turn_id={}", user_turn.id),
    );

    let speak = state.conversation.status(0).config.tts_enabled;
    let resp = InteractResponse {
        ok: true,
        mode: req.mode,
        intent: intent_name,
        reply_text: reply_text.clone(),
        speak,
        voice_state: next_state,
        requires_approval,
        approval_request,
        planned_steps,
        executed_steps,
        active_window_title,
        user_turn_id: user_turn.id,
        assistant_turn_id: assistant_turn.id,
    };

    broadcast_event(
        state,
        json!({
            "type": "assistant_reply",
            "mode": req.mode.as_str(),
            "assistant_turn": assistant_turn,
            "response": resp
        }),
    );

    Ok(resp)
}
