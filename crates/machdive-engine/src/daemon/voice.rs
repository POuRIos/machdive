use crate::daemon::actions::{
    act_internal, act_requires_capture, preview_action_steps, summarize_approval_steps,
    ActValidationError,
};
use crate::daemon::handlers::{build_status, observe_internal};
use crate::daemon::pipeline::get_cached_windows;
use crate::daemon::{ensure_capture_active, AppState};
use axum::http::StatusCode;
use machdive_core::audit::AuditCategory;
use machdive_core::protocol::{ActBatchRequest, ObserveMode, ObserveRequest};
use machdive_core::security::{steps_fingerprint, Role};
use machdive_core::voice::{
    parse_utterance, InteractRequest, InteractResponse, ParsedIntent, VoiceSessionState,
};
use serde_json::json;
use std::sync::Arc;

fn broadcast_event(state: &AppState, payload: serde_json::Value) {
    let _ = state.voice_tx.send(payload);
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

    let intent = parse_utterance(&text);
    let intent_name = intent.name().to_string();
    let user_turn = state.conversation.push_turn(
        "user",
        req.mode,
        &text,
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
                role.as_str(),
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
                role.as_str(),
                "voice_self_approve_denied",
                format!("Rejected approval attempt via {}", req.mode.as_str()),
            );
            reply_text = "I cannot approve destructive actions through voice or agent chat. Please approve out-of-band in Sentinel Cockpit or with `machdive approve` using MACHDIVE_ADMIN_TOKEN.".to_string();
        }
        ParsedIntent::ReportStatus => {
            let st = build_status(state, role);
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
                "Audit has {} entries in memory. Degraded: {}. Unresolved transactions: {}.",
                state.audit.len(),
                sink.degraded,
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
            if !role.satisfies(Role::Operator) {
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
            if !role.satisfies(Role::Operator) {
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
            planned_steps = Some(steps.clone());
            if !role.satisfies(Role::Operator) {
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
                        format!("Requested via {}: {text}", req.mode.as_str()),
                        steps_preview,
                        60,
                    )
                    .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e))?;
                state.audit.record(
                    AuditCategory::Approval,
                    role.as_str(),
                    "requested",
                    format!(
                        "source={} id={req_id} hash={}",
                        req.mode.as_str(),
                        &steps_hash[..12]
                    ),
                );
                requires_approval = true;
                approval_request = Some(serde_json::to_value(&view).unwrap_or_default());
                next_state = VoiceSessionState::AwaitingApproval;
                reply_text = format!(
                    "The action '{label}' is destructive and requires out-of-band human approval. Request {req_id} is now pending in Sentinel Cockpit."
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
                match act_internal(state, batch, role).await {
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
                "I heard you via {} mode while viewing {active_desc}. You can say or type commands like 'status', 'what is on my screen', 'focus Notepad', 'type hello', 'click at 500 400', 'close Notepad' (routes to human approval), or 'pause'.",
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
        role.as_str(),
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
