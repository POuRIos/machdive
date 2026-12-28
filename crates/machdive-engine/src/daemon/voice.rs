use crate::daemon::actions::{
    act_internal, act_requires_capture,
    ActValidationError,
};
use crate::daemon::handlers::{build_status, observe_internal};
use crate::daemon::pipeline::get_cached_windows_for_metadata;
use crate::daemon::{ensure_capture_active, AppState};
use axum::http::StatusCode;
use machdive_core::audit::AuditCategory;
use machdive_core::idempotency::{normalize_idempotency_key, ActionTxLifecycle, BeginOutcome};
use machdive_core::protocol::{ActBatchRequest, ActionStep, ObserveMode, ObserveRequest};
use machdive_core::security::Role;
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

fn reject_unknown_keys(
    args: &Value,
    allowed: &[&str],
    tool_name: &str,
) -> Result<(), (StatusCode, String)> {
    let Some(obj) = args.as_object() else {
        if args.is_null() {
            return Ok(());
        }
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Arguments for '{tool_name}' must be a JSON object"),
        ));
    };
    for key in obj.keys() {
        if key == "allow_destructive" {
            continue;
        }
        if !allowed.contains(&key.as_str()) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Unknown argument '{key}' for voice tool '{tool_name}'"),
            ));
        }
    }
    Ok(())
}

struct VoiceTxGuard<'a> {
    state: &'a AppState,
    tx_id: String,
    waiter_key: String,
}

impl<'a> Drop for VoiceTxGuard<'a> {
    fn drop(&mut self) {
        self.state.idempotency.abort_if_non_terminal(
            &self.tx_id,
            503,
            "Voice tool transaction aborted before completion",
        );
        if let Some(notify) = self
            .state
            .idempotency_waiters
            .lock()
            .remove(&self.waiter_key)
        {
            notify.notify_waiters();
        }
    }
}

/// Executes a validated tool call emitted by a real-time voice provider (OpenAI Realtime GA
/// or Gemini Live). Never trusts model parameters, strips `allow_destructive`, caps authority
/// at `Role::Operator`, deduplicates replays via `idempotency_key`, and routes destructive or
/// input-injecting steps to human approval.
pub async fn execute_voice_tool_call_with_id(
    state: &Arc<AppState>,
    tool_name: &str,
    mut args: Value,
    role: Role,
    idempotency_key_raw: Option<&str>,
) -> Result<Value, (StatusCode, String)> {
    let eff_role = effective_role_for_mode(role, InteractionMode::Voice);
    if !eff_role.satisfies(Role::Observer) {
        return Err((StatusCode::FORBIDDEN, "Unauthorized".to_string()));
    }

    // Never honor model-supplied allow_destructive.
    if let Some(obj) = args.as_object_mut() {
        obj.remove("allow_destructive");
    }

    let idem_key = normalize_idempotency_key(idempotency_key_raw);
    let is_stateful = matches!(
        tool_name,
        "machdive_act" | "machdive_interact" | "machdive_hud" | "machdive_safety"
    );
    let mut tracked_tx_id: Option<String> = None;
    let mut _voice_tx_guard: Option<VoiceTxGuard<'_>> = None;
    if is_stateful {
        if let Some(ref key) = idem_key {
            let scoped_wait = format!("{}:vtool:{key}", eff_role.as_str());
            let req_hash = machdive_core::security::sha256_hex(
                format!(
                    "{tool_name}:{}",
                    serde_json::to_string(&args).unwrap_or_default()
                )
                .as_bytes(),
            );
            let proposed = format!(
                "vtc-{}-{}",
                std::process::id(),
                &uuid::Uuid::new_v4().simple().to_string()[..12]
            );
            match state.idempotency.try_begin(
                eff_role.as_str(),
                Some(&format!("vtool:{key}")),
                proposed,
                tool_name,
                Some(&req_hash),
            ) {
                BeginOutcome::Started(id) => {
                    state
                        .idempotency_waiters
                        .lock()
                        .entry(scoped_wait.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Notify::new()));
                    tracked_tx_id = Some(id.clone());
                    _voice_tx_guard = Some(VoiceTxGuard {
                        state,
                        tx_id: id,
                        waiter_key: scoped_wait,
                    });
                }
                BeginOutcome::Conflict(existing_id) => {
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "Idempotency key payload mismatch with existing tx_id={existing_id}"
                        ),
                    ));
                }
                BeginOutcome::StaleEpoch(existing_id) => {
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "Idempotency key belongs to a previous session epoch (tx_id={existing_id})"
                        ),
                    ));
                }
                BeginOutcome::Tombstoned(ts) => {
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "idempotency_key_evicted_tombstone: key already processed in tx_id={} state={}",
                            ts.tx_id,
                            ts.state.as_str()
                        ),
                    ));
                }
                BeginOutcome::OutcomeUnknown { tx_id, wal_tx_id } => {
                    return Err((
                        StatusCode::CONFLICT,
                        format!(
                            "outcome_unknown: unresolved WAL INTENT tx_id={tx_id} wal_tx_id={}; admin reconcile required",
                            wal_tx_id.as_deref().unwrap_or("none")
                        ),
                    ));
                }
                BeginOutcome::Completed(rec) => {
                    if let Some(mut val) = rec.result {
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("idempotent_replay".to_string(), json!(true));
                            obj.insert("tx_id".to_string(), json!(rec.tx_id));
                            obj.insert("tx_state".to_string(), json!(rec.state.as_str()));
                        }
                        return Ok(val);
                    }
                    return Err((
                        StatusCode::from_u16(rec.http_status)
                            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                        rec.error
                            .unwrap_or_else(|| "Previous tool call failed".to_string()),
                    ));
                }
                BeginOutcome::InFlight(existing_id) => {
                    let notify = {
                        let mut map = state.idempotency_waiters.lock();
                        map.entry(scoped_wait)
                            .or_insert_with(|| Arc::new(tokio::sync::Notify::new()))
                            .clone()
                    };
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if let Some(rec) = state.idempotency.get_by_tx_id(&existing_id) {
                        if rec.state.is_terminal() {
                            if let Some(mut val) = rec.result {
                                if let Some(obj) = val.as_object_mut() {
                                    obj.insert("idempotent_replay".to_string(), json!(true));
                                }
                                return Ok(val);
                            }
                        }
                    }
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(30), notified).await;
                    if let Some(rec) = state.idempotency.get_by_tx_id(&existing_id) {
                        if let Some(mut val) = rec.result {
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert("idempotent_replay".to_string(), json!(true));
                            }
                            return Ok(val);
                        }
                        return Err((
                            StatusCode::from_u16(rec.http_status)
                                .unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                            rec.error
                                .unwrap_or_else(|| "In-flight tool call failed".to_string()),
                        ));
                    }
                    return Err((
                        StatusCode::CONFLICT,
                        format!("Duplicate voice tool call still in flight: {existing_id}"),
                    ));
                }
            }
        }
    }

    let exec_res = match tool_name {
        "machdive_status" => {
            reject_unknown_keys(&args, &[], tool_name)?;
            Ok(serde_json::to_value(build_status(state, eff_role)).unwrap_or_default())
        }
        "machdive_windows" => {
            reject_unknown_keys(&args, &["include_elements", "app_filter"], tool_name)?;
            let include_elements = args["include_elements"].as_bool().unwrap_or(false);
            let app_filter = args["app_filter"].as_str();
            let (displays, raw_windows) = get_cached_windows_for_metadata(state);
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
            reject_unknown_keys(&args, &["since_id", "limit"], tool_name)?;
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
            reject_unknown_keys(&args, &["since_id", "limit"], tool_name)?;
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
            reject_unknown_keys(
                &args,
                &[
                    "mode",
                    "include_elements",
                    "app_filter",
                    "include_image",
                    "region",
                ],
                tool_name,
            )?;
            let _lease = ensure_capture_active(state, 4000)
                .await
                .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            let include_image = args["include_image"].as_bool().unwrap_or(false);
            if let Some(obj) = args.as_object_mut() {
                obj.remove("include_image");
            }
            let mut req: ObserveRequest = serde_json::from_value(args).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid observe args: {e}"),
                )
            })?;
            // Avoid redundant JPEG+base64 encoding when callers only read telemetry fields.
            if !include_image {
                req.mode = ObserveMode::TelemetryOnly;
            }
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
                "policy_epoch": resp.policy_epoch,
                "frame_available": resp.frame_available,
                "frame_missing_reason": resp.frame_missing_reason,
                "stale": resp.stale,
                "redacted_windows": resp.redacted_windows,
                "active_window": resp.active_window,
                "motion": resp.motion,
                "elements": resp.elements,
                "recent_events": resp.recent_events
            }))
        }
        "machdive_watch" => {
            reject_unknown_keys(
                &args,
                &[
                    "event",
                    "timeout_ms",
                    "quiet_ms",
                    "min_changed_ratio",
                    "region",
                ],
                tool_name,
            )?;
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
            reject_unknown_keys(&args, &["action"], tool_name)?;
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
            reject_unknown_keys(&args, &["action", "blocklist"], tool_name)?;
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
            reject_unknown_keys(
                &args,
                &[
                    "steps",
                    "verify_change",
                    "approval_token",
                    "settle_after",
                    "settle_quiet_ms",
                    "return_observation",
                    "idempotency_key",
                    "target_process",
                    "target_app",
                ],
                tool_name,
            )?;
            if !eff_role.satisfies(Role::Operator) {
                return Err((StatusCode::FORBIDDEN, "Operator role required".to_string()));
            }
            let mut batch: ActBatchRequest = serde_json::from_value(args)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid act args: {e}")))?;
            batch.allow_destructive = false;
            if batch.idempotency_key.is_none() {
                batch.idempotency_key = idem_key.clone();
            }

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
                let (view, requires_physical, summary_hash) =
                    crate::daemon::handlers::register_approval_request(
                        state,
                        &batch.steps,
                        "Voice provider tool call requiring out-of-band human approval".to_string(),
                        60,
                        eff_role,
                        "voice_tool",
                        batch.target_process.as_deref(),
                        batch.target_app.as_deref(),
                        batch.verify_change,
                    )
                    .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e))?;
                state
                    .conversation
                    .set_state(VoiceSessionState::AwaitingApproval);
                Ok(json!({
                    "ok": true,
                    "requires_approval": true,
                    "executed_steps": 0,
                    "approval_request": {
                        "request_id": view.request_id,
                        "steps_hash": view.steps_hash,
                        "step_count": view.step_count,
                        "state": view.state,
                        "expires_in_secs": view.expires_in_secs,
                        "reason": view.reason,
                        "requires_physical": requires_physical,
                        "displayed_summary_hash": summary_hash
                    }
                }))
            } else {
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
                    ActValidationError::Conflict(m) => (StatusCode::CONFLICT, m),
                        ActValidationError::AuditFinalizationFailed {
                            tx_id,
                            wal_tx_id,
                            executed_steps,
                            detail,
                        } => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            format!(
                                "tx_state=finalization_failed action_executed=true tx_id={tx_id} wal_tx_id={} executed_steps={executed_steps}: {detail}",
                                wal_tx_id.as_deref().unwrap_or("none")
                            ),
                        ),
                    })?;
                Ok(json!({
                    "ok": res.ok,
                    "executed_steps": res.executed_steps,
                    "paused_by_human": res.paused_by_human,
                    "blocked_reason": res.blocked_reason,
                    "tx_id": res.tx_id,
                    "tx_state": res.tx_state,
                    "wal_tx_id": res.wal_tx_id,
                    "idempotent_replay": res.idempotent_replay,
                    "action_executed": res.action_executed,
                    "results": res.results
                }))
            }
        }
        "machdive_interact" => {
            reject_unknown_keys(
                &args,
                &[
                    "text",
                    "execute",
                    "observe_context",
                    "approval_token",
                    "idempotency_key",
                ],
                tool_name,
            )?;
            let mut req: InteractRequest = serde_json::from_value(args).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid interact args: {e}"),
                )
            })?;
            req.mode = InteractionMode::Voice;
            if req.idempotency_key.is_none() {
                req.idempotency_key = idem_key.clone();
            }
            let resp = interact_internal(state, req, eff_role).await?;
            Ok(serde_json::to_value(resp).unwrap_or_default())
        }
        other => Err((
            StatusCode::FORBIDDEN,
            format!("Tool '{other}' is not allowed via voice provider router"),
        )),
    };

    if let Some(ref tid) = tracked_tx_id {
        match &exec_res {
            Ok(val) => {
                let exec_steps = val["executed_steps"].as_u64().unwrap_or(0) as usize;
                let action_exec = val["action_executed"].as_bool().unwrap_or(exec_steps > 0);
                state.idempotency.complete(
                    tid,
                    ActionTxLifecycle::Committed,
                    action_exec,
                    exec_steps,
                    val["wal_tx_id"].as_str().map(ToOwned::to_owned),
                    200,
                    Some(val.clone()),
                    None,
                );
            }
            Err((code, msg)) => {
                let lc = if msg.contains("tx_state=finalization_failed") {
                    ActionTxLifecycle::FinalizationFailed
                } else {
                    ActionTxLifecycle::Failed
                };
                state.idempotency.complete(
                    tid,
                    lc,
                    lc == ActionTxLifecycle::FinalizationFailed,
                    0,
                    None,
                    code.as_u16(),
                    None,
                    Some(msg.clone()),
                );
            }
        }
    }
    exec_res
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

    let (_, raw_windows) = get_cached_windows_for_metadata(state);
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
            mut steps,
            destructive,
        } => {
            if !eff_role.satisfies(Role::Operator) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Operator role required to execute desktop actions".to_string(),
                ));
            }
            // H4: Bind untargeted voice keyboard steps to the verified foreground process, or refuse.
            let has_untargeted_kb = steps.iter().any(|s| match s {
                ActionStep::Type { target_process, .. }
                | ActionStep::Paste { target_process, .. }
                | ActionStep::Press { target_process, .. }
                | ActionStep::KeyDown { target_process, .. }
                | ActionStep::KeyUp { target_process, .. } => target_process
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .is_none(),
                _ => false,
            });
            if has_untargeted_kb {
                let fg_proc = redacted_windows
                    .iter()
                    .find(|w| w.is_foreground)
                    .map(|w| w.process_name.trim().to_string())
                    .filter(|p| !p.is_empty());
                match fg_proc {
                    Some(proc_name) => {
                        for s in &mut steps {
                            match s {
                                ActionStep::Type { target_process, .. }
                                | ActionStep::Paste { target_process, .. }
                                | ActionStep::Press { target_process, .. }
                                | ActionStep::KeyDown { target_process, .. }
                                | ActionStep::KeyUp { target_process, .. }
                                    if target_process
                                        .as_deref()
                                        .map(str::trim)
                                        .filter(|p| !p.is_empty())
                                        .is_none() =>
                                {
                                    *target_process = Some(proc_name.clone());
                                }
                                _ => {}
                            }
                        }
                    }
                    None => {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "Cannot execute keyboard action via voice: foreground process could not be resolved"
                                .to_string(),
                        ));
                    }
                }
            }
            // Always redact raw Type/Paste text in conversation responses (Observer-safe).
            planned_steps = Some(redact_steps_for_response(&steps));
            if destructive && req.approval_token.is_none() {
                let (view, requires_physical, summary_hash) =
                    crate::daemon::handlers::register_approval_request(
                        state,
                        &steps,
                        format!("Requested via {}: {redacted_user_text}", req.mode.as_str()),
                        60,
                        eff_role,
                        req.mode.as_str(),
                        None,
                        None,
                        false,
                    )
                    .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e))?;
                let req_id = view.request_id.clone();
                requires_approval = true;
                approval_request = Some(json!({
                    "request_id": view.request_id,
                    "steps_hash": view.steps_hash,
                    "step_count": view.step_count,
                    "state": view.state,
                    "expires_in_secs": view.expires_in_secs,
                    "reason": view.reason,
                    "requires_physical": requires_physical,
                    "displayed_summary_hash": summary_hash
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
                    idempotency_key: req.idempotency_key.clone(),
                    target_process: None,
                    target_app: None,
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
                    Err(ActValidationError::Conflict(e)) => {
                        return Err((StatusCode::CONFLICT, e));
                    }
                    Err(ActValidationError::AuditFinalizationFailed {
                        tx_id,
                        wal_tx_id,
                        executed_steps,
                        detail,
                    }) => {
                        return Err((
                            StatusCode::SERVICE_UNAVAILABLE,
                            format!(
                                "tx_state=finalization_failed action_executed=true tx_id={tx_id} wal_tx_id={} executed_steps={executed_steps}: {detail}",
                                wal_tx_id.as_deref().unwrap_or("none")
                            ),
                        ));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn item6_voice_tool_call_routes_through_hud_bound_approval_registration() {
        let state = Arc::new(crate::daemon::actions::tests::test_state_for_privacy(
            Arc::new(crate::platform::create_a11y_backend()),
        ));
        let res = execute_voice_tool_call_with_id(
            &state,
            "machdive_act",
            json!({
                "steps": [{ "op": "type", "text": "hello", "target_process": "notepad.exe" }],
                "target_process": "notepad.exe"
            }),
            Role::Operator,
            Some("voice-item6-key"),
        )
        .await
        .expect("voice tool call should succeed by requesting approval");

        assert_eq!(res["requires_approval"], json!(true));
        let ar = &res["approval_request"];
        let req_id = ar["request_id"].as_str().unwrap();
        let sum_hash = ar["displayed_summary_hash"].as_str().unwrap_or("");
        assert!(!sum_hash.is_empty(), "displayed_summary_hash must be bound");
        assert!(
            ar["requires_physical"].is_boolean(),
            "requires_physical must be set per policy"
        );
        assert_eq!(
            state.approvals.displayed_request_id().as_deref(),
            Some(req_id),
            "voice tool approval must be bound to HUD display"
        );
    }
}
