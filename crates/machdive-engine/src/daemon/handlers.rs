use crate::daemon::actions::{
    act_requires_capture, preview_action_steps, summarize_approval_steps, ActValidationError,
};
use crate::daemon::pipeline::{
    get_cached_foreground_window, get_cached_windows, privacy_stream_epoch,
};
use crate::daemon::reflex::reflex_internal;
use crate::daemon::session::{
    format_utc_rfc3339, new_random_token, now_epoch_ms, now_epoch_secs, read_session_file_from,
    write_session_file_secure_to, SessionInfo, SessionTokens,
};
use crate::daemon::voice::interact_internal;
use crate::daemon::{ensure_capture_active, AppState, StreamQuery, STALE_FRAME_MS};
use crate::video_clip::encode_ring_clip;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use base64::Engine;
use futures_util::stream;
use machdive_core::audit::AuditCategory;
use machdive_core::compositor::{render_observation, render_region_observation};
use machdive_core::mcp::JsonRpcRequest;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, ClipRequest, DaemonStatus, ImageFormat, ObserveMode,
    ObserveRequest, ObserveResponse, Rect, ReflexRequest, WatchEvent, WatchRequest, WatchResponse,
};
use machdive_core::security::{
    approval_request_fingerprint, canonical_approval_steps, validate_clip_path,
    validate_host_header, validate_origin_header, verify_canonical_clip_target, AuthError, Role,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const COCKPIT_HTML: &str = include_str!("../cockpit.html");
const WS_SEND_TIMEOUT: Duration = Duration::from_millis(500);

pub async fn host_origin_guard(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let host = req.headers().get("host").and_then(|v| v.to_str().ok());
    let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
    if !validate_host_header(host, state.port) || !validate_origin_header(origin, state.port) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Forbidden host or origin" })),
        )
            .into_response();
    }
    next.run(req).await
}

fn map_auth_err(e: AuthError) -> StatusCode {
    match e {
        AuthError::Unauthorized => StatusCode::UNAUTHORIZED,
        AuthError::Forbidden => StatusCode::FORBIDDEN,
    }
}

fn client_rate_key(state: &AppState, headers: &HeaderMap, role: Role, route: &str) -> String {
    // Use precomputed role rate ID when authenticated; hash only for unauthenticated/refresh paths.
    let auth_id = if headers.contains_key("authorization") {
        state.tokens.rate_id_for_role(role)
    } else {
        "anon".to_string()
    };
    format!("{}:{auth_id}:{route}", role.as_str())
}

fn check_auth(state: &AppState, headers: &HeaderMap, required: Role) -> Result<Role, StatusCode> {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    match state.tokens.authenticate_bearer(auth, required) {
        Ok(r) => Ok(r),
        Err(e) => {
            state.audit.record(
                AuditCategory::Auth,
                "unknown",
                if e == AuthError::Unauthorized {
                    "unauthorized"
                } else {
                    "forbidden"
                },
                format!("required_role={}", required.as_str()),
            );
            Err(map_auth_err(e))
        }
    }
}

fn check_stream_auth(
    state: &AppState,
    headers: &HeaderMap,
    ticket: Option<&str>,
    required: Role,
) -> Result<Role, StatusCode> {
    if headers.contains_key("authorization") {
        return check_auth(state, headers, required);
    }
    if let Some(t) = ticket {
        return state
            .tokens
            .consume_ws_ticket(t, required)
            .map_err(map_auth_err);
    }
    Err(StatusCode::UNAUTHORIZED)
}

fn extract_required_idempotency_key(
    body_key: Option<&str>,
    call_id: Option<&str>,
    headers: &HeaderMap,
) -> Result<String, Response> {
    let hdr_key = headers.get("idempotency-key").and_then(|v| v.to_str().ok());
    let candidate = body_key.or(call_id).or(hdr_key);
    match machdive_core::idempotency::normalize_idempotency_key(candidate) {
        Some(k) => Ok(k),
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "idempotency_key_required"
            })),
        )
            .into_response()),
    }
}

fn check_rate_limit(
    state: &AppState,
    key: &str,
    rate_per_sec: f64,
    burst: f64,
) -> Result<(), Response> {
    if let Err(retry_after) = state.limiter.check(key, rate_per_sec, burst) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "ok": false,
                "error": "Rate limit exceeded",
                "retry_after_secs": retry_after
            })),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&format!("{:.2}", retry_after.max(0.1))) {
            resp.headers_mut().insert("Retry-After", hv);
        }
        return Err(resp);
    }
    Ok(())
}

pub async fn handle_cockpit() -> Html<&'static str> {
    Html(COCKPIT_HTML)
}

/// Strictly minimal unauthenticated liveness probe (zero internal metadata disclosure).
pub async fn handle_health() -> Json<Value> {
    Json(json!({ "ok": true }))
}

/// Minimal unauthenticated identity check so clients verify TCP loopback servers against `session.json`
/// before sending any bearer credentials (H1).
pub async fn handle_session_whoami(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "session_id": state.tokens.session_id(),
        "daemon_pid": std::process::id(),
        "daemon_start_time": crate::daemon::session::current_process_start_time(),
    }))
}

pub async fn handle_ws_ticket(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    let role = check_auth(&state, &headers, Role::Observer)?;
    let ticket = new_random_token();
    state
        .tokens
        .issue_ws_ticket(ticket.clone(), role, 30)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    Ok(Json(json!({
        "ok": true,
        "ticket": ticket,
        "role": role.as_str(),
        "expires_in_secs": 30
    })))
}

#[derive(Deserialize)]
pub struct RefreshReq {
    refresh_token: String,
}

fn begin_strict_tx_http(
    state: &AppState,
    category: AuditCategory,
    role: &str,
    operation: &str,
    detail: &str,
) -> Result<Option<machdive_core::audit::AuditTxReceipt>, Response> {
    if !state.strict_audit {
        return Ok(None);
    }
    match state
        .audit
        .begin_transaction(category, role, operation, detail)
    {
        Ok(rc) => Ok(Some(rc)),
        Err(err) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "error": format!("Blocked by --strict-audit write-ahead gate: {err}"),
                "audit_sink": state.audit.sink_status()
            })),
        )
            .into_response()),
    }
}

fn finalize_strict_tx_http(
    state: &AppState,
    receipt: Option<machdive_core::audit::AuditTxReceipt>,
    committed: bool,
    detail: &str,
) -> Result<(), Response> {
    let Some(rc) = receipt else {
        return Ok(());
    };
    if let Err(err) = state.audit.finalize_transaction(rc, committed, detail) {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "error": format!("Strict-audit finalization failed; subsystem degraded: {err}"),
                "audit_sink": state.audit.sink_status()
            })),
        )
            .into_response());
    }
    Ok(())
}

/// Failure-atomically renews `observer`, `operator`, and `refresh_token` using `refresh_token`.
/// Prepares replacement tokens, durably persists `session.json`, and commits in-memory state
/// ONLY after durable disk persistence succeeds (rolls back on post-commit WAL failure).
pub async fn handle_session_refresh(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RefreshReq>,
) -> Response {
    let rkey = client_rate_key(&state, &headers, Role::Observer, "/session/refresh");
    if let Err(resp) = check_rate_limit(&state, &rkey, 2.0, 6.0) {
        return resp;
    }

    // Serialize concurrent refreshes, rotates, revokes, and rollbacks in one total order (H2).
    let _sess_guard = state.session_transition_mutex.lock().await;
    let _tx_guard = state.strict_tx_mutex.lock().await;
    let obs = new_random_token();
    let op = new_random_token();
    let new_ref = new_random_token();
    let (swap, rem, max_rem) = match state.tokens.prepare_refresh(
        &req.refresh_token,
        obs.clone(),
        op.clone(),
        new_ref.clone(),
    ) {
        Ok(p) => p,
        Err(e) => {
            state.audit.record(
                AuditCategory::Session,
                "refresh",
                "denied",
                "Invalid, expired, or revoked refresh_token",
            );
            return (
                map_auth_err(e),
                Json(json!({ "ok": false, "error": "Invalid or expired refresh_token" })),
            )
                .into_response();
        }
    };

    let receipt = match begin_strict_tx_http(
        &state,
        AuditCategory::Session,
        "refresh",
        "session_refresh",
        "Renew observer/operator/refresh tokens",
    ) {
        Ok(rc) => rc,
        Err(resp) => return resp,
    };

    let prev_session = read_session_file_from(&state.session_path);
    let now_s = now_epoch_secs();
    let expires_at = format_utc_rfc3339(now_s.saturating_add(rem));
    let max_exp = format_utc_rfc3339(now_s.saturating_add(max_rem));
    let session = SessionInfo {
        pid: std::process::id(),
        daemon_pid: std::process::id(),
        daemon_start_time: crate::daemon::session::current_process_start_time(),
        daemon_exe: crate::daemon::session::current_daemon_exe(),
        port: state.port,
        session_id: state.tokens.session_id(),
        token: op.clone(),
        tokens: SessionTokens {
            observer: obs.clone(),
            operator: op.clone(),
        },
        refresh_token: new_ref.clone(),
        started_at: format_utc_rfc3339(now_s),
        expires_at,
        max_session_expires_at: max_exp,
        ttl_seconds: state.tokens.ttl_secs(),
        privacy_mode: state.safety.privacy_mode().as_str().to_string(),
        backend: state.backend_name.clone(),
        ipc_path: state.ipc_path.read().clone(),
    };

    // Persist atomically BEFORE invalidating old in-memory tokens (F-02, A-11, v3.2.5 handler fault hook).
    let fault_mode = *state.session_fault_mode.read();
    if let Err(e) = crate::daemon::session::write_session_file_secure_to_with_fault(
        &state.session_path,
        &session,
        fault_mode,
    ) {
        let disk_restored = if let Some(ref prev) = prev_session {
            write_session_file_secure_to(&state.session_path, prev).is_ok()
        } else {
            true
        };
        let disk_consistent = match (&prev_session, read_session_file_from(&state.session_path)) {
            (Some(prev), Some(on_disk)) => {
                on_disk.tokens.operator == prev.tokens.operator
                    && on_disk.tokens.observer == prev.tokens.observer
                    && on_disk.refresh_token == prev.refresh_token
            }
            (None, None) => true,
            _ => false,
        };
        if !disk_consistent {
            state
                .session_persistence_degraded
                .store(true, Ordering::Release);
        }
        let _ = finalize_strict_tx_http(
            &state,
            receipt,
            false,
            &format!(
                "session.json write failed (prior credentials retained, disk_restored={disk_restored}, disk_consistent={disk_consistent}): {e}"
            ),
        );
        return (
            if disk_consistent {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            Json(json!({
                "ok": false,
                "disk_restored": disk_restored,
                "disk_consistent": disk_consistent,
                "error": "Failed to durably persist session.json; previous credentials remain valid"
            })),
        )
            .into_response();
    }

    let (committed_rem, snapshot) = match state.tokens.commit_prepared(swap) {
        Ok(res) => res,
        Err(e) => {
            if let Some(ref prev) = prev_session {
                let _ = write_session_file_secure_to(&state.session_path, prev);
            }
            let _ =
                finalize_strict_tx_http(&state, receipt, false, "session commit epoch conflict");
            return (
                map_auth_err(e),
                Json(
                    json!({ "ok": false, "error": "Session state changed during refresh; retry" }),
                ),
            )
                .into_response();
        }
    };

    if let Some(rc) = receipt {
        if let Err(err) =
            state
                .audit
                .finalize_transaction(rc, true, &format!("expires_in_secs={committed_rem}"))
        {
            // Conditional rollback: only revert if no revoke or newer epoch transition occurred (H2).
            let rolled_back = state.tokens.rollback(snapshot);
            if !rolled_back {
                state.audit.record(
                    AuditCategory::Session,
                    "refresh",
                    "rollback_skipped_epoch_moved",
                    "Skipped refresh rollback because session was revoked or epoch moved",
                );
                state
                    .session_persistence_degraded
                    .store(true, Ordering::Release);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ok": false,
                        "rollback_applied": false,
                        "rollback_skipped": true,
                        "error": format!("Strict-audit finalization failed; rollback skipped because epoch moved or session revoked: {err}"),
                        "audit_sink": state.audit.sink_status()
                    })),
                )
                    .into_response();
            }
            let disk_restored = prev_session
                .as_ref()
                .map(|p| write_session_file_secure_to(&state.session_path, p).is_ok())
                .unwrap_or(false);
            let disk_consistent = match (&prev_session, read_session_file_from(&state.session_path))
            {
                (Some(prev), Some(on_disk)) => {
                    on_disk.tokens.operator == prev.tokens.operator
                        && on_disk.tokens.observer == prev.tokens.observer
                        && on_disk.refresh_token == prev.refresh_token
                }
                (None, None) => true,
                _ => false,
            };
            if !disk_consistent {
                state
                    .session_persistence_degraded
                    .store(true, Ordering::Release);
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ok": false,
                    "rollback_applied": true,
                    "disk_restored": disk_restored,
                    "disk_consistent": disk_consistent,
                    "error": format!("Strict-audit finalization failed; refresh rolled back: {err}"),
                    "audit_sink": state.audit.sink_status()
                })),
            )
                .into_response();
        }
    } else {
        state.audit.record(
            AuditCategory::Session,
            "refresh",
            "renewed",
            format!("expires_in_secs={committed_rem}"),
        );
    }

    Json(json!({
        "ok": true,
        "refreshed": true,
        "expires_at": session.expires_at,
        "expires_in_secs": committed_rem,
        "observer_token": obs,
        "operator_token": op,
        "refresh_token": new_ref
    }))
    .into_response()
}

pub async fn handle_session_rotate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Response {
    // H2: Serialize rotate/refresh/revoke/rollback and authenticate INSIDE the critical section
    // so a rotate queued behind a revoke or competing rotate fails immediately and mints nothing.
    let sess_guard = state.session_transition_mutex.lock().await;
    if let Err(s) = check_auth(&state, &headers, Role::Admin) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Admin role required" })),
        )
            .into_response();
    }
    let auth_hdr = headers.get("authorization").and_then(|v| v.to_str().ok());
    let _tx_guard = state.strict_tx_mutex.lock().await;
    let receipt = match begin_strict_tx_http(
        &state,
        AuditCategory::Session,
        "admin",
        "session_rotate",
        "Rotate all session tokens",
    ) {
        Ok(rc) => rc,
        Err(resp) => return resp,
    };

    let ttl = state.tokens.ttl_secs();
    let obs = new_random_token();
    let op = new_random_token();
    let adm = new_random_token();
    let new_ref = new_random_token();
    let (swap, _rem, max_rem) = match state.tokens.prepare_rotate_authenticated(
        auth_hdr,
        obs.clone(),
        op.clone(),
        adm.clone(),
        new_ref.clone(),
        ttl,
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = finalize_strict_tx_http(&state, receipt, false, "rotation auth rejected");
            return (
                map_auth_err(e),
                Json(json!({ "ok": false, "error": "Admin token invalid, rotated, or revoked" })),
            )
                .into_response();
        }
    };

    let prev_session = read_session_file_from(&state.session_path);
    let now_s = now_epoch_secs();
    let expires_at = format_utc_rfc3339(now_s.saturating_add(ttl));
    let max_exp = format_utc_rfc3339(now_s.saturating_add(max_rem));
    let session = SessionInfo {
        pid: std::process::id(),
        daemon_pid: std::process::id(),
        daemon_start_time: crate::daemon::session::current_process_start_time(),
        daemon_exe: crate::daemon::session::current_daemon_exe(),
        port: state.port,
        session_id: state.tokens.session_id(),
        token: op.clone(),
        tokens: SessionTokens {
            observer: obs,
            operator: op,
        },
        refresh_token: new_ref,
        started_at: format_utc_rfc3339(now_s),
        expires_at,
        max_session_expires_at: max_exp,
        ttl_seconds: ttl,
        privacy_mode: state.safety.privacy_mode().as_str().to_string(),
        backend: state.backend_name.clone(),
        ipc_path: state.ipc_path.read().clone(),
    };

    // Persist atomically BEFORE swapping live credentials (F-02, A-11, v3.2.5 handler fault hook).
    let fault_mode = *state.session_fault_mode.read();
    if let Err(e) = crate::daemon::session::write_session_file_secure_to_with_fault(
        &state.session_path,
        &session,
        fault_mode,
    ) {
        state.tokens.abort_rotating();
        let disk_restored = if let Some(ref prev) = prev_session {
            write_session_file_secure_to(&state.session_path, prev).is_ok()
        } else {
            true
        };
        let disk_consistent = match (&prev_session, read_session_file_from(&state.session_path)) {
            (Some(prev), Some(on_disk)) => {
                on_disk.tokens.operator == prev.tokens.operator
                    && on_disk.tokens.observer == prev.tokens.observer
                    && on_disk.refresh_token == prev.refresh_token
            }
            (None, None) => true,
            _ => false,
        };
        if !disk_consistent {
            state
                .session_persistence_degraded
                .store(true, Ordering::Release);
        }
        let _ = finalize_strict_tx_http(
            &state,
            receipt,
            false,
            &format!(
                "session.json write failed (prior credentials retained, disk_restored={disk_restored}, disk_consistent={disk_consistent}): {e}"
            ),
        );
        return (
            if disk_consistent {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            Json(json!({
                "ok": false,
                "disk_restored": disk_restored,
                "disk_consistent": disk_consistent,
                "error": "Failed to durably persist session.json; previous credentials remain valid"
            })),
        )
            .into_response();
    }

    let snapshot = {
        let _epoch_guard = state.epoch_transition_lock.lock();
        let old_epoch = state.tokens.token_epoch();
        match state.tokens.commit_prepared(swap) {
            Ok((_, snap)) => {
                let (_aborted_tx, _closed_streams, _cleared_approvals) =
                    finalize_epoch_invalidation(&state, old_epoch);
                snap
            }
            Err(e) => {
                state.tokens.abort_rotating();
                drop(_epoch_guard);
                if let Some(ref prev) = prev_session {
                    let _ = write_session_file_secure_to(&state.session_path, prev);
                }
                let _ = finalize_strict_tx_http(&state, receipt, false, "rotation epoch conflict");
                return (
                    map_auth_err(e),
                    Json(
                        json!({ "ok": false, "error": "Session state changed during rotation; retry" }),
                    ),
                )
                    .into_response();
            }
        }
    };

    // Release session_transition_mutex before optional test hook / finalize so tests can
    // deterministically interleave a revoke between commit and audit finalization (H2).
    drop(sess_guard);
    #[cfg(test)]
    {
        if let Some(hook) = state.rotate_post_commit_hook.read().clone() {
            hook();
        }
    }

    if let Some(rc) = receipt {
        if let Err(err) = state.audit.finalize_transaction(
            rc,
            true,
            "All tokens rotated (admin token kept off disk)",
        ) {
            // Re-acquire serializer and perform conditional rollback (never undoes revoke!).
            let _rb_guard = state.session_transition_mutex.lock().await;
            let rolled_back = state.tokens.rollback(snapshot);
            if !rolled_back {
                state.audit.record(
                    AuditCategory::Session,
                    "admin",
                    "rollback_skipped_epoch_moved",
                    "Skipped rotation rollback because session was revoked or epoch moved",
                );
                state
                    .session_persistence_degraded
                    .store(true, Ordering::Release);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ok": false,
                        "rollback_applied": false,
                        "rollback_skipped": true,
                        "error": format!("Strict-audit finalization failed; rollback skipped because epoch moved or session revoked: {err}"),
                        "audit_sink": state.audit.sink_status()
                    })),
                )
                    .into_response();
            }
            let disk_restored = prev_session
                .as_ref()
                .map(|p| write_session_file_secure_to(&state.session_path, p).is_ok())
                .unwrap_or(false);
            let disk_consistent = match (&prev_session, read_session_file_from(&state.session_path))
            {
                (Some(prev), Some(on_disk)) => {
                    on_disk.tokens.operator == prev.tokens.operator
                        && on_disk.tokens.observer == prev.tokens.observer
                        && on_disk.refresh_token == prev.refresh_token
                }
                (None, None) => true,
                _ => false,
            };
            if !disk_consistent {
                state
                    .session_persistence_degraded
                    .store(true, Ordering::Release);
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ok": false,
                    "rollback_applied": true,
                    "disk_restored": disk_restored,
                    "disk_consistent": disk_consistent,
                    "error": format!("Strict-audit finalization failed; rotation rolled back: {err}"),
                    "audit_sink": state.audit.sink_status()
                })),
            )
                .into_response();
        }
    } else {
        state.audit.record(
            AuditCategory::Session,
            "admin",
            "rotated",
            "All tokens rotated (admin token kept off disk)",
        );
    }

    Json(json!({
        "ok": true,
        "rotated": true,
        "admin_token": adm,
        "expires_at": session.expires_at,
        "ttl_seconds": ttl
    }))
    .into_response()
}

fn finalize_epoch_invalidation(state: &AppState, old_epoch: u64) -> (usize, usize, usize) {
    let cleared_approvals = state.approvals.clear_all_for_epoch_change();
    let aborted_tx = state
        .idempotency
        .abort_all_in_flight_for_epoch(old_epoch, "session_epoch_changed");
    {
        let mut waiters = state.idempotency_waiters.lock();
        for notify in waiters.drain().map(|(_, n)| n) {
            notify.notify_waiters();
        }
    }
    let closed_streams = state.active_ws_live_clients.load(Ordering::Acquire)
        + state.active_mjpeg_clients.load(Ordering::Acquire)
        + state.ws_voice_subscribers.load(Ordering::Acquire);
    let _ = state.voice_tx.send(json!({
        "type": "session_epoch_changed",
        "reason": "session_epoch_changed"
    }));
    state.frame_notify.notify_waiters();
    state.stream_notify.notify_waiters();
    (aborted_tx, closed_streams, cleared_approvals)
}

pub async fn handle_session_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    let _sess_guard = state.session_transition_mutex.lock().await;
    let auth_hdr = headers.get("authorization").and_then(|v| v.to_str().ok());
    if check_auth(&state, &headers, Role::Admin).is_err() {
        // H2: Idempotent repeat revoke using the previously revoked admin token.
        if state.tokens.matches_revoked_admin(auth_hdr) {
            return Ok(Json(json!({
                "ok": true,
                "revoked": true,
                "aborted_tx": 0,
                "closed_streams": 0,
                "cleared_approvals": 0
            })));
        }
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (aborted_tx, closed_streams, cleared_approvals) = {
        let _epoch_guard = state.epoch_transition_lock.lock();
        let old_epoch = state.tokens.token_epoch();
        state.tokens.revoke_all();
        finalize_epoch_invalidation(&state, old_epoch)
    };
    {
        let _tx = state.privacy_transition_lock.lock();
        state.ring.clear_and_zeroize();
        state.frame_cache.write().clear_and_zeroize();
    }
    state.frame_notify.notify_waiters();
    state.stream_notify.notify_waiters();
    let _ = std::fs::remove_file(&state.session_path);
    state.audit.record(
        AuditCategory::Session,
        "admin",
        "revoked",
        format!(
            "All tokens revoked (aborted_tx={aborted_tx} closed_streams={closed_streams} cleared_approvals={cleared_approvals})"
        ),
    );
    Ok(Json(json!({
        "ok": true,
        "revoked": true,
        "aborted_tx": aborted_tx,
        "closed_streams": closed_streams,
        "cleared_approvals": cleared_approvals
    })))
}

pub async fn handle_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<DaemonStatus>, StatusCode> {
    let role = check_auth(&state, &headers, Role::Observer)?;
    Ok(Json(build_status(&state, role)))
}

pub fn build_status(state: &AppState, role: Role) -> DaemonStatus {
    let cap_active = state.capture_active.load(Ordering::Acquire);
    let latest = state.ring.latest();
    let (sw, sh, origin, fps, cap_ms, diff_ms) = match latest {
        Some((slot, m)) => (
            slot.width,
            slot.height,
            (slot.origin_x, slot.origin_y),
            if cap_active { m.fps } else { 0.0 },
            m.capture_ms,
            m.diff_ms,
        ),
        None => {
            let wc = state.window_cache.read();
            let (dw, dh, ox, oy) = wc
                .displays
                .iter()
                .find(|d| d.is_primary)
                .or_else(|| wc.displays.first())
                .map(|d| (d.width, d.height, d.origin_x, d.origin_y))
                .unwrap_or((0, 0, 0, 0));
            (dw, dh, (ox, oy), 0.0, 0.0, 0.0)
        }
    };
    let sink = state.audit.sink_status();
    state
        .safety
        .set_audit_sink_health(sink.degraded, sink.write_errors);
    let last_act = state.last_capture_activity_ms.load(Ordering::Acquire);
    let idle_seconds = if last_act == 0 {
        0.0
    } else {
        now_epoch_ms().saturating_sub(last_act) as f64 / 1000.0
    };
    let backend_now = state.capture_backend_name.read().clone();
    DaemonStatus {
        ok: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        port: state.port,
        uptime_seconds: state.started_at.elapsed().as_secs_f64(),
        capture_backend: backend_now,
        screen_width: sw,
        screen_height: sh,
        ring_capacity: state.ring.effective_capacity(),
        ring_len: state.ring.len(),
        ring_memory_mb: state.ring.memory_bytes() as f32 / (1024.0 * 1024.0),
        target_fps: state.target_fps,
        actual_fps: fps,
        last_capture_ms: cap_ms,
        last_diff_ms: diff_ms,
        capture_healthy: state.capture_healthy.load(Ordering::Acquire),
        capture_errors: state.capture_errors.load(Ordering::Relaxed),
        token_expires_in_secs: state.tokens.expires_in_secs(),
        auth_role: role.as_str().to_string(),
        capture_active: cap_active,
        capture_state: state.capture_state.read().clone(),
        idle_stop_secs: state.idle_stop_secs,
        idle_seconds,
        last_wake_ms: *state.last_wake_ms.read(),
        wgc_border_hidden: state.wgc_border_hidden.load(Ordering::Acquire),
        audit_events_count: state.audit.len(),
        audit_degraded: sink.degraded,
        audit_write_errors: sink.write_errors,
        strict_audit: state.strict_audit,
        audit_wal_active: sink.durable_wal,
        unresolved_audit_transactions: sink.unresolved_transactions,
        privacy_healthy: state.privacy_healthy.load(Ordering::Acquire),
        privacy_errors: state.privacy_errors.load(Ordering::Relaxed),
        privacy_suppressed_frames: state.privacy_suppressed_frames.load(Ordering::Relaxed),
        privacy_mask_age_ms: now_epoch_ms()
            .saturating_sub(state.privacy_mask_updated_ms.load(Ordering::Acquire)),
        privacy_last_error: state.privacy_last_error.read().clone(),
        capture_origin: origin,
        audit_signing_pubkey: sink.signing_pubkey_hex,
        session_persistence_degraded: state.session_persistence_degraded.load(Ordering::Acquire),
        hud_enabled: state.hud.is_enabled(),
        safety: {
            let mut s = state
                .safety
                .state_with_approvals(state.approvals.pending_count());
            s.require_physical_approval = state.approvals.requires_physical_approval();
            s.physical_approval_mode = state
                .approvals
                .physical_approval_policy()
                .as_str()
                .to_string();
            s.approval_pubkey_configured = state.approvals.has_approval_verifier();
            s
        },
    }
}

pub async fn handle_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let since_id = q.since_id.unwrap_or(0);
    let limit = q.limit.unwrap_or(50).clamp(1, 512);
    let entries = state.audit.since(since_id, limit);
    let sink = state.audit.sink_status();
    Ok(Json(json!({
        "ok": true,
        "latest_id": state.audit.latest_id(),
        "audit_degraded": sink.degraded,
        "audit_write_errors": sink.write_errors,
        "audit_sink": sink,
        "entries": entries
    })))
}

#[derive(Deserialize)]
pub struct AuditReconcileReq {
    tx_id: String,
    confirmed_outcome: String,
    #[serde(default)]
    note: String,
}

/// Admin-only endpoint to explicitly reconcile an unresolved strict-audit WAL transaction
/// without silently discarding it. Durably persists a `RECONCILED` record to disk.
pub async fn handle_audit_reconcile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AuditReconcileReq>,
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Admin) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Admin role required to reconcile audit transactions" })),
        )
            .into_response();
    }
    let _tx_guard = state.strict_tx_mutex.lock().await;
    match state
        .audit
        .reconcile_transaction(&req.tx_id, "admin", &req.confirmed_outcome, &req.note)
    {
        Ok(entry) => {
            state.idempotency.mark_wal_reconciled(&req.tx_id);
            let sink = state.audit.sink_status();
            state
                .safety
                .set_audit_sink_health(sink.degraded, sink.write_errors);
            Json(json!({
                "ok": true,
                "entry": entry,
                "audit_sink": sink
            }))
            .into_response()
        }
        Err(err) => {
            if err.contains("not found") {
                if !matches!(
                    req.confirmed_outcome.as_str(),
                    "confirmed_committed"
                        | "confirmed_aborted"
                        | "unknown_acknowledged"
                        | "committed"
                        | "rolled_back"
                        | "aborted"
                        | "not_executed"
                ) {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": format!("Invalid confirmed_outcome '{}'; expected confirmed_committed, confirmed_aborted, or unknown_acknowledged", req.confirmed_outcome),
                            "audit_sink": state.audit.sink_status()
                        })),
                    )
                        .into_response();
                }
                match state
                    .idempotency
                    .reconcile_outcome_unknown(&req.tx_id, &req.confirmed_outcome)
                {
                    Ok(true) => {
                        let _ = state.audit.record(
                            AuditCategory::Safety,
                            "admin",
                            "audit_reconcile_idempotency",
                            format!(
                                "tx_id={} outcome={} note={}",
                                req.tx_id, req.confirmed_outcome, req.note
                            ),
                        );
                        let sink = state.audit.sink_status();
                        return Json(json!({
                            "ok": true,
                            "reconciled_idempotency_tx": req.tx_id,
                            "confirmed_outcome": req.confirmed_outcome,
                            "audit_sink": sink
                        }))
                        .into_response();
                    }
                    Ok(false) => {}
                    Err(e) => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({
                                "ok": false,
                                "error": e,
                                "audit_sink": state.audit.sink_status()
                            })),
                        )
                            .into_response();
                    }
                }
            }
            let status = if err.contains("Invalid confirmed_outcome") {
                StatusCode::BAD_REQUEST
            } else if err.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            (
                status,
                Json(json!({
                    "ok": false,
                    "error": err,
                    "audit_sink": state.audit.sink_status()
                })),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct ApprovalRequestBody {
    steps: Vec<ActionStep>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    target_process: Option<String>,
    #[serde(default)]
    target_app: Option<String>,
    #[serde(default)]
    verify_change: bool,
}

/// Shared approval registration helper used by HTTP `/approval/request` and voice/interact
/// so every approval request carries `token_epoch`, canonical `machdive/approval/v2` fingerprint,
/// `summary_hash`, `requires_physical`, and HUD display binding (H2, H5).
#[allow(clippy::too_many_arguments)]
pub(crate) fn register_approval_request(
    state: &Arc<AppState>,
    steps: &[ActionStep],
    reason: String,
    ttl_secs: u64,
    role: Role,
    source: &str,
    batch_target_process: Option<&str>,
    batch_target_app: Option<&str>,
    verify_change: bool,
) -> Result<(machdive_core::security::PendingApprovalView, bool, String), String> {
    let canonical_steps = canonical_approval_steps(steps, batch_target_process, batch_target_app);
    let steps_hash = approval_request_fingerprint(
        steps,
        batch_target_process,
        batch_target_app,
        verify_change,
        false,
    );
    let steps_preview = preview_action_steps(&canonical_steps);
    let summary = summarize_approval_steps(&steps_preview);
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    let auth_epoch = state.tokens.token_epoch();
    let ttl_secs = ttl_secs.clamp(10, 300);
    let policy = state.approvals.physical_approval_policy();
    let batch_is_sensitive = canonical_steps.iter().any(|s| {
        matches!(
            s,
            ActionStep::Type { .. }
                | ActionStep::Paste { .. }
                | ActionStep::Launch { .. }
                | ActionStep::CloseWindow { .. }
        ) || matches!(s, ActionStep::Press { combo, .. } if machdive_core::safety::SafetyGuard::is_destructive_combo(combo) || machdive_core::safety::SafetyGuard::is_system_shell_combo(combo))
            || match s {
                ActionStep::Type { target_process, .. }
                | ActionStep::Paste { target_process, .. }
                | ActionStep::Press { target_process, .. }
                | ActionStep::KeyDown { target_process, .. }
                | ActionStep::KeyUp { target_process, .. } => target_process
                    .as_deref()
                    .map(machdive_core::safety::SafetyGuard::is_sensitive_keyboard_target)
                    .unwrap_or(false),
                _ => false,
            }
    });
    let requires_physical = match policy {
        machdive_core::security::PhysicalApprovalPolicy::Always => true,
        machdive_core::security::PhysicalApprovalPolicy::DisabledDev => false,
        machdive_core::security::PhysicalApprovalPolicy::DefaultSensitive => batch_is_sensitive,
    };
    let redacted_hud_summary: String = steps_preview
        .iter()
        .take(4)
        .map(|p| {
            let proc_tag = p
                .details
                .get("target_process")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| format!("@{s}"))
                .unwrap_or_default();
            if p.op == "type" || p.op == "paste" {
                let len = p
                    .details
                    .get("text_len")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                format!("{}{}(len={len}, [REDACTED])", p.op, proc_tag)
            } else {
                format!("{}{}", p.op, proc_tag)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let batch_tag = batch_target_process
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" target={}", s.to_ascii_lowercase()))
        .unwrap_or_default();
    let app_tag = batch_target_app
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" app={s}"))
        .unwrap_or_default();
    let hud_label = format!(
        "id={} {}{}{} fp={} verify={} role={} ttl={}s",
        &req_id[..req_id.len().min(8)],
        redacted_hud_summary,
        batch_tag,
        app_tag,
        &steps_hash[..12],
        verify_change,
        role.as_str(),
        ttl_secs
    );
    let summary_hash = machdive_core::security::sha256_hex(
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            machdive_core::security::APPROVAL_FINGERPRINT_DOMAIN,
            req_id,
            steps_hash,
            hud_label,
            batch_target_process
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default(),
            batch_target_app.map(str::trim).unwrap_or_default(),
            verify_change,
            role.as_str()
        )
        .as_bytes(),
    );
    let view = state.approvals.register_hud_bound_request(
        req_id.clone(),
        steps_hash.clone(),
        summary,
        reason,
        steps_preview,
        ttl_secs,
        auth_epoch,
        summary_hash.clone(),
        requires_physical,
    )?;
    if state.approvals.displayed_request_id().is_none() {
        state.approvals.set_displayed_request(
            &req_id,
            &summary_hash,
            &steps_hash,
            now_epoch_ms().saturating_add(ttl_secs * 1000),
        );
        state.hud.show_approval_prompt(hud_label, ttl_secs * 1000);
    }
    state.audit.record(
        AuditCategory::Approval,
        role.as_str(),
        "requested",
        format!(
            "source={source} id={req_id} steps={} hash={} physical_required={requires_physical} summary_hash={}",
            view.step_count,
            &steps_hash[..12],
            &summary_hash[..12]
        ),
    );
    Ok((view, requires_physical, summary_hash))
}

pub async fn handle_approval_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ApprovalRequestBody>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let _idem_key =
        match extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers) {
            Ok(k) => k,
            Err(resp) => return resp,
        };
    let rkey = client_rate_key(&state, &headers, role, "/approval/request");
    if let Err(resp) = check_rate_limit(&state, &rkey, 2.0, 6.0) {
        return resp;
    }
    if req.steps.is_empty() || req.steps.len() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "steps must contain 1..=64 items" })),
        )
            .into_response();
    }
    match register_approval_request(
        &state,
        &req.steps,
        req.reason,
        req.ttl_secs.unwrap_or(60),
        role,
        "http",
        req.target_process.as_deref(),
        req.target_app.as_deref(),
        req.verify_change,
    ) {
        Ok((view, requires_physical, summary_hash)) => Json(json!({
            "ok": true,
            "approval": view,
            "requires_physical": requires_physical,
            "displayed_summary_hash": summary_hash
        }))
        .into_response(),
        Err(e) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

pub async fn handle_approval_pending(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Admin)?;
    Ok(Json(json!({
        "ok": true,
        "pending": state.approvals.list_pending()
    })))
}

#[derive(Deserialize)]
pub struct ApprovalDecideBody {
    request_id: String,
    approve: bool,
    #[serde(default)]
    signature_hex: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

pub async fn handle_approval_decide(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ApprovalDecideBody>,
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Admin) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Admin role required" })),
        )
            .into_response();
    }
    let _idem_key =
        match extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers) {
            Ok(k) => k,
            Err(resp) => return resp,
        };
    let _tx_guard = if req.approve {
        Some(state.strict_tx_mutex.lock().await)
    } else {
        None
    };

    let mut physical_confirmed = false;
    let mut displayed_summary_hash = String::new();
    if req.approve {
        if let Err(e) = state.approvals.can_decide(&req.request_id, true) {
            let status = if e.contains("truncated") {
                StatusCode::UNPROCESSABLE_ENTITY
            } else if e.contains("already in state") {
                StatusCode::CONFLICT
            } else {
                StatusCode::NOT_FOUND
            };
            return (status, Json(json!({ "ok": false, "error": e }))).into_response();
        }
        let (req_phys, sum_hash, st_hash) = state
            .approvals
            .approval_binding_info(&req.request_id)
            .unwrap_or((true, String::new(), String::new()));
        displayed_summary_hash = sum_hash.clone();
        if req_phys {
            if state.safety.is_hardware_hooks_degraded() {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ok": false,
                        "error": "Physical approval blocked: hardware safety hooks are degraded"
                    })),
                )
                    .into_response();
            }
            if !state.approvals.consume_physical_approve_bound(
                &req.request_id,
                &sum_hash,
                &st_hash,
                now_epoch_ms(),
                15_000,
            ) {
                return (
                    StatusCode::PRECONDITION_REQUIRED,
                    Json(json!({
                        "ok": false,
                        "error": "Physical confirmation required: press Ctrl+Alt+Shift+Y for this displayed request within 15 seconds"
                    })),
                )
                    .into_response();
            }
            physical_confirmed = true;
        }
    }

    let receipt = if req.approve {
        match begin_strict_tx_http(
            &state,
            AuditCategory::Approval,
            "admin",
            "approval_grant",
            &format!(
                "id={} physical={physical_confirmed} displayed_summary_hash={displayed_summary_hash}",
                req.request_id
            ),
        ) {
            Ok(rc) => rc,
            Err(resp) => return resp,
        }
    } else {
        None
    };

    let tok = if req.approve {
        new_random_token()
    } else {
        String::new()
    };
    let session_id = state.tokens.session_id();
    match state.approvals.decide_verified(
        &req.request_id,
        req.approve,
        tok,
        &session_id,
        req.signature_hex.as_deref(),
        physical_confirmed,
    ) {
        Ok(view) => {
            if let Err(resp) = finalize_strict_tx_http(
                &state,
                receipt,
                true,
                &format!(
                    "approved id={} physical={} sig_verified={}",
                    req.request_id, view.physical_approved, view.signature_verified
                ),
            ) {
                return resp;
            }
            if !req.approve || !state.strict_audit {
                state.audit.record(
                    AuditCategory::Approval,
                    "admin",
                    if req.approve { "approved" } else { "denied" },
                    format!(
                        "id={} physical={} sig_verified={}",
                        req.request_id, view.physical_approved, view.signature_verified
                    ),
                );
            }
            if state.approvals.displayed_request_id().as_deref() == Some(req.request_id.as_str()) {
                state.approvals.clear_displayed_request();
                state.hud.clear_approval_prompt();
            }
            Json(json!({ "ok": true, "decision": view, "displayed_summary_hash": displayed_summary_hash })).into_response()
        }
        Err(e) => {
            let _ = finalize_strict_tx_http(&state, receipt, false, &e);
            let status = if e.contains("signature") || e.contains("Ed25519") {
                StatusCode::FORBIDDEN
            } else if e.contains("truncated") {
                StatusCode::UNPROCESSABLE_ENTITY
            } else if e.contains("already in state") {
                StatusCode::CONFLICT
            } else {
                StatusCode::NOT_FOUND
            };
            (status, Json(json!({ "ok": false, "error": e }))).into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct ApprovalStatusQuery {
    request_id: String,
}

pub async fn handle_approval_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ApprovalStatusQuery>,
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Operator) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
        )
            .into_response();
    }
    match state.approvals.status(&q.request_id) {
        Some(view) => Json(json!({ "ok": true, "approval": view })).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Approval request not found or expired" })),
        )
            .into_response(),
    }
}

pub async fn handle_observe(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ObserveRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Observer) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let rkey = client_rate_key(&state, &headers, role, "/observe");
    if let Err(resp) = check_rate_limit(&state, &rkey, 1000.0, 1000.0) {
        return resp;
    }
    let _lease = match ensure_capture_active(&state, 4000).await {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match observe_internal(&state, req) {
        Ok(r) => Json(r).into_response(),
        Err(e) if e.contains("privacy") => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

pub fn observe_internal(state: &AppState, req: ObserveRequest) -> Result<ObserveResponse, String> {
    let t_enc = Instant::now();
    state
        .last_observe_ms
        .store(now_epoch_ms(), Ordering::Relaxed);

    let cur_epoch = if req.mode != ObserveMode::TelemetryOnly {
        privacy_stream_epoch(state)
            .map_err(|reason| format!("Frame suppressed: privacy mask check failed ({reason})"))?
    } else {
        state.safety.policy_epoch()
    };

    let (latest, metrics) = state.ring.latest_for_epoch(cur_epoch).ok_or_else(|| {
        "Ring buffer has no captured frames for active privacy policy".to_string()
    })?;

    let (active_window, raw_windows_opt) = if req.include_elements {
        let (_, rw) = get_cached_windows(state);
        let redacted = state.safety.redact_windows(&rw);
        let aw = redacted.iter().find(|w| w.is_foreground).cloned();
        (aw, Some(rw))
    } else {
        let raw_fg = get_cached_foreground_window(state);
        let aw = raw_fg.and_then(|w| state.safety.redact_windows(&[w]).into_iter().next());
        (aw, None)
    };
    let cursor = state.input.get_cursor_pos();
    let recent_events = state.events.recent(8);
    let latest_age_ms = state.ring.frame_age_ms(latest.timestamp_us);

    if req.mode == ObserveMode::TelemetryOnly {
        return Ok(ObserveResponse {
            ok: true,
            mode: req.mode,
            screen_width: latest.width,
            screen_height: latest.height,
            image_width: 0,
            image_height: 0,
            mime_type: "none".to_string(),
            image_base64: None,
            payload_bytes: 0,
            foveal_crop_rect: latest.diff.dirty_bbox,
            cursor,
            motion: metrics,
            active_window,
            elements: Vec::new(),
            redacted_windows: latest.redacted_windows,
            encode_ms: 0.0,
            cache_hit: true,
            frame_seq: latest.seq,
            latest_seq: latest.seq,
            frame_age_ms: latest_age_ms,
            processing_ms: latest.processing_ms,
            stale: latest_age_ms > STALE_FRAME_MS,
            policy_epoch: cur_epoch,
            frame_available: false,
            frame_missing_reason: Some("telemetry_only".to_string()),
            recent_events,
            capture_origin: (latest.origin_x, latest.origin_y),
        });
    }

    if let Some(roi) = req.region {
        let rendered = render_region_observation(
            &latest,
            roi,
            req.scale,
            req.quality,
            req.format,
            cursor,
            req.draw_grid,
        )?;
        let payload_bytes = rendered.bytes.len();
        let b64 = if rendered.bytes.is_empty() {
            None
        } else {
            Some(base64::engine::general_purpose::STANDARD.encode(&rendered.bytes))
        };
        let has_image = b64.is_some();
        match privacy_stream_epoch(state) {
            Ok(ep) if ep == cur_epoch => {}
            Ok(_) => {
                return Err(
                    "Frame suppressed: privacy mask policy changed during observation".to_string(),
                );
            }
            Err(reason) => {
                return Err(format!(
                    "Frame suppressed: privacy mask check failed ({reason})"
                ));
            }
        }
        return Ok(ObserveResponse {
            ok: true,
            mode: req.mode,
            screen_width: latest.width,
            screen_height: latest.height,
            image_width: rendered.width,
            image_height: rendered.height,
            mime_type: rendered.mime_type,
            image_base64: b64,
            payload_bytes,
            foveal_crop_rect: rendered.foveal_crop_rect,
            cursor,
            motion: metrics,
            active_window,
            elements: Vec::new(),
            redacted_windows: latest.redacted_windows,
            encode_ms: t_enc.elapsed().as_secs_f32() * 1000.0,
            cache_hit: false,
            frame_seq: latest.seq,
            latest_seq: latest.seq,
            frame_age_ms: latest_age_ms,
            processing_ms: latest.processing_ms,
            stale: latest_age_ms > STALE_FRAME_MS,
            policy_epoch: cur_epoch,
            frame_available: has_image,
            frame_missing_reason: if has_image {
                None
            } else {
                Some("encoder_empty".to_string())
            },
            recent_events,
            capture_origin: (latest.origin_x, latest.origin_y),
        });
    }

    let cache_params_match = !req.include_elements
        && req.format == ImageFormat::Jpeg
        && req.quality == 78
        && match req.mode {
            ObserveMode::Foveal => (req.scale - 0.55).abs() < 0.01 && req.draw_grid,
            ObserveMode::DeltaPatch => true,
            _ => false,
        };

    if cache_params_match {
        let last_dirty_seq = state.ring.last_dirty_seq();
        let fc = state.frame_cache.read();
        let cached = match req.mode {
            ObserveMode::Foveal => fc.foveal.as_ref(),
            ObserveMode::DeltaPatch => fc.delta_patch.as_ref(),
            _ => None,
        };
        if let Some(c) = cached {
            let age_ms = state.ring.frame_age_ms(c.timestamp_us);
            let same_or_clean = c.seq == latest.seq
                || (c.seq < latest.seq
                    && last_dirty_seq > 0
                    && last_dirty_seq <= c.seq
                    && c.redacted_windows == latest.redacted_windows);
            if c.policy_epoch == cur_epoch
                && (same_or_clean
                    || (age_ms <= STALE_FRAME_MS && latest.seq.saturating_sub(c.seq) <= 6))
            {
                match privacy_stream_epoch(state) {
                    Ok(ep) if ep == cur_epoch => {}
                    Ok(_) => {
                        return Err(
                            "Frame suppressed: privacy mask policy changed during observation"
                                .to_string(),
                        );
                    }
                    Err(reason) => {
                        return Err(format!(
                            "Frame suppressed: privacy mask check failed ({reason})"
                        ));
                    }
                }
                let effective_age_ms = if same_or_clean { latest_age_ms } else { age_ms };
                return Ok(ObserveResponse {
                    ok: true,
                    mode: req.mode,
                    screen_width: latest.width,
                    screen_height: latest.height,
                    image_width: c.width,
                    image_height: c.height,
                    mime_type: c.mime_type.clone(),
                    image_base64: Some((*c.base64).clone()),
                    payload_bytes: c.bytes.len(),
                    foveal_crop_rect: c.foveal_crop_rect,
                    cursor,
                    motion: metrics,
                    active_window,
                    elements: Vec::new(),
                    redacted_windows: c.redacted_windows,
                    encode_ms: c.encode_ms,
                    cache_hit: true,
                    frame_seq: c.seq,
                    latest_seq: latest.seq,
                    frame_age_ms: effective_age_ms,
                    processing_ms: c.processing_ms,
                    stale: effective_age_ms > STALE_FRAME_MS,
                    policy_epoch: cur_epoch,
                    frame_available: true,
                    frame_missing_reason: None,
                    recent_events,
                    capture_origin: (latest.origin_x, latest.origin_y),
                });
            }
        }
        state.observe_wake.1.notify_all();
    }

    let elements = if req.include_elements {
        let raw_windows = raw_windows_opt.unwrap_or_default();
        if !state
            .safety
            .should_block_elements(&raw_windows, req.app_filter.as_deref())
        {
            state.a11y.list_elements(req.app_filter.as_deref(), 50)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let filmstrip_slots = if req.mode == ObserveMode::Filmstrip {
        state.ring.keyframes_for_filmstrip_for_epoch(
            req.filmstrip_frames,
            req.filmstrip_seconds,
            cur_epoch,
        )
    } else {
        Vec::new()
    };

    let rendered = render_observation(
        &latest,
        &filmstrip_slots,
        req.mode,
        req.scale,
        req.quality,
        req.format,
        cursor,
        &elements,
        req.draw_grid,
        &[],
    )?;

    let payload_bytes = rendered.bytes.len();
    let b64 = if rendered.bytes.is_empty() {
        None
    } else {
        Some(base64::engine::general_purpose::STANDARD.encode(&rendered.bytes))
    };

    let has_image = b64.is_some();
    if privacy_stream_epoch(state) != Ok(cur_epoch) {
        return Err("Frame suppressed: privacy mask policy changed during observation".to_string());
    }
    Ok(ObserveResponse {
        ok: true,
        mode: req.mode,
        screen_width: latest.width,
        screen_height: latest.height,
        image_width: rendered.width,
        image_height: rendered.height,
        mime_type: rendered.mime_type,
        image_base64: b64,
        payload_bytes,
        foveal_crop_rect: rendered.foveal_crop_rect,
        cursor,
        motion: metrics,
        active_window,
        elements,
        redacted_windows: latest.redacted_windows,
        encode_ms: t_enc.elapsed().as_secs_f32() * 1000.0,
        cache_hit: false,
        frame_seq: latest.seq,
        latest_seq: latest.seq,
        frame_age_ms: latest_age_ms,
        processing_ms: latest.processing_ms,
        stale: latest_age_ms > STALE_FRAME_MS,
        policy_epoch: cur_epoch,
        frame_available: has_image,
        frame_missing_reason: if has_image {
            None
        } else {
            Some("encoder_empty".to_string())
        },
        recent_events,
        capture_origin: (latest.origin_x, latest.origin_y),
    })
}

pub async fn handle_watch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WatchRequest>,
) -> Result<Json<WatchResponse>, (StatusCode, String)> {
    check_auth(&state, &headers, Role::Observer)
        .map_err(|s| (s, "Unauthorized or forbidden".into()))?;
    let _lease = ensure_capture_active(&state, 4000)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    watch_internal(&state, req)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub async fn watch_internal(state: &AppState, req: WatchRequest) -> Result<WatchResponse, String> {
    let t0 = Instant::now();
    let timeout = Duration::from_millis(req.timeout_ms.clamp(50, 30_000));
    let start_seq = state.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
    let mut frames_observed;

    loop {
        let notified = state.frame_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if state.safety.is_stopped() {
            let metrics = state
                .ring
                .metrics_only()
                .ok_or_else(|| "No frames available in ring buffer".to_string())?;
            return Ok(WatchResponse {
                ok: false,
                matched: false,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                frames_observed: 0,
                motion: metrics,
            });
        }
        if let Some((slot, metrics)) = state.ring.latest() {
            frames_observed = slot.seq.saturating_sub(start_seq);
            let matched = match req.event {
                WatchEvent::Settle => metrics.quiet_ms >= req.quiet_ms,
                WatchEvent::Motion => {
                    slot.seq > start_seq && metrics.changed_ratio >= req.min_changed_ratio
                }
                WatchEvent::RegionChange => {
                    if let Some(region) = req.region {
                        state.ring.region_changed_since(start_seq, region)
                    } else {
                        slot.seq > start_seq && metrics.dirty_tiles > 0
                    }
                }
            };
            if matched {
                return Ok(WatchResponse {
                    ok: true,
                    matched: true,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    frames_observed,
                    motion: metrics,
                });
            }
            if t0.elapsed() >= timeout {
                return Ok(WatchResponse {
                    ok: true,
                    matched: false,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    frames_observed,
                    motion: metrics,
                });
            }
        } else if t0.elapsed() >= timeout {
            return Err("No frames available in ring buffer".to_string());
        }

        let _ = tokio::time::timeout(Duration::from_millis(20), notified).await;
    }
}

pub async fn handle_reflex(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut req): Json<ReflexRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let idem_key =
        match extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers) {
            Ok(k) => k,
            Err(resp) => return resp,
        };
    req.idempotency_key = Some(idem_key);
    let rkey = client_rate_key(&state, &headers, role, "/reflex");
    if let Err(resp) = check_rate_limit(&state, &rkey, 5.0, 10.0) {
        return resp;
    }
    let _lease = match ensure_capture_active(&state, 4000).await {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    match reflex_internal(&state, req, role).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

pub async fn handle_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let _lease = ensure_capture_active(&state, 4000)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let since_id = q.since_id.unwrap_or(0);
    let limit = q.limit.unwrap_or(40).clamp(1, 256);
    let events = state.events.since(since_id, limit);
    Ok(Json(json!({
        "ok": true,
        "latest_id": state.events.latest_id(),
        "events": events
    })))
}

pub async fn handle_act(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut req): Json<ActBatchRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let auth_epoch = state.tokens.token_epoch();
    let idem_key =
        match extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers) {
            Ok(k) => k,
            Err(resp) => return resp,
        };
    req.idempotency_key = Some(idem_key);
    let rkey = client_rate_key(&state, &headers, role, "/act");
    if let Err(resp) = check_rate_limit(&state, &rkey, 30.0, 60.0) {
        return resp;
    }
    let _lease = if act_requires_capture(&req) {
        match ensure_capture_active(&state, 4000).await {
            Ok(l) => Some(l),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": e })),
                )
                    .into_response()
            }
        }
    } else {
        None
    };
    match crate::daemon::actions::act_internal_with_epoch(&state, req, role, auth_epoch).await {
        Ok(r) => {
            let replayed = r.idempotent_replay;
            let mut resp = Json(r).into_response();
            if replayed {
                resp.headers_mut()
                    .insert("Idempotent-Replayed", HeaderValue::from_static("true"));
            }
            resp
        }
        Err(ActValidationError::Forbidden(e)) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(ActValidationError::ServiceUnavailable(e)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(ActValidationError::BadRequest(e)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(ActValidationError::Conflict(e)) => (
            StatusCode::CONFLICT,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(ActValidationError::AuditFinalizationFailed {
            tx_id,
            wal_tx_id,
            executed_steps,
            detail,
        }) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "tx_id": tx_id,
                "tx_state": "finalization_failed",
                "wal_tx_id": wal_tx_id,
                "action_executed": true,
                "executed_steps": executed_steps,
                "error": format!("Action executed but strict-audit finalization failed; do NOT blindly retry: {detail}"),
                "audit_sink": state.audit.sink_status()
            })),
        )
            .into_response(),
    }
}

pub async fn handle_clip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ClipRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let _idem_key =
        match extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers) {
            Ok(k) => k,
            Err(resp) => return resp,
        };
    let rkey = client_rate_key(&state, &headers, role, "/clip");
    if let Err(resp) = check_rate_limit(&state, &rkey, 2.0, 4.0) {
        return resp;
    }
    let tmp_root = std::env::temp_dir();
    let target_path = match validate_clip_path(
        req.out_path.as_deref(),
        &state.managed_clips_dir,
        Some(&tmp_root),
        state.allow_arbitrary_clip_paths,
    ) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    if let Some(parent) = target_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = verify_canonical_clip_target(
        &target_path,
        &state.managed_clips_dir,
        Some(&tmp_root),
        state.allow_arbitrary_clip_paths,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response();
    }

    let Ok(_permit) = state.clip_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "ok": false, "error": "Maximum concurrent clip encodes reached" })),
        )
            .into_response();
    };

    let _lease = match ensure_capture_active(&state, 4000).await {
        Ok(l) => l,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response()
        }
    };
    let cur_epoch = match privacy_stream_epoch(&state) {
        Ok(ep) => ep,
        Err(reason) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ok": false,
                    "error": format!("Clip suppressed: privacy check failed ({reason})")
                })),
            )
                .into_response();
        }
    };
    let seconds = req.seconds.clamp(0.1, 10.0);
    let frames = state.ring.window_seconds_for_epoch(seconds, cur_epoch);
    let fps = req.fps;
    let out_path_check = target_path.clone();

    let res =
        tokio::task::spawn_blocking(move || encode_ring_clip(&frames, fps, target_path)).await;
    match res {
        Ok(Ok(clip)) => {
            if privacy_stream_epoch(&state) != Ok(cur_epoch) {
                let _ = std::fs::remove_file(&out_path_check);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "ok": false,
                        "error": "Clip suppressed: privacy policy changed during encode"
                    })),
                )
                    .into_response();
            }
            Json(clip).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("clip task join error: {e}") })),
        )
            .into_response(),
    }
}

pub async fn handle_windows(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let (displays, windows) = get_cached_windows(&state);
    let redacted = state.safety.redact_windows(&windows);
    Ok(Json(
        json!({ "ok": true, "displays": displays, "windows": redacted }),
    ))
}

pub async fn handle_elements(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let (_, windows) = get_cached_windows(&state);
    if state
        .safety
        .should_block_elements(&windows, q.app.as_deref())
    {
        return Ok(Json(json!({
            "ok": true,
            "redacted": true,
            "elements": []
        })));
    }
    let elements = state.a11y.list_elements(q.app.as_deref(), 60);
    Ok(Json(
        json!({ "ok": true, "redacted": false, "elements": elements }),
    ))
}

#[derive(Deserialize)]
pub struct HudReq {
    action: String,
    rect: Option<Rect>,
    label: Option<String>,
    color: Option<String>,
    ttl_ms: Option<u64>,
}

pub async fn handle_hud(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<HudReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    check_auth(&state, &headers, Role::Operator)
        .map_err(|s| (s, "Unauthorized or forbidden".into()))?;
    match req.action.as_str() {
        "on" => state.hud.set_enabled(true),
        "off" => state.hud.set_enabled(false),
        "clear" => state.hud.clear(),
        "annotate" => {
            let r = req.rect.unwrap_or_else(|| Rect::new(100, 100, 200, 80));
            state.hud.set_enabled(true);
            state.hud.annotate(
                r,
                req.label.unwrap_or_default().chars().take(128).collect(),
                req.color.unwrap_or_else(|| "#00E5FF".to_string()),
                req.ttl_ms.unwrap_or(2500).clamp(100, 30_000),
            );
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Unknown HUD action: {other}"),
            ))
        }
    }
    Ok(Json(
        json!({ "ok": true, "hud_enabled": state.hud.is_enabled() }),
    ))
}

#[derive(Deserialize)]
pub struct SafetyReq {
    action: String,
    blocklist: Option<Vec<String>>,
    allowlist: Option<Vec<String>>,
    privacy_mode: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

/// Shared safety & privacy-policy execution path used identically by BOTH HTTP (`POST /safety`)
/// and MCP (`machdive_safety`) and voice tool router (`POST /voice/tool-call`).
/// Enforces RBAC, durable WAL `--strict-audit` transactions, and atomic privacy-policy transitions
/// that immediately purge/invalidate frames captured under any obsolete policy.
pub async fn execute_safety_action(
    state: &Arc<AppState>,
    action: &str,
    blocklist: Option<Vec<String>>,
    allowlist: Option<Vec<String>>,
    privacy_mode: Option<String>,
    role: Role,
    source: &str,
) -> Result<machdive_core::protocol::SafetyState, (StatusCode, String)> {
    match action {
        "status" => {}
        "pause" => {
            if !role.satisfies(Role::Operator) {
                return Err((StatusCode::FORBIDDEN, "Operator role required".to_string()));
            }
            state.safety.set_manual_pause(true);
            state.input.release_all_held();
            state.audit.record(
                AuditCategory::Safety,
                role.as_str(),
                "manual_pause",
                format!("Manual emergency pause engaged via {source}"),
            );
        }
        "resume" => {
            if !role.satisfies(Role::Admin) {
                let msg = "Admin role required to resume from emergency stop".to_string();
                state
                    .audit
                    .record(AuditCategory::Safety, role.as_str(), "resume_denied", &msg);
                return Err((StatusCode::FORBIDDEN, msg));
            }
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = if state.strict_audit {
                Some(
                    state
                        .audit
                        .begin_transaction(
                            AuditCategory::Safety,
                            role.as_str(),
                            "safety_resume",
                            &format!("Resume from emergency stop via {source}"),
                        )
                        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?,
                )
            } else {
                None
            };
            let res = state.safety.resume_with_role(role);
            if let Some(rc) = receipt {
                state
                    .audit
                    .finalize_transaction(
                        rc,
                        res.is_ok(),
                        if res.is_ok() { "resumed" } else { "denied" },
                    )
                    .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            } else if res.is_ok() {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    "resumed",
                    format!("Resumed via admin ({source})"),
                );
            }
            res.map_err(|e| (StatusCode::FORBIDDEN, e))?;
            state.input.drain_escape_latch();
        }
        "add_blocklist" => {
            if !role.satisfies(Role::Operator) {
                return Err((StatusCode::FORBIDDEN, "Operator role required".to_string()));
            }
            let list = blocklist.unwrap_or_default();
            let count = list.len();
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = if state.strict_audit {
                Some(
                    state
                        .audit
                        .begin_transaction(
                            AuditCategory::Safety,
                            role.as_str(),
                            "add_blocklist",
                            &format!("source={source} added={count}"),
                        )
                        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?,
                )
            } else {
                None
            };
            let trans = crate::daemon::pipeline::transition_privacy_policy(state, || {
                state.safety.add_blocklist(list);
                Ok(())
            });
            if let Some(rc) = receipt {
                state
                    .audit
                    .finalize_transaction(
                        rc,
                        trans.is_ok(),
                        &match &trans {
                            Ok(ep) => format!("added={count} epoch={ep}"),
                            Err(e) => e.clone(),
                        },
                    )
                    .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            } else {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    if trans.is_ok() {
                        "add_blocklist"
                    } else {
                        "add_blocklist_fail_closed"
                    },
                    format!("source={source} added={count}"),
                );
            }
            trans.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        }
        "set_blocklist" => {
            if !role.satisfies(Role::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Admin role required to replace blocklist".to_string(),
                ));
            }
            let list = blocklist.unwrap_or_default();
            let count = list.len();
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = if state.strict_audit {
                Some(
                    state
                        .audit
                        .begin_transaction(
                            AuditCategory::Safety,
                            role.as_str(),
                            "set_blocklist",
                            &format!("source={source} entries={count}"),
                        )
                        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?,
                )
            } else {
                None
            };
            let trans = crate::daemon::pipeline::transition_privacy_policy(state, || {
                state.safety.set_blocklist_with_role(list, role)
            });
            if let Some(rc) = receipt {
                state
                    .audit
                    .finalize_transaction(
                        rc,
                        trans.is_ok(),
                        &match &trans {
                            Ok(ep) => format!("entries={count} epoch={ep}"),
                            Err(e) => e.clone(),
                        },
                    )
                    .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            } else {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    if trans.is_ok() {
                        "set_blocklist"
                    } else {
                        "set_blocklist_fail_closed"
                    },
                    format!("source={source} entries={count}"),
                );
            }
            trans.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        }
        "set_allowlist" => {
            if !role.satisfies(Role::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Admin role required to replace allowlist".to_string(),
                ));
            }
            let list = allowlist.unwrap_or_default();
            let count = list.len();
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = if state.strict_audit {
                Some(
                    state
                        .audit
                        .begin_transaction(
                            AuditCategory::Safety,
                            role.as_str(),
                            "set_allowlist",
                            &format!("source={source} entries={count}"),
                        )
                        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?,
                )
            } else {
                None
            };
            let trans = crate::daemon::pipeline::transition_privacy_policy(state, || {
                state.safety.set_allowlist_with_role(list, role)
            });
            if let Some(rc) = receipt {
                state
                    .audit
                    .finalize_transaction(
                        rc,
                        trans.is_ok(),
                        &match &trans {
                            Ok(ep) => format!("entries={count} epoch={ep}"),
                            Err(e) => e.clone(),
                        },
                    )
                    .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            } else {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    if trans.is_ok() {
                        "set_allowlist"
                    } else {
                        "set_allowlist_fail_closed"
                    },
                    format!("source={source} entries={count}"),
                );
            }
            trans.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        }
        "set_privacy_mode" => {
            if !role.satisfies(Role::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Admin role required to change privacy_mode".to_string(),
                ));
            }
            let mode_raw = privacy_mode.unwrap_or_default();
            let Some(mode) = machdive_core::safety::PrivacyMode::parse(&mode_raw) else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Invalid privacy_mode '{mode_raw}': expected 'blocklist' or 'allowlist'"
                    ),
                ));
            };
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = if state.strict_audit {
                Some(
                    state
                        .audit
                        .begin_transaction(
                            AuditCategory::Safety,
                            role.as_str(),
                            "set_privacy_mode",
                            &format!("source={source} mode={}", mode.as_str()),
                        )
                        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?,
                )
            } else {
                None
            };
            let trans = crate::daemon::pipeline::transition_privacy_policy(state, || {
                state.safety.set_privacy_mode_with_role(mode, role)
            });
            if let Some(rc) = receipt {
                state
                    .audit
                    .finalize_transaction(
                        rc,
                        trans.is_ok(),
                        &match &trans {
                            Ok(ep) => format!("mode={} epoch={ep}", mode.as_str()),
                            Err(e) => e.clone(),
                        },
                    )
                    .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
            } else {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    if trans.is_ok() {
                        "set_privacy_mode"
                    } else {
                        "set_privacy_mode_fail_closed"
                    },
                    format!("source={source} mode={}", mode.as_str()),
                );
            }
            trans.map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e))?;
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Unknown safety action: {other}"),
            ));
        }
    }
    Ok(state
        .safety
        .state_with_approvals(state.approvals.pending_count()))
}

pub async fn handle_safety(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SafetyReq>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Observer) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let rkey = client_rate_key(&state, &headers, role, "/safety");
    if let Err(resp) = check_rate_limit(&state, &rkey, 20.0, 30.0) {
        return resp;
    }
    if req.action != "status" {
        if let Err(resp) =
            extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers)
        {
            return resp;
        }
    }
    match execute_safety_action(
        &state,
        &req.action,
        req.blocklist,
        req.allowlist,
        req.privacy_mode,
        role,
        "http",
    )
    .await
    {
        Ok(mut safety) => {
            safety.require_physical_approval = state.approvals.requires_physical_approval();
            safety.physical_approval_mode = state
                .approvals
                .physical_approval_policy()
                .as_str()
                .to_string();
            Json(json!({
                "ok": true,
                "policy_epoch": state.safety.policy_epoch(),
                "safety": safety
            }))
            .into_response()
        }
        Err((status, msg)) => (
            status,
            Json(json!({
                "ok": false,
                "error": msg,
                "audit_sink": state.audit.sink_status()
            })),
        )
            .into_response(),
    }
}

pub async fn handle_stop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Admin)?;
    state.audit.record(
        AuditCategory::Session,
        "admin",
        "stop",
        "Daemon shutdown requested",
    );
    state.shutdown.store(true, Ordering::Release);
    state.shutdown_notify.notify_waiters();
    Ok(Json(json!({ "ok": true, "stopping": true })))
}

struct SubGuard {
    counter: Arc<AtomicUsize>,
}
impl Drop for SubGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Item 11a: Final-moment privacy_epoch gate immediately before handing a frame chunk to a stream sink.
/// Returns `Err("privacy_transition")` without invoking `send_fn` if the policy epoch changed.
pub async fn checked_stream_send<F, Fut, E>(
    state: &AppState,
    expected_epoch: u64,
    send_fn: F,
) -> Result<(), &'static str>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), E>>,
{
    if privacy_stream_epoch(state) != Ok(expected_epoch) {
        return Err("privacy_transition");
    }
    send_fn().await.map_err(|_| "sink_closed")
}

pub async fn handle_mjpeg(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Response, StatusCode> {
    check_stream_auth(&state, &headers, q.ticket.as_deref(), Role::Observer)?;
    let auth_epoch = state.tokens.token_epoch();
    let fps = q.fps.unwrap_or(30).clamp(2, 60);
    let interval = Duration::from_millis((1000 / fps) as u64);

    let sub_counter = state.ws_stream_subscribers.clone();
    sub_counter.fetch_add(1, Ordering::AcqRel);
    let mjpeg_counter = state.active_mjpeg_clients.clone();
    mjpeg_counter.fetch_add(1, Ordering::AcqRel);
    let mjpeg_guard = Arc::new(SubGuard {
        counter: mjpeg_counter,
    });
    state.capture_wanted.store(true, Ordering::Release);
    {
        let _lk = state.capture_wake.0.lock();
        state.capture_wake.1.notify_all();
    }
    let guard = Arc::new(SubGuard {
        counter: sub_counter,
    });

    let stream = stream::unfold(
        (
            state,
            guard,
            mjpeg_guard,
            0u64,
            0u64,
            Option::<Instant>::None,
        ),
        move |(st, g, mg, mut last_seq, mut last_epoch, mut last_emit)| async move {
            loop {
                if st.shutdown.load(Ordering::Relaxed)
                    || st.tokens.is_revoked()
                    || st.tokens.token_epoch() != auth_epoch
                {
                    return None;
                }
                if let Some(prev) = last_emit {
                    let elapsed = prev.elapsed();
                    if elapsed < interval {
                        let wait_left = interval - elapsed;
                        tokio::select! {
                            _ = st.shutdown_notify.notified() => return None,
                            _ = tokio::time::sleep(wait_left) => {}
                        }
                        if st.shutdown.load(Ordering::Relaxed)
                            || st.tokens.is_revoked()
                            || st.tokens.token_epoch() != auth_epoch
                        {
                            return None;
                        }
                    }
                }

                let notify_arc = st.stream_notify.clone();
                let notified = notify_arc.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let candidate = {
                    let _tx = st.privacy_transition_lock.lock();
                    if st.shutdown.load(Ordering::Relaxed)
                        || st.tokens.is_revoked()
                        || st.tokens.token_epoch() != auth_epoch
                    {
                        return None;
                    }
                    match privacy_stream_epoch(&st) {
                        Ok(cur_epoch) => st
                            .frame_cache
                            .read()
                            .stream
                            .clone()
                            .filter(|img| {
                                img.policy_epoch == cur_epoch
                                    && (img.seq != last_seq || img.policy_epoch != last_epoch)
                            })
                            .map(|img| (cur_epoch, img)),
                        Err(_) => None,
                    }
                };

                if let Some((cur_epoch, img)) = candidate {
                    // Re-verify privacy, revocation, & session epoch immediately before yielding.
                    if st.shutdown.load(Ordering::Relaxed)
                        || st.tokens.is_revoked()
                        || st.tokens.token_epoch() != auth_epoch
                        || privacy_stream_epoch(&st) != Ok(cur_epoch)
                    {
                        if st.shutdown.load(Ordering::Relaxed)
                            || st.tokens.is_revoked()
                            || st.tokens.token_epoch() != auth_epoch
                        {
                            return None;
                        }
                        continue;
                    }
                    last_seq = img.seq;
                    last_epoch = cur_epoch;
                    last_emit = Some(Instant::now());
                    let mut part = format!(
                        "--machdiveframe\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nX-MachDive-Policy-Epoch: {}\r\nX-MachDive-Frame-Seq: {}\r\n\r\n",
                        img.bytes.len(),
                        cur_epoch,
                        img.seq,
                    )
                    .into_bytes();
                    part.extend_from_slice(&img.bytes);
                    part.extend_from_slice(b"\r\n");
                    let chunk = Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(part));
                    return Some((chunk, (st, g, mg, last_seq, last_epoch, last_emit)));
                }

                tokio::select! {
                    _ = st.shutdown_notify.notified() => return None,
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(interval.min(Duration::from_millis(100))) => {}
                }
            }
        },
    );

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(
            "Content-Type",
            "multipart/x-mixed-replace; boundary=machdiveframe",
        )
        .header("Cache-Control", "no-store")
        .body(Body::from_stream(stream))
        .unwrap())
}

pub async fn handle_ws_live(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    check_stream_auth(&state, &headers, q.ticket.as_deref(), Role::Observer)?;
    let auth_epoch = state.tokens.token_epoch();
    let send_frames = q.frames.unwrap_or(0) != 0;
    let fps = q.fps.unwrap_or(30).clamp(2, 60);
    let delta_mode = q.mode.as_deref() == Some("delta");
    Ok(ws.on_upgrade(move |socket| {
        ws_live_loop(socket, state, send_frames, fps, delta_mode, auth_epoch)
    }))
}

async fn ws_live_loop(
    mut socket: WebSocket,
    state: Arc<AppState>,
    send_frames: bool,
    fps: u32,
    delta_mode: bool,
    auth_epoch: u64,
) {
    let live_counter = state.active_ws_live_clients.clone();
    live_counter.fetch_add(1, Ordering::AcqRel);
    let _live_guard = SubGuard {
        counter: live_counter,
    };
    let _sub_guard = if send_frames {
        let counter = if delta_mode {
            state.ws_delta_subscribers.clone()
        } else {
            state.ws_stream_subscribers.clone()
        };
        counter.fetch_add(1, Ordering::AcqRel);
        state.capture_wanted.store(true, Ordering::Release);
        {
            let _lk = state.capture_wake.0.lock();
            state.capture_wake.1.notify_all();
        }
        Some(SubGuard { counter })
    } else {
        None
    };

    let mut last_seq = 0u64;
    let mut last_frame_seq = 0u64;
    let mut last_frame_epoch = 0u64;
    let mut last_notified_epoch = 0u64;
    let mut was_healthy = true;
    let mut stream_seq = 0u64;
    let mut last_ev_id = state.events.latest_id();
    let mut dropped_frames = 0u64;
    let mut min_interval = Duration::from_micros((1_000_000 / fps) as u64);
    let mut last_ping = Instant::now();
    let mut last_unhealthy_emit: Option<Instant> = None;
    let mut inbound_window_start = Instant::now();
    let mut inbound_count = 0u32;

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if state.tokens.is_revoked() || state.tokens.token_epoch() != auth_epoch {
            let reason = if state.tokens.is_revoked() {
                "session_revoked"
            } else {
                "session_epoch_changed"
            };
            let _ = socket
                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                    code: 1008,
                    reason: reason.into(),
                })))
                .await;
            break;
        }
        let t_loop = Instant::now();
        let notify_stream = state.stream_notify.notified();
        let notify_frame = state.frame_notify.notified();
        tokio::pin!(notify_stream);
        tokio::pin!(notify_frame);
        if send_frames {
            notify_stream.as_mut().enable();
        } else {
            notify_frame.as_mut().enable();
        }

        if last_ping.elapsed() >= Duration::from_secs(5) {
            last_ping = Instant::now();
            if tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Ping(vec![1])))
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
            {
                break;
            }
        }

        // Take a consistent synchronous snapshot under `privacy_transition_lock`; drop before any .await.
        let snapshot = {
            let _tx = state.privacy_transition_lock.lock();
            match privacy_stream_epoch(&state) {
                Ok(cur_epoch) => {
                    let slot_opt = state.ring.latest_for_epoch(cur_epoch);
                    let cached_opt = if send_frames {
                        let fc = state.frame_cache.read();
                        if delta_mode {
                            fc.delta_patch.clone()
                        } else {
                            fc.stream.clone()
                        }
                        .filter(|i| i.policy_epoch == cur_epoch)
                    } else {
                        None
                    };
                    Ok((cur_epoch, slot_opt, cached_opt))
                }
                Err(reason) => Err((
                    state.safety.policy_epoch(),
                    state.privacy_healthy.load(Ordering::Acquire),
                    reason,
                )),
            }
        };

        let mut emit_fail_closed: Option<(u64, bool, &'static str)> = None;

        match snapshot {
            Ok((cur_epoch, slot_opt, cached_opt)) => {
                last_unhealthy_emit = None;
                match slot_opt {
                    None => {
                        if last_notified_epoch != 0 && cur_epoch != last_notified_epoch {
                            last_notified_epoch = cur_epoch;
                            last_seq = 0;
                            stream_seq = stream_seq.wrapping_add(1);
                            let payload = json!({
                                "type": "telemetry",
                                "protocol_version": 2,
                                "stream_seq": stream_seq,
                                "policy_epoch": cur_epoch,
                                "privacy_healthy": true,
                                "frame_available": false,
                                "frame_missing_reason": "privacy_transition",
                                "stale": true,
                                "dropped_frames": dropped_frames,
                                "capture_healthy": state.capture_healthy.load(Ordering::Acquire),
                            });
                            if tokio::time::timeout(
                                WS_SEND_TIMEOUT,
                                socket.send(Message::Text(payload.to_string())),
                            )
                            .await
                            .map(|r| r.is_err())
                            .unwrap_or(true)
                            {
                                break;
                            }
                        }
                    }
                    Some((slot, metrics)) => {
                        let cached_ready_new = send_frames
                            && cached_opt
                                .as_ref()
                                .map(|img| {
                                    img.seq != last_frame_seq
                                        || img.policy_epoch != last_frame_epoch
                                })
                                .unwrap_or(false);
                        let should_emit = slot.seq != last_seq
                            || cur_epoch != last_notified_epoch
                            || cached_ready_new;

                        if should_emit {
                            if send_frames && last_seq > 0 && slot.seq > last_seq + 1 {
                                dropped_frames += slot.seq - last_seq - 1;
                            }
                            let will_send_binary = cached_ready_new;
                            let missing_reason = if !send_frames {
                                Some("frames_disabled")
                            } else if cached_opt.is_none() {
                                Some("encoder_pending")
                            } else if !will_send_binary {
                                Some("duplicate_seq")
                            } else {
                                None
                            };

                            let (frame_seq, frame_age_ms, enc_ms) = match &cached_opt {
                                Some(img) => (
                                    img.seq,
                                    state.ring.frame_age_ms(img.timestamp_us),
                                    img.encode_ms,
                                ),
                                None => (slot.seq, state.ring.frame_age_ms(slot.timestamp_us), 0.0),
                            };

                            // Re-verify privacy right before emitting Text.
                            if let Err(reason) = privacy_stream_epoch(&state).and_then(|ep| {
                                if ep == cur_epoch {
                                    Ok(ep)
                                } else {
                                    Err("privacy_transition")
                                }
                            }) {
                                emit_fail_closed = Some((
                                    state.safety.policy_epoch(),
                                    state.privacy_healthy.load(Ordering::Acquire),
                                    reason,
                                ));
                            } else {
                                last_seq = slot.seq;
                                last_notified_epoch = cur_epoch;
                                was_healthy = true;
                                stream_seq = stream_seq.wrapping_add(1);

                                let new_events = state.events.since(last_ev_id, 16);
                                if let Some(last) = new_events.last() {
                                    last_ev_id = last.id;
                                }

                                let payload = json!({
                                    "type": "telemetry",
                                    "protocol_version": 2,
                                    "stream_seq": stream_seq,
                                    "motion": metrics,
                                    "cursor": state.input.get_cursor_pos(),
                                    "events": new_events,
                                    "frame_seq": frame_seq,
                                    "latest_seq": slot.seq,
                                    "policy_epoch": cur_epoch,
                                    "privacy_healthy": true,
                                    "frame_available": will_send_binary,
                                    "frame_missing_reason": missing_reason,
                                    "frame_age_ms": frame_age_ms,
                                    "encode_ms": enc_ms,
                                    "stale": frame_age_ms > STALE_FRAME_MS,
                                    "dropped_frames": dropped_frames,
                                    "capture_healthy": state.capture_healthy.load(Ordering::Acquire),
                                });

                                let sent_text = tokio::time::timeout(
                                    WS_SEND_TIMEOUT,
                                    socket.send(Message::Text(payload.to_string())),
                                )
                                .await;
                                if sent_text.map(|r| r.is_err()).unwrap_or(true) {
                                    break;
                                }

                                if will_send_binary {
                                    if let Some(img) = cached_opt {
                                        if state.tokens.is_revoked() {
                                            let _ = socket
                                                .send(Message::Close(Some(
                                                    axum::extract::ws::CloseFrame {
                                                        code: 1008,
                                                        reason: "session_revoked".into(),
                                                    },
                                                )))
                                                .await;
                                            break;
                                        }
                                        // Re-verify policy_epoch, health, pause, and mask freshness
                                        // IMMEDIATELY before sending Binary JPEG pixels.
                                        if let Err(reason) =
                                            privacy_stream_epoch(&state).and_then(|ep| {
                                                if ep == cur_epoch && img.policy_epoch == cur_epoch
                                                {
                                                    Ok(ep)
                                                } else {
                                                    Err("privacy_transition")
                                                }
                                            })
                                        {
                                            emit_fail_closed = Some((
                                                state.safety.policy_epoch(),
                                                state.privacy_healthy.load(Ordering::Acquire),
                                                reason,
                                            ));
                                        } else {
                                            last_frame_seq = img.seq;
                                            last_frame_epoch = cur_epoch;
                                            let bin_bytes = (*img.bytes).clone();
                                            let sent_bin =
                                                checked_stream_send(&state, cur_epoch, || async {
                                                    tokio::time::timeout(
                                                        WS_SEND_TIMEOUT,
                                                        socket.send(Message::Binary(bin_bytes)),
                                                    )
                                                    .await
                                                    .map_err(|_| ())
                                                    .and_then(|r| r.map_err(|_| ()))
                                                })
                                                .await;
                                            if sent_bin == Err("privacy_transition") {
                                                emit_fail_closed = Some((
                                                    state.safety.policy_epoch(),
                                                    state.privacy_healthy.load(Ordering::Acquire),
                                                    "privacy_transition",
                                                ));
                                            } else if sent_bin.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err((ep, healthy, reason)) => {
                let should_emit = was_healthy
                    || last_unhealthy_emit
                        .map(|t| t.elapsed() >= Duration::from_millis(250))
                        .unwrap_or(true);
                if should_emit {
                    emit_fail_closed = Some((ep, healthy, reason));
                }
            }
        }

        if let Some((ep, healthy, reason)) = emit_fail_closed {
            was_healthy = false;
            last_unhealthy_emit = Some(Instant::now());
            stream_seq = stream_seq.wrapping_add(1);
            let payload = json!({
                "type": "telemetry",
                "protocol_version": 2,
                "stream_seq": stream_seq,
                "policy_epoch": ep,
                "privacy_healthy": healthy,
                "frame_available": false,
                "frame_missing_reason": reason,
                "stale": true,
                "dropped_frames": dropped_frames,
                "capture_healthy": state.capture_healthy.load(Ordering::Acquire),
            });
            let sent_text = tokio::time::timeout(
                WS_SEND_TIMEOUT,
                socket.send(Message::Text(payload.to_string())),
            )
            .await;
            if sent_text.map(|r| r.is_err()).unwrap_or(true) {
                break;
            }
        }

        let elapsed = t_loop.elapsed();
        let wait_dur = if elapsed < min_interval {
            min_interval - elapsed
        } else {
            Duration::from_millis(1)
        };
        tokio::select! {
            _ = &mut notify_stream, if send_frames => {}
            _ = &mut notify_frame, if !send_frames => {}
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(data))) => {
                        let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Pong(data))).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Binary(_))) => {
                        let err_msg = json!({
                            "type": "protocol_error",
                            "protocol_version": 2,
                            "code": "unsupported_binary_message",
                            "detail": "Binary inbound messages are not supported on /ws/live"
                        });
                        let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(err_msg.to_string()))).await;
                        let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                            code: 1003,
                            reason: "unsupported_binary".into(),
                        }))).await;
                        break;
                    }
                    Some(Ok(Message::Text(txt))) => {
                        if inbound_window_start.elapsed() >= Duration::from_secs(1) {
                            inbound_window_start = Instant::now();
                            inbound_count = 0;
                        }
                        inbound_count += 1;
                        if inbound_count > 20 || txt.len() > 4096 {
                            let err_msg = json!({
                                "type": "protocol_error",
                                "protocol_version": 2,
                                "code": "rate_limit_or_size_exceeded",
                                "detail": "Inbound message rate limit (20/s) or size limit (4096 bytes) exceeded"
                            });
                            let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(err_msg.to_string()))).await;
                            let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                code: 1008,
                                reason: "policy_violation".into(),
                            }))).await;
                            break;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                            let err_msg = json!({
                                "type": "protocol_error",
                                "protocol_version": 2,
                                "code": "malformed_json",
                                "detail": "Inbound /ws/live message must be valid JSON"
                            });
                            let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(err_msg.to_string()))).await;
                            let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                code: 1003,
                                reason: "malformed_json".into(),
                            }))).await;
                            break;
                        };
                        let mtype = val["type"].as_str().unwrap_or("");
                        match mtype {
                            "ping" => {
                                let pong = json!({
                                    "type": "pong",
                                    "protocol_version": 2,
                                    "id": val.get("id").cloned().unwrap_or(Value::Null),
                                    "server_time_ms": now_epoch_ms()
                                });
                                if tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(pong.to_string()))).await.map(|r| r.is_err()).unwrap_or(true) {
                                    break;
                                }
                            }
                            "set_fps" => {
                                let Some(new_fps) = val["fps"].as_u64().filter(|&f| (2..=60).contains(&f)) else {
                                    let err_msg = json!({
                                        "type": "protocol_error",
                                        "protocol_version": 2,
                                        "code": "invalid_parameter",
                                        "detail": "set_fps requires integer fps in 2..=60"
                                    });
                                    let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(err_msg.to_string()))).await;
                                    continue;
                                };
                                min_interval = Duration::from_micros(1_000_000 / new_fps);
                                let ack = json!({
                                    "type": "fps_updated",
                                    "protocol_version": 2,
                                    "fps": new_fps
                                });
                                if tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(ack.to_string()))).await.map(|r| r.is_err()).unwrap_or(true) {
                                    break;
                                }
                            }
                            "set_blocklist" | "set_allowlist" | "set_privacy_mode" | "pause" | "resume" | "act" | "reflex" | "safety" | "stop" | "approve" => {
                                state.audit.record(
                                    AuditCategory::Auth,
                                    "ws_live",
                                    "ws_live_control_rejected",
                                    format!("Rejected mutating inbound message type={mtype}"),
                                );
                                let err_msg = json!({
                                    "type": "protocol_error",
                                    "protocol_version": 2,
                                    "code": "unauthorized_control_message",
                                    "detail": format!("Control message '{mtype}' is forbidden on /ws/live")
                                });
                                let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(err_msg.to_string()))).await;
                                let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                    code: 1008,
                                    reason: "unauthorized_control".into(),
                                }))).await;
                                break;
                            }
                            _ => {
                                let err_msg = json!({
                                    "type": "protocol_error",
                                    "protocol_version": 2,
                                    "code": "unknown_message_type",
                                    "detail": format!("Unsupported /ws/live inbound message type '{mtype}'")
                                });
                                let _ = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(Message::Text(err_msg.to_string()))).await;
                                let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                    code: 1003,
                                    reason: "unknown_message_type".into(),
                                }))).await;
                                break;
                            }
                        }
                    }
                }
            }
            _ = tokio::time::sleep(wait_dur) => {}
        }
    }
}

pub async fn handle_http_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Json<machdive_core::mcp::JsonRpcResponse>, StatusCode> {
    let role = check_auth(&state, &headers, Role::Observer)?;
    Ok(Json(
        crate::daemon::mcp_dispatch::dispatch_mcp_request(&state, req, role).await,
    ))
}

pub async fn handle_interact(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut req): Json<machdive_core::voice::InteractRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Observer) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let idem_key =
        match extract_required_idempotency_key(req.idempotency_key.as_deref(), None, &headers) {
            Ok(k) => k,
            Err(resp) => return resp,
        };
    req.idempotency_key = Some(idem_key);
    let rkey = client_rate_key(&state, &headers, role, "/interact");
    if let Err(resp) = check_rate_limit(&state, &rkey, 10.0, 20.0) {
        return resp;
    }
    match interact_internal(&state, req, role).await {
        Ok(resp) => Json(resp).into_response(),
        Err((status, msg)) => (status, Json(json!({ "ok": false, "error": msg }))).into_response(),
    }
}

pub async fn handle_conversation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let since_id = q.since_id.unwrap_or(0);
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let turns = state.conversation.since(since_id, limit);
    Ok(Json(json!({
        "ok": true,
        "turns": turns,
        "voice_status": state.conversation.status(state.ws_voice_subscribers.load(Ordering::Relaxed))
    })))
}

pub async fn handle_voice_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<machdive_core::voice::VoiceStatus>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    Ok(Json(state.conversation.status(
        state.ws_voice_subscribers.load(Ordering::Relaxed),
    )))
}

#[derive(Deserialize)]
pub struct VoiceConfigReq {
    tts_enabled: Option<bool>,
    barge_in_enabled: Option<bool>,
    language: Option<String>,
    speech_rate: Option<f32>,
}

pub async fn handle_voice_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VoiceConfigReq>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Operator)?;
    let cfg = state.conversation.update_config(
        req.tts_enabled,
        req.barge_in_enabled,
        req.language,
        req.speech_rate,
    );
    Ok(Json(json!({ "ok": true, "config": cfg })))
}

#[derive(Deserialize)]
pub struct VoiceTurnReq {
    speaker: String,
    #[serde(default)]
    mode: machdive_core::voice::InteractionMode,
    text: String,
    #[serde(default)]
    intent: Option<String>,
    #[serde(default)]
    requires_approval: bool,
    #[serde(default)]
    approval_request_id: Option<String>,
    #[serde(default)]
    executed_steps: Option<usize>,
}

pub async fn handle_voice_turn(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VoiceTurnReq>,
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Operator) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Operator role required" })),
        )
            .into_response();
    }
    let clean = req.text.trim();
    if clean.is_empty() || clean.len() > 4096 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Turn text must be 1..=4096 bytes" })),
        )
            .into_response();
    }
    let turn = crate::daemon::voice::record_provider_turn(
        &state,
        &req.speaker,
        req.mode,
        clean,
        req.intent,
        req.requires_approval,
        req.approval_request_id,
        req.executed_steps,
    );
    Json(json!({ "ok": true, "turn": turn })).into_response()
}

#[derive(Deserialize)]
pub struct TxStatusQuery {
    tx_id: Option<String>,
    idempotency_key: Option<String>,
}

/// Queries explicit action/tool transaction lifecycle state by `tx_id` or `idempotency_key` (F-07, F-13, A-04).
pub async fn handle_tx_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TxStatusQuery>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Operator role required" })),
            )
                .into_response()
        }
    };
    let rkey = client_rate_key(&state, &headers, role, "/tx/status");
    if let Err(resp) = check_rate_limit(&state, &rkey, 30.0, 60.0) {
        return resp;
    }
    let found = if let Some(ref tid) = q.tx_id {
        let rec = state.idempotency.get_by_tx_id(tid.trim());
        if let Some(ref r) = rec {
            if role != Role::Admin && r.role_scope != role.as_str() {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Forbidden: transaction belongs to a different role scope" })),
                )
                    .into_response();
            }
        }
        rec
    } else if let Some(ref key) = q.idempotency_key {
        let k = key.trim();
        let own = state.idempotency.get_by_key(role.as_str(), k).or_else(|| {
            state
                .idempotency
                .get_by_key(role.as_str(), &format!("vtool:{k}"))
        });
        if own.is_some() || role != Role::Admin {
            own
        } else {
            state.idempotency.get_by_key("operator", k).or_else(|| {
                state
                    .idempotency
                    .get_by_key("operator", &format!("vtool:{k}"))
            })
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "ok": false, "error": "Supply tx_id or idempotency_key query parameter" }),
            ),
        )
            .into_response();
    };
    match found {
        Some(rec) => {
            let stale_epoch =
                rec.created_epoch > 0 && rec.created_epoch != state.tokens.token_epoch();
            Json(json!({
                "ok": true,
                "stale_epoch": stale_epoch,
                "transaction": rec,
                "audit_sink": state.audit.sink_status()
            }))
            .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Transaction not found" })),
        )
            .into_response(),
    }
}

/// Reports sanitized voice/audio/provider bridge health into unified daemon status (F-15).
pub async fn handle_voice_health(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Operator) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Operator role required" })),
        )
            .into_response();
    }
    let encoded = serde_json::to_string(&payload).unwrap_or_default();
    if encoded.len() > 16_384 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Bridge health payload exceeds 16 KB limit" })),
        )
            .into_response();
    }
    let payload_clone = payload.clone();
    state.conversation.set_bridge_health(payload);
    let _ = state.voice_tx.send(json!({
        "type": "bridge_health",
        "bridge_health": payload_clone
    }));
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub struct VoiceToolCallReq {
    name: String,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    call_id: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

pub async fn handle_voice_tool_call(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VoiceToolCallReq>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Observer) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Unauthorized or forbidden" })),
            )
                .into_response()
        }
    };
    let rkey = client_rate_key(&state, &headers, role, "/voice/tool-call");
    if let Err(resp) = check_rate_limit(&state, &rkey, 15.0, 30.0) {
        return resp;
    }
    let idem_key = match extract_required_idempotency_key(
        req.idempotency_key.as_deref(),
        req.call_id.as_deref(),
        &headers,
    ) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    match crate::daemon::voice::execute_voice_tool_call_with_id(
        &state,
        &req.name,
        req.arguments,
        role,
        Some(&idem_key),
    )
    .await
    {
        Ok(result) => {
            Json(json!({ "ok": true, "tool": req.name, "result": result })).into_response()
        }
        Err((code, msg)) => (code, Json(json!({ "ok": false, "error": msg }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct ProviderEphemeralReq {
    provider: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    voice: Option<String>,
}

fn validate_provider_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.len() > 256 {
        return Err("Provider base URL exceeds 256 byte limit".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace() || c.is_control() || !c.is_ascii() || matches!(c, '"' | '\'' | '\\')
    }) {
        return Err("Provider base URL contains forbidden characters".to_string());
    }
    let lc = trimmed.to_ascii_lowercase();
    if lc.starts_with("https://")
        || lc.starts_with("http://127.0.0.1:")
        || lc == "http://127.0.0.1"
        || lc.starts_with("http://localhost:")
        || lc == "http://localhost"
    {
        Ok(trimmed.to_string())
    } else {
        Err(
            "Provider base URL must use https:// (or loopback http://127.0.0.1 for local testing)"
                .to_string(),
        )
    }
}

fn validate_provider_ident(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!("{field} must be 1..=128 characters"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
    {
        return Err(format!(
            "{field} contains invalid characters (allowed: A-Z, a-z, 0-9, . _ : / -)"
        ));
    }
    Ok(trimmed.to_string())
}

fn escape_curl_config_value(val: &str) -> String {
    val.replace('\\', "\\\\").replace('"', "\\\"")
}

fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    text.replace(secret, "[REDACTED]")
}

fn mint_ephemeral_via_curl(
    url: &str,
    auth_header_name: &str,
    auth_header_value: &str,
    secret_to_scrub: &str,
    body_json: &str,
) -> Result<Value, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    if auth_header_name
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\'))
        || auth_header_value
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\'))
    {
        return Err("Invalid characters in provider authorization header".to_string());
    }

    // Pass URL, header (containing API key), and JSON body strictly over curl's stdin `--config -`
    // so permanent credentials and request payloads NEVER appear in process command-line arguments or URLs.
    let mut cfg = zeroize::Zeroizing::new(String::new());
    cfg.push_str(&format!("url = \"{}\"\n", escape_curl_config_value(url)));
    cfg.push_str("request = \"POST\"\n");
    cfg.push_str("header = \"Content-Type: application/json\"\n");
    cfg.push_str(&format!(
        "header = \"{auth_header_name}: {auth_header_value}\"\n"
    ));
    cfg.push_str(&format!(
        "data-raw = \"{}\"\n",
        escape_curl_config_value(body_json)
    ));

    let mut cmd = Command::new("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--max-time",
        "15",
        "--config",
        "-",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to invoke curl for ephemeral token exchange: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|e| format!("Failed to write curl config over stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl wait failed: {e}"))?;
    let stdout = scrub_secret(&String::from_utf8_lossy(&out.stdout), secret_to_scrub);
    let stderr = scrub_secret(&String::from_utf8_lossy(&out.stderr), secret_to_scrub);
    if !out.status.success() {
        return Err(format!(
            "Provider ephemeral token request failed: {}",
            if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            }
        ));
    }
    serde_json::from_str::<Value>(&stdout)
        .map_err(|e| format!("Invalid JSON returned by provider token endpoint: {e}"))
}

/// Mints a short-lived ephemeral browser credential for OpenAI Realtime GA (WebRTC)
/// or Gemini Live (WebSocket). Permanent API keys stay strictly inside daemon env and
/// are NEVER returned to browser JavaScript, URLs, logs, or `session.json`.
pub async fn handle_voice_provider_ephemeral(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ProviderEphemeralReq>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => {
            return (
                s,
                Json(json!({ "ok": false, "error": "Operator role required" })),
            )
                .into_response()
        }
    };
    let rkey = client_rate_key(&state, &headers, role, "/voice/provider/ephemeral");
    if let Err(resp) = check_rate_limit(&state, &rkey, 0.5, 3.0) {
        return resp;
    }

    let provider = req.provider.trim().to_ascii_lowercase();
    match provider.as_str() {
        "openai" => {
            let api_key = match std::env::var("OPENAI_API_KEY") {
                Ok(v) if !v.trim().is_empty() => zeroize::Zeroizing::new(v.trim().to_string()),
                _ => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({ "ok": false, "error": "OPENAI_API_KEY is not configured in daemon environment" })),
                    )
                        .into_response();
                }
            };
            let base_raw = std::env::var("MACHDIVE_OPENAI_API_BASE")
                .unwrap_or_else(|_| "https://api.openai.com".to_string());
            let base = match validate_provider_base_url(&base_raw) {
                Ok(b) => b,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e })))
                        .into_response()
                }
            };
            let model_raw = req
                .model
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gpt-realtime".to_string());
            let model = match validate_provider_ident(&model_raw, "model") {
                Ok(m) => m,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e })))
                        .into_response()
                }
            };
            let voice_raw = req
                .voice
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "alloy".to_string());
            let voice = match validate_provider_ident(&voice_raw, "voice") {
                Ok(v) => v,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e })))
                        .into_response()
                }
            };
            let url = format!("{base}/v1/realtime/client_secrets");
            let body = json!({
                "session": {
                    "type": "realtime",
                    "model": model,
                    "audio": {
                        "output": { "voice": voice }
                    }
                }
            })
            .to_string();
            let auth_hdr = zeroize::Zeroizing::new(format!("Bearer {}", *api_key));
            let res = tokio::task::spawn_blocking(move || {
                mint_ephemeral_via_curl(&url, "Authorization", &auth_hdr, &api_key, &body)
            })
            .await;
            match res {
                Ok(Ok(val)) => {
                    let client_secret = val
                        .get("value")
                        .and_then(|v| v.as_str())
                        .or_else(|| val.get("client_secret").and_then(|c| c.get("value")).and_then(|v| v.as_str()))
                        .unwrap_or("");
                    if client_secret.is_empty() {
                        return (
                            StatusCode::BAD_GATEWAY,
                            Json(json!({ "ok": false, "error": "OpenAI response did not include an ephemeral client secret value" })),
                        )
                            .into_response();
                    }
                    state.audit.record(
                        AuditCategory::Voice,
                        role.as_str(),
                        "ephemeral_minted:openai",
                        format!("model={model}"),
                    );
                    Json(json!({
                        "ok": true,
                        "provider": "openai",
                        "transport": "webrtc",
                        "model": model,
                        "ephemeral_token": client_secret,
                        "calls_url": format!("{base}/v1/realtime/calls"),
                        "ws_url": format!("wss://api.openai.com/v1/realtime?model={model}")
                    }))
                    .into_response()
                }
                Ok(Err(e)) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": e })),
                )
                    .into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": format!("Token task error: {e}") })),
                )
                    .into_response(),
            }
        }
        "gemini" => {
            let api_key = match std::env::var("GEMINI_API_KEY") {
                Ok(v) if !v.trim().is_empty() => zeroize::Zeroizing::new(v.trim().to_string()),
                _ => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({ "ok": false, "error": "GEMINI_API_KEY is not configured in daemon environment" })),
                    )
                        .into_response();
                }
            };
            let base_raw = std::env::var("MACHDIVE_GEMINI_API_BASE")
                .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string());
            let base = match validate_provider_base_url(&base_raw) {
                Ok(b) => b,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e })))
                        .into_response()
                }
            };
            let model_raw = req
                .model
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "models/gemini-live-1".to_string());
            let model = match validate_provider_ident(&model_raw, "model") {
                Ok(m) => m,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e })))
                        .into_response()
                }
            };
            let url = format!("{base}/v1alpha/auth_tokens");
            let body = json!({ "uses": 1 }).to_string();
            let key_hdr = zeroize::Zeroizing::new((*api_key).clone());
            let res = tokio::task::spawn_blocking(move || {
                mint_ephemeral_via_curl(&url, "x-goog-api-key", &key_hdr, &api_key, &body)
            })
            .await;
            match res {
                Ok(Ok(val)) => {
                    let token = val
                        .get("name")
                        .and_then(|v| v.as_str())
                        .or_else(|| val.get("token").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    if token.is_empty() {
                        return (
                            StatusCode::BAD_GATEWAY,
                            Json(json!({ "ok": false, "error": "Gemini response did not include an ephemeral auth token" })),
                        )
                            .into_response();
                    }
                    state.audit.record(
                        AuditCategory::Voice,
                        role.as_str(),
                        "ephemeral_minted:gemini",
                        format!("model={model}"),
                    );
                    Json(json!({
                        "ok": true,
                        "provider": "gemini",
                        "transport": "websocket",
                        "model": model,
                        "ephemeral_token": token,
                        "ws_url": "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1alpha.GenerativeService.BidiGenerateContentConstrained"
                    }))
                    .into_response()
                }
                Ok(Err(e)) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": e })),
                )
                    .into_response(),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": format!("Token task error: {e}") })),
                )
                    .into_response(),
            }
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("Unsupported voice provider '{other}': expected 'openai' or 'gemini'") })),
        )
            .into_response(),
    }
}

pub async fn handle_ws_voice(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    let role = check_stream_auth(&state, &headers, q.ticket.as_deref(), Role::Observer)?;
    let auth_epoch = state.tokens.token_epoch();
    Ok(ws.on_upgrade(move |socket| ws_voice_loop(socket, state, role, auth_epoch)))
}

async fn ws_voice_loop(mut socket: WebSocket, state: Arc<AppState>, role: Role, auth_epoch: u64) {
    state.ws_voice_subscribers.fetch_add(1, Ordering::AcqRel);
    let _sub_guard = SubGuard {
        counter: state.ws_voice_subscribers.clone(),
    };
    let mut rx = state.voice_tx.subscribe();

    let hello = json!({
        "type": "voice_hello",
        "role": role.as_str(),
        "status": state.conversation.status(state.ws_voice_subscribers.load(Ordering::Relaxed)),
        "recent_turns": state.conversation.since(0, 20)
    });
    if socket.send(Message::Text(hello.to_string())).await.is_err() {
        return;
    }

    let mut inbound_window_start = Instant::now();
    let mut inbound_count = 0u32;

    loop {
        if state.shutdown.load(Ordering::Relaxed)
            || state.tokens.is_revoked()
            || state.tokens.token_epoch() != auth_epoch
        {
            if state.tokens.is_revoked() || state.tokens.token_epoch() != auth_epoch {
                let _ = socket
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: 1008,
                        reason: "session_epoch_changed".into(),
                    })))
                    .await;
            }
            break;
        }
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(payload) => {
                        if state.tokens.is_revoked() || state.tokens.token_epoch() != auth_epoch {
                            let _ = socket
                                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                    code: 1008,
                                    reason: "session_epoch_changed".into(),
                                })))
                                .await;
                            break;
                        }
                        if tokio::time::timeout(
                            WS_SEND_TIMEOUT,
                            socket.send(Message::Text(payload.to_string()))
                        ).await.map(|r| r.is_err()).unwrap_or(true) {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Binary(_))) => {
                        let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                            code: 1003,
                            reason: "unsupported_binary".into(),
                        }))).await;
                        break;
                    }
                    Some(Ok(Message::Text(txt))) => {
                        if inbound_window_start.elapsed() >= Duration::from_secs(1) {
                            inbound_window_start = Instant::now();
                            inbound_count = 0;
                        }
                        inbound_count = inbound_count.saturating_add(1);
                        if inbound_count > 20 || txt.len() > 8192 {
                            let _ = socket.send(Message::Text(json!({
                                "type": "voice_error",
                                "status": 429,
                                "error": "Inbound /ws/voice rate limit (20/s) or size limit (8192 bytes) exceeded"
                            }).to_string())).await;
                            let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                code: 1008,
                                reason: "policy_violation".into(),
                            }))).await;
                            break;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(&txt) else { continue };
                        match val["type"].as_str().unwrap_or("") {
                            "interrupt" => {
                                if !role.satisfies(Role::Operator) {
                                    let _ = socket.send(Message::Text(json!({
                                        "type": "voice_error",
                                        "status": 403,
                                        "error": "Operator role required for interrupt"
                                    }).to_string())).await;
                                    continue;
                                }
                                let count = state.conversation.record_barge_in();
                                let _ = state.voice_tx.send(json!({
                                    "type": "barge_in",
                                    "count": count,
                                    "reason": "user_interrupt"
                                }));
                            }
                            "state" => {
                                if !role.satisfies(Role::Operator) {
                                    let _ = socket.send(Message::Text(json!({
                                        "type": "voice_error",
                                        "status": 403,
                                        "error": "Operator role required to update voice state"
                                    }).to_string())).await;
                                    continue;
                                }
                                let st = match val["state"].as_str().unwrap_or("idle") {
                                    "listening" => machdive_core::voice::VoiceSessionState::Listening,
                                    "thinking" => machdive_core::voice::VoiceSessionState::Thinking,
                                    "speaking" => machdive_core::voice::VoiceSessionState::Speaking,
                                    "paused" => machdive_core::voice::VoiceSessionState::Paused,
                                    _ => machdive_core::voice::VoiceSessionState::Idle,
                                };
                                state.conversation.set_state(st);
                                let _ = state.voice_tx.send(json!({
                                    "type": "voice_state",
                                    "state": val["state"].as_str().unwrap_or("idle")
                                }));
                            }
                            "utterance" => {
                                let text = val["text"].as_str().unwrap_or("").to_string();
                                let mode = if val["mode"].as_str() == Some("voice") {
                                    machdive_core::voice::InteractionMode::Voice
                                } else {
                                    machdive_core::voice::InteractionMode::Typed
                                };
                                let execute = val["execute"].as_bool().unwrap_or(true);
                                let observe_context = val["observe_context"].as_bool().unwrap_or(true);
                                let approval_token = val["approval_token"].as_str().map(ToOwned::to_owned);
                                let idempotency_key = val["idempotency_key"].as_str().map(ToOwned::to_owned);
                                let req = machdive_core::voice::InteractRequest {
                                    text,
                                    mode,
                                    execute,
                                    observe_context,
                                    approval_token,
                                    idempotency_key,
                                };
                                if let Err((code, err)) = interact_internal(&state, req, role).await {
                                    let _ = socket.send(Message::Text(json!({
                                        "type": "voice_error",
                                        "status": code.as_u16(),
                                        "error": err
                                    }).to_string())).await;
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod session_atomicity_tests {
    use super::*;
    use crate::daemon::session::SessionFaultMode;
    use axum::http::{header::AUTHORIZATION, HeaderValue};
    use machdive_core::audit::AuditFaultMode;

    #[tokio::test]
    async fn handler_session_refresh_and_rotate_maintain_disk_memory_consistency_under_faults() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_sess_handler_atom_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let audit_path = dir.join("strict_wal.jsonl");
        let sess_path = dir.join("session.json");

        let mut st = crate::daemon::actions::tests::test_state_for_privacy(Arc::new(
            crate::platform::create_a11y_backend(),
        ));
        st.audit = Arc::new(machdive_core::audit::AuditLog::new_strict(64, audit_path).unwrap());
        st.strict_audit = true;
        st.session_path = sess_path.clone();
        st.tokens = Arc::new(machdive_core::security::SessionTokenStore::new(
            "sid_atom".into(),
            "obs_init".into(),
            "op_init".into(),
            "adm_init".into(),
            "ref_init".into(),
            3600,
            7200,
        ));
        let init_sess = SessionInfo {
            pid: std::process::id(),
            daemon_pid: std::process::id(),
            daemon_start_time: crate::daemon::session::current_process_start_time(),
            daemon_exe: crate::daemon::session::current_daemon_exe(),
            port: 17499,
            session_id: "sid_atom".into(),
            token: "op_init".into(),
            tokens: SessionTokens {
                observer: "obs_init".into(),
                operator: "op_init".into(),
            },
            refresh_token: "ref_init".into(),
            started_at: format_utc_rfc3339(now_epoch_secs()),
            expires_at: format_utc_rfc3339(now_epoch_secs() + 3600),
            max_session_expires_at: format_utc_rfc3339(now_epoch_secs() + 7200),
            ttl_seconds: 3600,
            privacy_mode: "blocklist".into(),
            backend: "mock".into(),
            ipc_path: None,
        };
        write_session_file_secure_to(&sess_path, &init_sess).unwrap();
        let state = Arc::new(st);

        let all_faults = [
            SessionFaultMode::FailCreateTmp,
            SessionFaultMode::FailAcl,
            SessionFaultMode::FailWrite,
            SessionFaultMode::FailSync,
            SessionFaultMode::FailRename,
            SessionFaultMode::FailDiskFull,
            SessionFaultMode::FailPostRenameAcl,
        ];

        for fault in all_faults {
            state.audit.set_fault_mode(AuditFaultMode::None);
            *state.session_fault_mode.write() = fault;
            let resp = handle_session_refresh(
                State(state.clone()),
                HeaderMap::new(),
                Json(RefreshReq {
                    refresh_token: "ref_init".into(),
                }),
            )
            .await;
            assert!(
                !resp.status().is_success(),
                "expected failure for refresh fault {fault:?}"
            );
            let on_disk = read_session_file_from(&sess_path).expect("session.json must exist");
            assert_eq!(on_disk.tokens.operator, "op_init", "fault={fault:?}");
            assert_eq!(on_disk.tokens.observer, "obs_init", "fault={fault:?}");
            assert_eq!(on_disk.refresh_token, "ref_init", "fault={fault:?}");
            assert!(state
                .tokens
                .authenticate_bearer(Some("Bearer op_init"), Role::Operator)
                .is_ok());
        }

        // Rotate under all disk faults keeps admin + disk tokens unchanged.
        let mut adm_hdr = HeaderMap::new();
        adm_hdr.insert(AUTHORIZATION, HeaderValue::from_static("Bearer adm_init"));
        for fault in all_faults {
            state.audit.set_fault_mode(AuditFaultMode::None);
            *state.session_fault_mode.write() = fault;
            let resp = handle_session_rotate(
                State(state.clone()),
                adm_hdr.clone(),
                axum::body::Bytes::new(),
            )
            .await;
            assert!(
                !resp.status().is_success(),
                "expected failure for rotate fault {fault:?}"
            );
            let on_disk = read_session_file_from(&sess_path).expect("session.json must exist");
            assert_eq!(on_disk.tokens.operator, "op_init", "rotate fault={fault:?}");
            assert!(state
                .tokens
                .authenticate_bearer(Some("Bearer adm_init"), Role::Admin)
                .is_ok());
        }

        // Post-rename WAL finalize failure rolls back BOTH memory and disk.
        let mut st_fin = crate::daemon::actions::tests::test_state_for_privacy(Arc::new(
            crate::platform::create_a11y_backend(),
        ));
        let fin_dir = dir.join("fin_sub");
        let fin_audit_path = fin_dir.join("strict_wal.jsonl");
        let fin_sess_path = dir.join("session_fin.json");
        st_fin.audit =
            Arc::new(machdive_core::audit::AuditLog::new_strict(64, fin_audit_path).unwrap());
        st_fin.strict_audit = true;
        st_fin.session_path = fin_sess_path.clone();
        st_fin.tokens = Arc::new(machdive_core::security::SessionTokenStore::new(
            "sid_fin".into(),
            "obs_init".into(),
            "op_init".into(),
            "adm_init".into(),
            "ref_init".into(),
            3600,
            7200,
        ));
        write_session_file_secure_to(&fin_sess_path, &init_sess).unwrap();
        let state_fin = Arc::new(st_fin);
        *state_fin.session_fault_mode.write() = SessionFaultMode::None;
        state_fin
            .audit
            .set_fault_mode(AuditFaultMode::FailFinalizeSync);
        let resp = handle_session_refresh(
            State(state_fin.clone()),
            HeaderMap::new(),
            Json(RefreshReq {
                refresh_token: "ref_init".into(),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let on_disk = read_session_file_from(&fin_sess_path).expect("session_fin.json must exist");
        assert_eq!(on_disk.tokens.operator, "op_init");
        assert_eq!(on_disk.refresh_token, "ref_init");
        assert!(state_fin
            .tokens
            .authenticate_bearer(Some("Bearer op_init"), Role::Operator)
            .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h2_rotate_commit_revoke_finalize_fail_keeps_session_revoked() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_h2_interleave_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let audit_path = dir.join("strict_wal.jsonl");
        let sess_path = dir.join("session.json");
        let mut st = crate::daemon::actions::tests::test_state_for_privacy(Arc::new(
            crate::platform::create_a11y_backend(),
        ));
        st.audit = Arc::new(machdive_core::audit::AuditLog::new_strict(64, audit_path).unwrap());
        st.strict_audit = true;
        st.session_path = sess_path.clone();
        st.tokens = Arc::new(machdive_core::security::SessionTokenStore::new(
            "sid_h2_int".into(),
            "obs_init".into(),
            "op_init".into(),
            "adm_init".into(),
            "ref_init".into(),
            3600,
            7200,
        ));
        let init_sess = SessionInfo {
            pid: std::process::id(),
            daemon_pid: std::process::id(),
            daemon_start_time: crate::daemon::session::current_process_start_time(),
            daemon_exe: crate::daemon::session::current_daemon_exe(),
            port: 17499,
            session_id: "sid_h2_int".into(),
            token: "op_init".into(),
            tokens: SessionTokens {
                observer: "obs_init".into(),
                operator: "op_init".into(),
            },
            refresh_token: "ref_init".into(),
            started_at: format_utc_rfc3339(now_epoch_secs()),
            expires_at: format_utc_rfc3339(now_epoch_secs() + 3600),
            max_session_expires_at: format_utc_rfc3339(now_epoch_secs() + 7200),
            ttl_seconds: 3600,
            privacy_mode: "blocklist".into(),
            backend: "mock".into(),
            ipc_path: None,
        };
        write_session_file_secure_to(&sess_path, &init_sess).unwrap();
        let state = Arc::new(st);

        // Deterministic hook right after rotate commit, BEFORE audit finalize:
        // revoke the session and force audit finalize to fail!
        let st_hook = state.clone();
        let sp_hook = sess_path.clone();
        *state.rotate_post_commit_hook.write() = Some(Arc::new(move || {
            st_hook.tokens.revoke_all();
            let _ = std::fs::remove_file(&sp_hook);
            st_hook
                .audit
                .set_fault_mode(AuditFaultMode::FailFinalizeSync);
        }));

        let mut adm_hdr = HeaderMap::new();
        adm_hdr.insert(AUTHORIZATION, HeaderValue::from_static("Bearer adm_init"));
        let resp = handle_session_rotate(
            State(state.clone()),
            adm_hdr.clone(),
            axum::body::Bytes::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            state.tokens.is_revoked(),
            "session MUST stay revoked after skipped rollback"
        );
        assert!(
            !sess_path.exists(),
            "skipped rollback MUST NOT restore session.json over a revoked session"
        );
        assert!(state
            .audit
            .since(0, 50)
            .iter()
            .any(|e| e.outcome == "rollback_skipped_epoch_moved"));
        assert!(state
            .tokens
            .authenticate_bearer(Some("Bearer adm_init"), Role::Admin)
            .is_err());

        // Subsequent refresh cannot revive a revoked session.
        let ref_resp = handle_session_refresh(
            State(state.clone()),
            HeaderMap::new(),
            Json(RefreshReq {
                refresh_token: "ref_init".into(),
            }),
        )
        .await;
        assert_eq!(ref_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(state.tokens.is_revoked());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h2_concurrent_rotates_and_queued_rotate_vs_revoke() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_h2_conc_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let sess_path = dir.join("session.json");
        let mut st = crate::daemon::actions::tests::test_state_for_privacy(Arc::new(
            crate::platform::create_a11y_backend(),
        ));
        st.strict_audit = false;
        st.session_path = sess_path.clone();
        st.tokens = Arc::new(machdive_core::security::SessionTokenStore::new(
            "sid_h2_c".into(),
            "obs_1".into(),
            "op_1".into(),
            "adm_1".into(),
            "ref_1".into(),
            3600,
            7200,
        ));
        let state = Arc::new(st);
        let mut adm_hdr = HeaderMap::new();
        adm_hdr.insert(AUTHORIZATION, HeaderValue::from_static("Bearer adm_1"));

        // 1. Two concurrent rotates synchronized on a Barrier -> at most one succeeds!
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let s1 = state.clone();
        let h1 = adm_hdr.clone();
        let b1 = barrier.clone();
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            handle_session_rotate(State(s1), h1, axum::body::Bytes::new())
                .await
                .status()
        });
        let s2 = state.clone();
        let h2 = adm_hdr.clone();
        let b2 = barrier.clone();
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            handle_session_rotate(State(s2), h2, axum::body::Bytes::new())
                .await
                .status()
        });
        let r1 = t1.await.unwrap();
        let r2 = t2.await.unwrap();
        let ok_count = [r1, r2].iter().filter(|s| s.is_success()).count();
        assert_eq!(
            ok_count, 1,
            "expected strictly 1 rotate winner, got {r1:?} and {r2:?}"
        );
        assert!(
            [r1, r2].contains(&StatusCode::UNAUTHORIZED),
            "expected losing rotate to return 401"
        );

        // 2. Queued rotate behind held session_transition_mutex during revoke -> fails 401 & mints nothing!
        let mut st2 = crate::daemon::actions::tests::test_state_for_privacy(Arc::new(
            crate::platform::create_a11y_backend(),
        ));
        st2.strict_audit = false;
        st2.session_path = dir.join("session2.json");
        st2.tokens = Arc::new(machdive_core::security::SessionTokenStore::new(
            "sid_h2_q".into(),
            "obs_q".into(),
            "op_q".into(),
            "adm_q".into(),
            "ref_q".into(),
            3600,
            7200,
        ));
        let state2 = Arc::new(st2);
        let guard = state2.session_transition_mutex.lock().await;
        let sq = state2.clone();
        let mut hq = HeaderMap::new();
        hq.insert(AUTHORIZATION, HeaderValue::from_static("Bearer adm_q"));
        let rot_task = tokio::spawn(async move {
            handle_session_rotate(State(sq), hq, axum::body::Bytes::new())
                .await
                .status()
        });
        tokio::task::yield_now().await;
        // Revoke executes before queued rotate can acquire the lock.
        state2.tokens.revoke_all();
        drop(guard);
        let rot_status = rot_task.await.unwrap();
        assert_eq!(rot_status, StatusCode::UNAUTHORIZED);
        assert!(state2.tokens.is_revoked());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn item6_single_approval_registration_site_source_guard() {
        fn walk_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        walk_rs(&p, out);
                    } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                        out.push(p);
                    }
                }
            }
        }
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk_rs(&src_dir, &mut files);
        assert!(!files.is_empty());

        let mut hud_bound_sites = Vec::new();
        let mut legacy_sites = Vec::new();
        for f in files {
            let content = std::fs::read_to_string(&f).unwrap();
            let rel = f
                .strip_prefix(&src_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let prod_end = [
                "\n#[cfg(test)]\nmod ",
                "\n#[cfg(test)]\r\nmod ",
                "\n#[cfg(test)]\npub(crate) mod ",
                "\n#[cfg(test)]\r\npub(crate) mod ",
            ]
            .iter()
            .filter_map(|pat| content.find(pat))
            .min()
            .unwrap_or(content.len());
            let prod_part = &content[..prod_end];
            for (i, line) in prod_part.lines().enumerate() {
                let ln = line.trim();
                if ln.starts_with("//") {
                    continue;
                }
                if ln.contains(".approvals.request(")
                    || ln.contains(".approvals.request_with_epoch(")
                {
                    legacy_sites.push(format!("{rel}:{}: {ln}", i + 1));
                }
                if ln.contains(".approvals.register_hud_bound_request(") {
                    hud_bound_sites.push(format!("{rel}:{}", i + 1));
                }
            }
        }
        assert!(
            legacy_sites.is_empty(),
            "Direct legacy approval creation sites found: {legacy_sites:?}"
        );
        assert_eq!(
            hud_bound_sites.len(),
            1,
            "register_hud_bound_request must have exactly 1 engine call site (handlers.rs::register_approval_request), found: {hud_bound_sites:?}"
        );
        assert!(
            hud_bound_sites[0].starts_with("daemon/handlers.rs:"),
            "sole site must be daemon/handlers.rs, got {}",
            hud_bound_sites[0]
        );
    }

    #[tokio::test]
    async fn item11a_privacy_stream_bounds_post_epoch_change_chunks() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let state = Arc::new(crate::daemon::actions::tests::test_state_for_privacy(
            Arc::new(crate::platform::create_a11y_backend()),
        ));
        state.privacy_healthy.store(true, Ordering::Release);
        state.capture_healthy.store(true, Ordering::Release);
        let initial_epoch = state.safety.policy_epoch();
        state
            .privacy_publishing_paused
            .store(false, Ordering::Release);
        state
            .privacy_mask_updated_ms
            .store(crate::daemon::session::now_epoch_ms(), Ordering::Release);
        let delivered = Arc::new(AtomicUsize::new(0));
        let delivered_clone = delivered.clone();
        let sent_after_change = Arc::new(AtomicUsize::new(0));
        let sent_after_clone = sent_after_change.clone();
        let changed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let changed_clone = changed.clone();

        // Simulate chunk 1 in flight when policy_epoch bumps.
        let res1 = checked_stream_send(&state, initial_epoch, || async {
            // Policy tightens while chunk 1 is inside the send call.
            state.safety.bump_policy_epoch();
            changed_clone.store(true, Ordering::Release);
            delivered_clone.fetch_add(1, Ordering::SeqCst);
            Ok::<(), ()>(())
        })
        .await;
        assert!(res1.is_ok());
        // Attempt chunk 2 immediately after policy change -> MUST be rejected before calling sink.
        let res2 = checked_stream_send(&state, initial_epoch, || async {
            if changed.load(Ordering::Acquire) {
                sent_after_clone.fetch_add(1, Ordering::SeqCst);
            }
            delivered.fetch_add(1, Ordering::SeqCst);
            Ok::<(), ()>(())
        })
        .await;
        assert!(
            res2.is_err(),
            "chunk after policy_epoch change must be dropped before reaching sink"
        );
        assert_eq!(sent_after_change.load(Ordering::SeqCst), 0);
        assert!(
            sent_after_change.load(Ordering::SeqCst) <= crate::daemon::MAX_QUEUED_STREAM_CHUNKS
        );
    }
}
