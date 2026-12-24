use crate::daemon::actions::{
    act_internal, act_requires_capture, preview_action_steps, summarize_approval_steps,
    ActValidationError,
};
use crate::daemon::pipeline::get_cached_windows;
use crate::daemon::reflex::reflex_internal;
use crate::daemon::session::{
    format_utc_rfc3339, new_random_token, now_epoch_ms, now_epoch_secs, write_session_file_secure,
    SessionInfo, SessionTokens,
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
use machdive_core::compositor::render_observation;
use machdive_core::mcp::JsonRpcRequest;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, ClipRequest, DaemonStatus, ImageFormat, ObserveMode,
    ObserveRequest, ObserveResponse, Rect, ReflexRequest, WatchEvent, WatchRequest, WatchResponse,
};
use machdive_core::security::{
    steps_fingerprint, validate_clip_path, validate_host_header, validate_origin_header,
    verify_canonical_clip_target, AuthError, Role,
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

fn client_rate_key(headers: &HeaderMap, role: Role, route: &str) -> String {
    let tag: String = headers
        .get("x-machdive-client")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .take(32)
                .collect()
        })
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| "default".to_string());
    format!("{}:{tag}:{route}", role.as_str())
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

/// Renews `observer`, `operator`, and `refresh_token` using the current `refresh_token`.
/// Works even after idle TTL expiry; NEVER reveals or changes `admin_token`.
/// Enforces durable write-ahead `--strict-audit` transactions when enabled.
pub async fn handle_session_refresh(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RefreshReq>,
) -> Response {
    let rkey = client_rate_key(&headers, Role::Observer, "/session/refresh");
    if let Err(resp) = check_rate_limit(&state, &rkey, 2.0, 6.0) {
        return resp;
    }
    // Read-only verification first so invalid tokens return 401 without creating WAL entries.
    if let Err(e) = state.tokens.verify_refresh_token(&req.refresh_token) {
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

    let _tx_guard = state.strict_tx_mutex.lock().await;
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

    let obs = new_random_token();
    let op = new_random_token();
    let new_ref = new_random_token();
    let rem = match state.tokens.refresh_non_admin(
        &req.refresh_token,
        obs.clone(),
        op.clone(),
        new_ref.clone(),
    ) {
        Ok(r) => r,
        Err(e) => {
            let _ = finalize_strict_tx_http(&state, receipt, false, "refresh token rejected");
            return (
                map_auth_err(e),
                Json(json!({ "ok": false, "error": "Invalid or expired refresh_token" })),
            )
                .into_response();
        }
    };

    let now_s = now_epoch_secs();
    let expires_at = format_utc_rfc3339(now_s.saturating_add(rem));
    let max_exp =
        format_utc_rfc3339(now_s.saturating_add(state.tokens.max_session_expires_in_secs()));
    let session = SessionInfo {
        pid: std::process::id(),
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
    };
    if write_session_file_secure(&session).is_err() {
        let _ = finalize_strict_tx_http(&state, receipt, false, "session.json write failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "Failed to update session.json" })),
        )
            .into_response();
    }
    if let Err(resp) = finalize_strict_tx_http(
        &state,
        receipt,
        true,
        &format!("renewed expires_in_secs={rem}"),
    ) {
        return resp;
    }
    if !state.strict_audit {
        state.audit.record(
            AuditCategory::Session,
            "refresh",
            "renewed",
            format!("expires_in_secs={rem}"),
        );
    }
    Json(json!({
        "ok": true,
        "refreshed": true,
        "expires_at": session.expires_at,
        "expires_in_secs": rem,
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
    if let Err(s) = check_auth(&state, &headers, Role::Admin) {
        return (
            s,
            Json(json!({ "ok": false, "error": "Admin role required" })),
        )
            .into_response();
    }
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
    state
        .tokens
        .rotate(obs.clone(), op.clone(), adm.clone(), new_ref.clone(), ttl);

    let now_s = now_epoch_secs();
    let expires_at = format_utc_rfc3339(now_s.saturating_add(ttl));
    let max_exp =
        format_utc_rfc3339(now_s.saturating_add(state.tokens.max_session_expires_in_secs()));
    let session = SessionInfo {
        pid: std::process::id(),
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
    };
    if write_session_file_secure(&session).is_err() {
        let _ = finalize_strict_tx_http(&state, receipt, false, "session.json write failed");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "Failed to update session.json" })),
        )
            .into_response();
    }
    if let Err(resp) = finalize_strict_tx_http(
        &state,
        receipt,
        true,
        "All tokens rotated (admin token kept off disk)",
    ) {
        return resp;
    }
    if !state.strict_audit {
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

pub async fn handle_session_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Admin)?;
    state.tokens.revoke_all();
    let _ = std::fs::remove_file(&state.session_path);
    state.audit.record(
        AuditCategory::Session,
        "admin",
        "revoked",
        "All tokens revoked",
    );
    Ok(Json(json!({ "ok": true, "revoked": true })))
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
        hud_enabled: state.hud.is_enabled(),
        safety: state
            .safety
            .state_with_approvals(state.approvals.pending_count()),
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
pub struct ApprovalRequestBody {
    steps: Vec<ActionStep>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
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
    let rkey = client_rate_key(&headers, role, "/approval/request");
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
    let steps_hash = steps_fingerprint(&req.steps);
    let steps_preview = preview_action_steps(&req.steps);
    let summary = summarize_approval_steps(&steps_preview);
    let req_id = uuid::Uuid::new_v4().simple().to_string();
    match state.approvals.request(
        req_id.clone(),
        steps_hash.clone(),
        summary,
        req.reason,
        steps_preview,
        req.ttl_secs.unwrap_or(60),
    ) {
        Ok(view) => {
            state.audit.record(
                AuditCategory::Approval,
                role.as_str(),
                "requested",
                format!(
                    "id={req_id} steps={} hash={}",
                    view.step_count,
                    &steps_hash[..12]
                ),
            );
            Json(json!({ "ok": true, "approval": view })).into_response()
        }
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
    let _tx_guard = if req.approve {
        Some(state.strict_tx_mutex.lock().await)
    } else {
        None
    };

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
    }

    let receipt = if req.approve {
        match begin_strict_tx_http(
            &state,
            AuditCategory::Approval,
            "admin",
            "approval_grant",
            &format!("id={}", req.request_id),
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
    match state.approvals.decide(&req.request_id, req.approve, tok) {
        Ok(view) => {
            if let Err(resp) = finalize_strict_tx_http(
                &state,
                receipt,
                true,
                &format!("approved id={}", req.request_id),
            ) {
                return resp;
            }
            if !req.approve || !state.strict_audit {
                state.audit.record(
                    AuditCategory::Approval,
                    "admin",
                    if req.approve { "approved" } else { "denied" },
                    format!("id={}", req.request_id),
                );
            }
            Json(json!({ "ok": true, "decision": view })).into_response()
        }
        Err(e) => {
            let _ = finalize_strict_tx_http(&state, receipt, false, &e);
            let status = if e.contains("truncated") {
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
    let rkey = client_rate_key(&headers, role, "/observe");
    if let Err(resp) = check_rate_limit(&state, &rkey, 120.0, 120.0) {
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
        Err(e) if e.contains("privacy mask") => (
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

    if req.mode != ObserveMode::TelemetryOnly && !state.privacy_healthy.load(Ordering::Acquire) {
        return Err("Frame suppressed: privacy mask enumeration failed closed".to_string());
    }

    let (latest, metrics) = state
        .ring
        .latest()
        .ok_or_else(|| "Ring buffer has no captured frames yet".to_string())?;

    let (_, raw_windows) = get_cached_windows(state);
    let redacted_windows = state.safety.redact_windows(&raw_windows);
    let active_window = redacted_windows.iter().find(|w| w.is_foreground).cloned();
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
        let fc = state.frame_cache.read();
        let cached = match req.mode {
            ObserveMode::Foveal => fc.foveal.as_ref(),
            ObserveMode::DeltaPatch => fc.delta_patch.as_ref(),
            _ => None,
        };
        if let Some(c) = cached {
            let age_ms = state.ring.frame_age_ms(c.timestamp_us);
            if latest.seq.saturating_sub(c.seq) <= 2 && age_ms <= STALE_FRAME_MS {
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
                    frame_age_ms: age_ms,
                    processing_ms: c.processing_ms,
                    stale: age_ms > STALE_FRAME_MS,
                    recent_events,
                    capture_origin: (latest.origin_x, latest.origin_y),
                });
            }
        }
    }

    let elements = if req.include_elements
        && !state
            .safety
            .should_block_elements(&raw_windows, req.app_filter.as_deref())
    {
        state.a11y.list_elements(req.app_filter.as_deref(), 50)
    } else {
        Vec::new()
    };

    let filmstrip_slots = if req.mode == ObserveMode::Filmstrip {
        state
            .ring
            .keyframes_for_filmstrip(req.filmstrip_frames, req.filmstrip_seconds)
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

        let _ =
            tokio::time::timeout(Duration::from_millis(20), state.frame_notify.notified()).await;
    }
}

pub async fn handle_reflex(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ReflexRequest>,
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
    let rkey = client_rate_key(&headers, role, "/reflex");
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
    Json(req): Json<ActBatchRequest>,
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
    let rkey = client_rate_key(&headers, role, "/act");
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
    match act_internal(&state, req, role).await {
        Ok(r) => Json(r).into_response(),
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
    let rkey = client_rate_key(&headers, role, "/clip");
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
    let seconds = req.seconds.clamp(0.1, 10.0);
    let frames = state.ring.window_seconds(seconds);
    let fps = req.fps;

    let res =
        tokio::task::spawn_blocking(move || encode_ring_clip(&frames, fps, target_path)).await;
    match res {
        Ok(Ok(clip)) => Json(clip).into_response(),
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
    let rkey = client_rate_key(&headers, role, "/safety");
    if let Err(resp) = check_rate_limit(&state, &rkey, 20.0, 30.0) {
        return resp;
    }
    match req.action.as_str() {
        "status" => {}
        "pause" => {
            if !role.satisfies(Role::Operator) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Operator role required" })),
                )
                    .into_response();
            }
            state.safety.set_manual_pause(true);
            state.input.release_all_held();
            state.audit.record(
                AuditCategory::Safety,
                role.as_str(),
                "manual_pause",
                "Manual emergency pause engaged",
            );
        }
        "resume" => {
            if !role.satisfies(Role::Admin) {
                let msg = "Admin role required to resume from emergency stop".to_string();
                state
                    .audit
                    .record(AuditCategory::Safety, role.as_str(), "resume_denied", &msg);
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": msg })),
                )
                    .into_response();
            }
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = match begin_strict_tx_http(
                &state,
                AuditCategory::Safety,
                role.as_str(),
                "safety_resume",
                "Resume from emergency stop",
            ) {
                Ok(rc) => rc,
                Err(resp) => return resp,
            };
            if let Err(msg) = state.safety.resume_with_role(role) {
                let _ = finalize_strict_tx_http(&state, receipt, false, &msg);
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": msg })),
                )
                    .into_response();
            }
            if let Err(resp) =
                finalize_strict_tx_http(&state, receipt, true, "Resumed via admin role")
            {
                return resp;
            }
            state.input.drain_escape_latch();
            if !state.strict_audit {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    "resumed",
                    "Resumed via admin role",
                );
            }
        }
        "add_blocklist" => {
            if !role.satisfies(Role::Operator) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Operator role required" })),
                )
                    .into_response();
            }
            if let Some(list) = req.blocklist {
                let count = list.len();
                state.safety.add_blocklist(list);
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    "add_blocklist",
                    format!("added={count}"),
                );
            }
        }
        "set_blocklist" => {
            if !role.satisfies(Role::Admin) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(
                        json!({ "ok": false, "error": "Admin role required to replace blocklist" }),
                    ),
                )
                    .into_response();
            }
            let list = req.blocklist.unwrap_or_default();
            let count = list.len();
            let _tx_guard = state.strict_tx_mutex.lock().await;
            let receipt = match begin_strict_tx_http(
                &state,
                AuditCategory::Safety,
                role.as_str(),
                "set_blocklist",
                &format!("entries={count}"),
            ) {
                Ok(rc) => rc,
                Err(resp) => return resp,
            };
            if let Err(msg) = state.safety.set_blocklist_with_role(list, role) {
                let _ = finalize_strict_tx_http(&state, receipt, false, &msg);
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": msg })),
                )
                    .into_response();
            }
            if let Err(resp) =
                finalize_strict_tx_http(&state, receipt, true, &format!("entries={count}"))
            {
                return resp;
            }
            if !state.strict_audit {
                state.audit.record(
                    AuditCategory::Safety,
                    role.as_str(),
                    "set_blocklist",
                    format!("entries={count}"),
                );
            }
        }
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Unknown safety action: {other}") })),
            )
                .into_response();
        }
    }
    Json(json!({
        "ok": true,
        "safety": state.safety.state_with_approvals(state.approvals.pending_count())
    }))
    .into_response()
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
    state.shutdown.store(true, Ordering::Relaxed);
    state.shutdown_notify.notify_one();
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

pub async fn handle_mjpeg(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Response, StatusCode> {
    check_stream_auth(&state, &headers, q.ticket.as_deref(), Role::Observer)?;
    let fps = q.fps.unwrap_or(30).clamp(2, 60);
    let interval = Duration::from_millis((1000 / fps) as u64);

    let sub_counter = state.ws_stream_subscribers.clone();
    sub_counter.fetch_add(1, Ordering::AcqRel);
    {
        let _lk = state.capture_wake.0.lock();
        state.capture_wake.1.notify_all();
    }
    let guard = Arc::new(SubGuard {
        counter: sub_counter,
    });

    let stream = stream::unfold((state, guard), move |(st, g)| async move {
        if st.shutdown.load(Ordering::Relaxed) {
            return None;
        }
        let chunk = if let Some(img) = st.frame_cache.read().stream.clone() {
            let mut part = format!(
                "--machdiveframe\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                img.bytes.len()
            )
            .into_bytes();
            part.extend_from_slice(&img.bytes);
            part.extend_from_slice(b"\r\n");
            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(part))
        } else {
            Ok(axum::body::Bytes::new())
        };
        tokio::time::sleep(interval).await;
        Some((chunk, (st, g)))
    });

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
    let send_frames = q.frames.unwrap_or(0) != 0;
    let fps = q.fps.unwrap_or(30).clamp(2, 60);
    let delta_mode = q.mode.as_deref() == Some("delta");
    Ok(ws.on_upgrade(move |socket| ws_live_loop(socket, state, send_frames, fps, delta_mode)))
}

async fn ws_live_loop(
    mut socket: WebSocket,
    state: Arc<AppState>,
    send_frames: bool,
    fps: u32,
    delta_mode: bool,
) {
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
    let mut last_ev_id = state.events.latest_id();
    let mut dropped_frames = 0u64;
    let min_interval = Duration::from_millis((1000 / fps) as u64);
    let mut last_ping = Instant::now();

    loop {
        if state.shutdown.load(Ordering::Relaxed) || state.tokens.is_revoked() {
            break;
        }
        let t_loop = Instant::now();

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

        if let Some((slot, metrics)) = state.ring.latest() {
            if slot.seq != last_seq {
                if send_frames && last_seq > 0 && slot.seq > last_seq + 1 {
                    dropped_frames += slot.seq - last_seq - 1;
                }
                last_seq = slot.seq;

                let cached_opt = if send_frames {
                    let fc = state.frame_cache.read();
                    if delta_mode {
                        fc.delta_patch.clone()
                    } else {
                        fc.stream.clone()
                    }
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

                let new_events = state.events.since(last_ev_id, 16);
                if let Some(last) = new_events.last() {
                    last_ev_id = last.id;
                }

                let payload = json!({
                    "type": "telemetry",
                    "motion": metrics,
                    "cursor": state.input.get_cursor_pos(),
                    "events": new_events,
                    "frame_seq": frame_seq,
                    "latest_seq": slot.seq,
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

                if let Some(img) = cached_opt {
                    if img.seq != last_frame_seq {
                        last_frame_seq = img.seq;
                        let sent_bin = tokio::time::timeout(
                            WS_SEND_TIMEOUT,
                            socket.send(Message::Binary((*img.bytes).clone())),
                        )
                        .await;
                        if sent_bin.map(|r| r.is_err()).unwrap_or(true) {
                            break;
                        }
                    }
                }
            }
        }

        let elapsed = t_loop.elapsed();
        let wait_dur = if elapsed < min_interval {
            min_interval - elapsed
        } else {
            Duration::from_millis(1)
        };
        tokio::select! {
            _ = state.stream_notify.notified(), if send_frames => {}
            _ = state.frame_notify.notified(), if !send_frames => {}
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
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
    Json(req): Json<machdive_core::voice::InteractRequest>,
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
    let rkey = client_rate_key(&headers, role, "/interact");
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

pub async fn handle_ws_voice(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    let role = check_stream_auth(&state, &headers, q.ticket.as_deref(), Role::Observer)?;
    Ok(ws.on_upgrade(move |socket| ws_voice_loop(socket, state, role)))
}

async fn ws_voice_loop(mut socket: WebSocket, state: Arc<AppState>, role: Role) {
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

    loop {
        if state.shutdown.load(Ordering::Relaxed) || state.tokens.is_revoked() {
            break;
        }
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(payload) => {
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
                    Some(Ok(Message::Text(txt))) => {
                        let Ok(val) = serde_json::from_str::<Value>(&txt) else { continue };
                        match val["type"].as_str().unwrap_or("") {
                            "interrupt" => {
                                let count = state.conversation.record_barge_in();
                                let _ = state.voice_tx.send(json!({
                                    "type": "barge_in",
                                    "count": count,
                                    "reason": "user_interrupt"
                                }));
                            }
                            "state" => {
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
                                let req = machdive_core::voice::InteractRequest {
                                    text,
                                    mode,
                                    execute,
                                    observe_context,
                                    approval_token,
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
