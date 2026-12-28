use crate::daemon::handlers::{observe_internal, watch_internal};
use crate::daemon::AppState;
use machdive_core::audit::AuditCategory;
use machdive_core::idempotency::{normalize_idempotency_key, ActionTxLifecycle, BeginOutcome};
use machdive_core::protocol::{
    ActBatchRequest, ActBatchResponse, ActionStep, ObserveMode, ObserveRequest, Rect, StepResult,
    WatchEvent, WatchRequest,
};
use machdive_core::safety::SafetyGuard;
use machdive_core::security::{act_request_fingerprint, sha256_hex, ApprovalStepPreview, Role};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinnedInputTarget {
    hwnd: u64,
    pid: u32,
    start_time: u64,
}

struct PinnedKbGuard;
impl PinnedKbGuard {
    fn activate(hwnd: u64, pid: u32) -> Self {
        let _ = crate::platform::take_swallowed_mismatch_count();
        crate::platform::set_pinned_kb_target(hwnd, pid);
        Self
    }
}
impl Drop for PinnedKbGuard {
    fn drop(&mut self) {
        crate::platform::clear_pinned_kb_target();
    }
}

fn check_hook_swallowed_after_injection(state: &AppState) -> Result<(), String> {
    crate::platform::clear_pinned_kb_target();
    if crate::platform::take_swallowed_mismatch_count() > 0 {
        state.input.release_all_held();
        return Err(
            "Aborted keyboard input: input_target_focus_changed_during_injection".to_string(),
        );
    }
    Ok(())
}

struct BatchActiveGuard<'a> {
    safety: &'a SafetyGuard,
    input: &'a dyn crate::platform::InputBackend,
}
impl<'a> Drop for BatchActiveGuard<'a> {
    fn drop(&mut self) {
        // H4 (5a): Always release any keys or mouse buttons left held when a batch exits
        // (success, error, abort, or panic) so modifiers never leak into later batches.
        self.input.release_all_held();
        self.safety.set_batch_active(false);
    }
}

/// Returns true only when an action batch needs live frames or visual waits.
pub fn act_requires_capture(req: &ActBatchRequest) -> bool {
    req.verify_change
        || req.settle_after
        || req.return_observation
        || req.steps.iter().any(|s| {
            matches!(
                s,
                ActionStep::WaitMotion { .. }
                    | ActionStep::WaitSettle { .. }
                    | ActionStep::WaitRegionChange { .. }
            )
        })
}

fn validate_coord(x: i32, y: i32, bounds: Rect) -> Result<(), String> {
    let margin = 128i32;
    let min_x = bounds.x - margin;
    let min_y = bounds.y - margin;
    let max_x = bounds.x + bounds.w as i32 + margin;
    let max_y = bounds.y + bounds.h as i32 + margin;
    if x < min_x || x > max_x || y < min_y || y > max_y {
        return Err(format!(
            "Coordinate ({x}, {y}) is outside virtual desktop bounds"
        ));
    }
    Ok(())
}

/// Error distinguishing RBAC/approval denial (HTTP 403), strict-audit fail-closed (HTTP 503),
/// post-execution finalization failure (HTTP 503 with explicit tx metadata), idempotency conflict (HTTP 409),
/// and malformed input (HTTP 400).
#[derive(Debug, Clone)]
pub enum ActValidationError {
    Forbidden(String),
    BadRequest(String),
    Conflict(String),
    ServiceUnavailable(String),
    AuditFinalizationFailed {
        tx_id: String,
        wal_tx_id: Option<String>,
        executed_steps: usize,
        detail: String,
    },
}

impl ActValidationError {
    pub fn into_message(self) -> String {
        match self {
            ActValidationError::Forbidden(m)
            | ActValidationError::BadRequest(m)
            | ActValidationError::Conflict(m)
            | ActValidationError::ServiceUnavailable(m) => m,
            ActValidationError::AuditFinalizationFailed {
                tx_id,
                wal_tx_id,
                executed_steps,
                detail,
            } => format!(
                "tx_state=finalization_failed action_executed=true tx_id={tx_id} wal_tx_id={} executed_steps={executed_steps}: {detail}",
                wal_tx_id.as_deref().unwrap_or("none")
            ),
        }
    }
}

struct TxCompletionGuard<'a> {
    state: &'a AppState,
    tx_id: String,
    waiter_key: Option<String>,
}

impl<'a> Drop for TxCompletionGuard<'a> {
    fn drop(&mut self) {
        self.state.idempotency.abort_if_non_terminal(
            &self.tx_id,
            503,
            "Transaction aborted before completion (request cancelled)",
        );
        if let Some(ref wk) = self.waiter_key {
            if let Some(notify) = self.state.idempotency_waiters.lock().remove(wk) {
                notify.notify_waiters();
            }
        }
    }
}

fn replay_from_record(
    rec: machdive_core::idempotency::ActionTransactionRecord,
) -> Result<ActBatchResponse, ActValidationError> {
    if rec.state == ActionTxLifecycle::FinalizationFailed {
        return Err(ActValidationError::AuditFinalizationFailed {
            tx_id: rec.tx_id,
            wal_tx_id: rec.wal_tx_id,
            executed_steps: rec.executed_steps,
            detail: rec.error.unwrap_or_else(|| {
                "Action executed previously but strict-audit finalization failed".to_string()
            }),
        });
    }
    if let Some(val) = rec.result {
        if let Ok(mut resp) = serde_json::from_value::<ActBatchResponse>(val) {
            resp.idempotent_replay = true;
            resp.tx_id = Some(rec.tx_id);
            resp.tx_state = Some(rec.state.as_str().to_string());
            resp.wal_tx_id = rec.wal_tx_id;
            resp.action_executed = rec.action_executed;
            return Ok(resp);
        }
    }
    let msg = rec.error.unwrap_or_else(|| {
        format!(
            "Previous transaction {} ended in state {}",
            rec.tx_id,
            rec.state.as_str()
        )
    });
    match rec.http_status {
        400 => Err(ActValidationError::BadRequest(msg)),
        403 => Err(ActValidationError::Forbidden(msg)),
        409 => Err(ActValidationError::Conflict(msg)),
        _ => Err(ActValidationError::ServiceUnavailable(msg)),
    }
}

fn batch_has_destructive_step(steps: &[ActionStep]) -> bool {
    let mut held_keys: Vec<String> = Vec::new();
    for step in steps {
        match step {
            ActionStep::Press { combo, .. } => {
                if SafetyGuard::is_destructive_combo(combo)
                    || SafetyGuard::is_destructive_with_held(&held_keys, combo)
                    || SafetyGuard::is_system_shell_combo(combo)
                    || SafetyGuard::is_system_shell_with_held(&held_keys, combo)
                {
                    return true;
                }
            }
            ActionStep::KeyDown { key, .. } => {
                if SafetyGuard::is_destructive_with_held(&held_keys, key)
                    || SafetyGuard::is_system_shell_with_held(&held_keys, key)
                {
                    return true;
                }
                let ck = SafetyGuard::canonical_key(key);
                if !held_keys.contains(&ck) {
                    held_keys.push(ck);
                }
            }
            ActionStep::KeyUp { key, .. } => {
                let ck = SafetyGuard::canonical_key(key);
                held_keys.retain(|k| k != &ck);
            }
            ActionStep::CloseWindow { .. } => return true,
            _ => {}
        }
    }
    false
}

fn batch_has_sensitive_keyboard_target(req: &ActBatchRequest) -> bool {
    req.steps.iter().any(|step| {
        let proc_opt = match step {
            ActionStep::Type { target_process, .. }
            | ActionStep::Paste { target_process, .. }
            | ActionStep::Press { target_process, .. }
            | ActionStep::KeyDown { target_process, .. }
            | ActionStep::KeyUp { target_process, .. } => {
                target_process.as_deref().or(req.target_process.as_deref())
            }
            _ => None,
        };
        proc_opt
            .map(SafetyGuard::is_sensitive_keyboard_target)
            .unwrap_or(false)
    })
}

/// Validates every step in a batch and resolves canonical executable paths for any `Launch` step.
/// Destructive actions can NEVER be self-approved by `Operator` via `allow_destructive: true`.
pub fn validate_batch_steps(
    state: &AppState,
    req: &ActBatchRequest,
    role: Role,
) -> Result<Vec<Option<PathBuf>>, ActValidationError> {
    if req.steps.len() > 64 {
        return Err(ActValidationError::BadRequest(
            "Maximum 64 steps per ReflexBus batch".to_string(),
        ));
    }

    let has_destructive = batch_has_destructive_step(&req.steps);
    let has_launch = req
        .steps
        .iter()
        .any(|s| matches!(s, ActionStep::Launch { .. }));

    // Determine whether destructive / non-allowlisted actions are authorized out-of-band.
    // Perform READ-ONLY verification here so a failed pre-mutation strict-audit INTENT never
    // consumes a single-use approval_token!
    let effective_allow_destructive = role == Role::Admin && req.allow_destructive;
    let approval_fp = act_request_fingerprint(req, false);
    let destructive_authorized = if effective_allow_destructive {
        true
    } else if let Some(ref tok) = req.approval_token {
        match state.approvals.verify_unconsumed(tok, &approval_fp) {
            Ok(()) => true,
            Err(e) => {
                state
                    .audit
                    .record(AuditCategory::Approval, role.as_str(), "denied", e.clone());
                return Err(ActValidationError::Forbidden(e));
            }
        }
    } else {
        false
    };

    if has_destructive && !destructive_authorized {
        let msg = if role != Role::Admin && req.allow_destructive {
            "Operators cannot self-approve destructive actions with allow_destructive=true; request an out-of-band human approval_token via POST /approval/request"
        } else {
            "Blocked destructive action: requires out-of-band admin authorization or a single-use human approval_token"
        };
        state
            .audit
            .record(AuditCategory::Destructive, role.as_str(), "blocked", msg);
        return Err(ActValidationError::Forbidden(msg.to_string()));
    }

    let bounds = state.input.virtual_screen_bounds();
    let mut resolved_launches = vec![None; req.steps.len()];

    for (idx, step) in req.steps.iter().enumerate() {
        match step {
            ActionStep::Move { x, y, smooth_ms } => {
                validate_coord(*x, *y, bounds).map_err(ActValidationError::BadRequest)?;
                if *smooth_ms > 5_000 {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].smooth_ms exceeds 5000 ms limit"
                    )));
                }
            }
            ActionStep::Hover { x, y, duration_ms } => {
                validate_coord(*x, *y, bounds).map_err(ActValidationError::BadRequest)?;
                if *duration_ms > 5_000 {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].duration_ms exceeds 5000 ms limit"
                    )));
                }
            }
            ActionStep::Click { x, y }
            | ActionStep::RClick { x, y }
            | ActionStep::DblClick { x, y }
            | ActionStep::TripleClick { x, y }
            | ActionStep::MouseDown { x, y, .. }
            | ActionStep::MouseUp { x, y, .. } => {
                validate_coord(*x, *y, bounds).map_err(ActValidationError::BadRequest)?;
            }
            ActionStep::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                duration_ms,
            } => {
                validate_coord(*from_x, *from_y, bounds).map_err(ActValidationError::BadRequest)?;
                validate_coord(*to_x, *to_y, bounds).map_err(ActValidationError::BadRequest)?;
                if *duration_ms > 5_000 {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].duration_ms exceeds 5000 ms limit"
                    )));
                }
            }
            ActionStep::Scroll { x, y, delta } => {
                validate_coord(*x, *y, bounds).map_err(ActValidationError::BadRequest)?;
                if !(-120..=120).contains(delta) {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].delta must be in [-120, 120]"
                    )));
                }
            }
            ActionStep::Type { text, .. } => {
                if text.len() > 4_096 {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].text exceeds 4096 byte limit"
                    )));
                }
            }
            ActionStep::Paste { text, .. } => {
                if text.len() > 65_536 {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].text exceeds 65536 byte limit"
                    )));
                }
            }
            ActionStep::Sleep { ms } => {
                if *ms > 15_000 {
                    return Err(ActValidationError::BadRequest(format!(
                        "steps[{idx}].ms exceeds 15000 ms limit"
                    )));
                }
            }
            ActionStep::Launch { command, .. } => {
                match state
                    .launch_policy
                    .check_launch(command, role, destructive_authorized)
                {
                    Ok(canon_path) => {
                        state.audit.record(
                            AuditCategory::Launch,
                            role.as_str(),
                            "allowed",
                            format!("{}", canon_path.display()),
                        );
                        resolved_launches[idx] = Some(canon_path);
                    }
                    Err(e) => {
                        state.audit.record(
                            AuditCategory::Launch,
                            role.as_str(),
                            "blocked",
                            e.clone(),
                        );
                        return Err(ActValidationError::Forbidden(e));
                    }
                }
            }
            _ => {}
        }
    }

    if has_launch && resolved_launches.iter().all(|x| x.is_none()) {
        return Err(ActValidationError::Forbidden(
            "Launch step could not be verified".to_string(),
        ));
    }

    // H4: Require explicit target_process on every keyboard step unless --allow-untargeted-input.
    if !state.safety.allow_untargeted_input() {
        for (idx, step) in req.steps.iter().enumerate() {
            let is_kb = matches!(
                step,
                ActionStep::Type { .. }
                    | ActionStep::Paste { .. }
                    | ActionStep::Press { .. }
                    | ActionStep::KeyDown { .. }
                    | ActionStep::KeyUp { .. }
            );
            if !is_kb {
                continue;
            }
            let eff_proc = match step {
                ActionStep::Type { target_process, .. }
                | ActionStep::Paste { target_process, .. }
                | ActionStep::Press { target_process, .. }
                | ActionStep::KeyDown { target_process, .. }
                | ActionStep::KeyUp { target_process, .. } => {
                    target_process.as_deref().or(req.target_process.as_deref())
                }
                _ => None,
            };
            if eff_proc.map(str::trim).filter(|s| !s.is_empty()).is_none() {
                return Err(ActValidationError::BadRequest(format!(
                    "steps[{idx}] requires explicit target_process (step-level or batch-level); titles are untrusted"
                )));
            }
        }
    }

    // H4: Sensitive terminal/elevation/admin targets require single-use human approval even for Admin
    // unless --allow-terminal-input is set, and fail closed when hardware hooks are degraded.
    let has_sensitive_kb_target =
        !state.safety.allow_terminal_input() && batch_has_sensitive_keyboard_target(req);
    if has_sensitive_kb_target {
        if state.safety.is_hardware_hooks_degraded() {
            return Err(ActValidationError::ServiceUnavailable(
                "Blocked keyboard input to sensitive target while hardware safety hooks are degraded"
                    .to_string(),
            ));
        }
        let has_token_approval = if let Some(ref tok) = req.approval_token {
            state.approvals.verify_unconsumed(tok, &approval_fp).is_ok()
        } else {
            false
        };
        if !has_token_approval {
            return Err(ActValidationError::Forbidden(
                "Blocked keyboard input to sensitive target (terminal/elevation/admin UI): requires single-use human approval_token bound to steps fingerprint".to_string(),
            ));
        }
    }

    // M1: When hardware safety hooks are degraded, block ALL input-injecting steps fail-closed
    // until an active hook probe succeeds.
    if state.safety.is_hardware_hooks_degraded() {
        let injects_input = req.steps.iter().any(|s| {
            matches!(
                s,
                ActionStep::Type { .. }
                    | ActionStep::Paste { .. }
                    | ActionStep::Press { .. }
                    | ActionStep::KeyDown { .. }
                    | ActionStep::KeyUp { .. }
                    | ActionStep::Click { .. }
                    | ActionStep::RClick { .. }
                    | ActionStep::DblClick { .. }
                    | ActionStep::TripleClick { .. }
                    | ActionStep::MouseDown { .. }
                    | ActionStep::MouseUp { .. }
                    | ActionStep::Drag { .. }
                    | ActionStep::Move { .. }
                    | ActionStep::Hover { .. }
                    | ActionStep::Scroll { .. }
            )
        });
        if injects_input {
            return Err(ActValidationError::ServiceUnavailable(
                "Input injection blocked: hardware_hooks_degraded (active hook probe failed or pending recovery)".to_string(),
            ));
        }
    }

    // When hardware safety hooks are degraded, fallback GetAsyncKeyState cannot distinguish
    // synthetic Escape from physical Escape, so block non-Admin synthetic escape injection.
    if state.safety.is_hardware_hooks_degraded() && role != Role::Admin {
        let injects_esc = req.steps.iter().any(|s| match s {
            ActionStep::Press { combo, .. } => combo
                .split('+')
                .any(|k| SafetyGuard::canonical_key(k) == "escape"),
            ActionStep::KeyDown { key, .. } => SafetyGuard::canonical_key(key) == "escape",
            _ => false,
        });
        if injects_esc {
            return Err(ActValidationError::Forbidden(
                "Synthetic Escape blocked while hardware safety hooks are degraded".to_string(),
            ));
        }
    }

    Ok(resolved_launches)
}

pub async fn act_internal(
    state: &AppState,
    req: ActBatchRequest,
    role: Role,
) -> Result<ActBatchResponse, ActValidationError> {
    let auth_epoch = state.tokens.token_epoch();
    act_internal_with_epoch(state, req, role, auth_epoch).await
}

fn check_auth_epoch(state: &AppState, auth_epoch: u64) -> Result<(), String> {
    if state.tokens.is_revoked() || (auth_epoch > 0 && state.tokens.token_epoch() != auth_epoch) {
        return Err("session_epoch_changed".to_string());
    }
    Ok(())
}

pub async fn act_internal_with_epoch(
    state: &AppState,
    req: ActBatchRequest,
    role: Role,
    auth_epoch: u64,
) -> Result<ActBatchResponse, ActValidationError> {
    let idem_key = normalize_idempotency_key(req.idempotency_key.as_deref());
    let effective_allow_destructive = role == Role::Admin && req.allow_destructive;
    let req_hash = act_request_fingerprint(&req, effective_allow_destructive);
    let approval_fp = act_request_fingerprint(&req, false);
    let waiter_map_key = idem_key
        .as_ref()
        .map(|k| format!("{}:act:{k}", role.as_str()));
    let proposed_tx_id = format!(
        "act-{}-{}",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );

    let tx_id = match state.idempotency.try_begin_in_epoch(
        role.as_str(),
        idem_key.as_deref(),
        proposed_tx_id,
        "act_batch",
        Some(&req_hash),
        auth_epoch,
    ) {
        BeginOutcome::Started(id) => id,
        BeginOutcome::Completed(rec) => return replay_from_record(*rec),
        BeginOutcome::Conflict(existing_tx_id) => {
            return Err(ActValidationError::Conflict(format!(
                "Idempotency key payload mismatch with existing tx_id={existing_tx_id}"
            )));
        }
        BeginOutcome::StaleEpoch(existing_tx_id) => {
            return Err(ActValidationError::Conflict(format!(
                "Idempotency key belongs to a previous session epoch (tx_id={existing_tx_id})"
            )));
        }
        BeginOutcome::Tombstoned(ts) => {
            return Err(ActValidationError::Conflict(format!(
                "idempotency_key_evicted_tombstone: key already processed in tx_id={} state={}",
                ts.tx_id,
                ts.state.as_str()
            )));
        }
        BeginOutcome::OutcomeUnknown { tx_id, wal_tx_id } => {
            return Err(ActValidationError::Conflict(format!(
                "outcome_unknown: unresolved WAL INTENT tx_id={tx_id} wal_tx_id={}; admin reconcile required before reuse",
                wal_tx_id.as_deref().unwrap_or("none")
            )));
        }
        BeginOutcome::InFlight(existing_tx_id) => {
            if let Some(ref wk) = waiter_map_key {
                let notify = {
                    let mut map = state.idempotency_waiters.lock();
                    map.entry(wk.clone())
                        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Notify::new()))
                        .clone()
                };
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(rec) = state.idempotency.get_by_tx_id(&existing_tx_id) {
                    if rec.state.is_terminal() {
                        return replay_from_record(rec);
                    }
                }
                let _ = tokio::time::timeout(Duration::from_secs(30), notified).await;
            }
            if let Some(rec) = state.idempotency.get_by_tx_id(&existing_tx_id) {
                if rec.state.is_terminal() {
                    return replay_from_record(rec);
                }
            }
            return Err(ActValidationError::ServiceUnavailable(format!(
                "Duplicate action request with in-flight tx_id={existing_tx_id}"
            )));
        }
    };

    if let Some(ref wk) = waiter_map_key {
        state
            .idempotency_waiters
            .lock()
            .entry(wk.clone())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Notify::new()));
    }
    let _tx_completion_guard = TxCompletionGuard {
        state,
        tx_id: tx_id.clone(),
        waiter_key: waiter_map_key,
    };

    if state.input.is_desktop_locked() {
        state.safety.set_workstation_locked(true);
        state.audit.record(
            AuditCategory::Safety,
            role.as_str(),
            "blocked_locked",
            "Desktop is locked or on a secure desktop",
        );
        let msg =
            "Action blocked: workstation desktop is locked or on a secure desktop".to_string();
        state.idempotency.complete(
            &tx_id,
            ActionTxLifecycle::Failed,
            false,
            0,
            None,
            403,
            None,
            Some(msg.clone()),
        );
        return Err(ActValidationError::Forbidden(msg));
    }

    let resolved_launches = match validate_batch_steps(state, &req, role) {
        Ok(r) => r,
        Err(e) => {
            let status = match &e {
                ActValidationError::Forbidden(_) => 403,
                ActValidationError::BadRequest(_) => 400,
                _ => 503,
            };
            state.idempotency.complete(
                &tx_id,
                ActionTxLifecycle::Failed,
                false,
                0,
                None,
                status,
                None,
                Some(e.clone().into_message()),
            );
            return Err(e);
        }
    };
    let has_sensitive = batch_has_destructive_step(&req.steps)
        || req
            .steps
            .iter()
            .any(|s| matches!(s, ActionStep::Launch { .. }))
        || req.approval_token.is_some();

    // Serialize all ReflexBus batches (and strict-audit WAL transactions for sensitive batches).
    let _serial = state.act_mutex.lock().await;
    // Re-check desktop lock AFTER acquiring act_mutex to close lock TOCTOU (A-10).
    if state.input.is_desktop_locked() {
        state.safety.set_workstation_locked(true);
        state.audit.record(
            AuditCategory::Safety,
            role.as_str(),
            "blocked_locked",
            "Desktop locked before batch execution",
        );
        let msg =
            "Action blocked: workstation desktop is locked or on a secure desktop".to_string();
        state.idempotency.complete(
            &tx_id,
            ActionTxLifecycle::Failed,
            false,
            0,
            None,
            403,
            None,
            Some(msg.clone()),
        );
        return Err(ActValidationError::Forbidden(msg));
    }
    let _tx_guard = if state.strict_audit && has_sensitive {
        Some(state.strict_tx_mutex.lock().await)
    } else {
        None
    };

    let wal_receipt = if state.strict_audit && has_sensitive {
        let detail = if let Some(ref k) = idem_key {
            format!(
                "steps={} hash={} idem={k}",
                req.steps.len(),
                &req_hash[..12]
            )
        } else {
            format!("steps={} hash={}", req.steps.len(), &req_hash[..12])
        };
        match state.audit.begin_transaction(
            AuditCategory::Destructive,
            role.as_str(),
            "act_batch",
            &detail,
        ) {
            Ok(rc) => Some(rc),
            Err(err) => {
                state.idempotency.complete(
                    &tx_id,
                    ActionTxLifecycle::Failed,
                    false,
                    0,
                    None,
                    503,
                    None,
                    Some(err.clone()),
                );
                return Err(ActValidationError::ServiceUnavailable(err));
            }
        }
    } else {
        None
    };
    let wal_tx_id = wal_receipt.as_ref().map(|r| r.tx_id.clone());

    // Consume single-use approval_token ONLY AFTER durable write-ahead INTENT has succeeded.
    if let Some(ref tok) = req.approval_token {
        if let Err(e) = state
            .approvals
            .consume_in_epoch(tok, &approval_fp, auth_epoch)
        {
            state
                .audit
                .record(AuditCategory::Approval, role.as_str(), "denied", e.clone());
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &e);
            }
            state.idempotency.complete(
                &tx_id,
                ActionTxLifecycle::Failed,
                false,
                0,
                wal_tx_id,
                403,
                None,
                Some(e.clone()),
            );
            return Err(ActValidationError::Forbidden(e));
        }
        state.audit.record(
            AuditCategory::Approval,
            role.as_str(),
            "consumed",
            format!("steps_hash={}", &approval_fp[..12]),
        );
    }

    // H3 (3a): Durably persist an fsynced in-flight Executing marker BEFORE the first injected
    // effect even in non-strict mode so a mid-batch crash converts to OutcomeUnknown (409).
    let has_injected_effect = req.steps.iter().any(is_mutating_step);
    if let Err(err) =
        state
            .idempotency
            .mark_executing_durable(&tx_id, wal_tx_id.as_deref(), has_injected_effect)
    {
        if let Some(rc) = wal_receipt {
            let _ = state.audit.finalize_transaction(rc, false, &err);
        }
        state.idempotency.complete(
            &tx_id,
            ActionTxLifecycle::Failed,
            false,
            0,
            wal_tx_id,
            503,
            None,
            Some(err.clone()),
        );
        return Err(ActValidationError::ServiceUnavailable(format!(
            "Failed to durably record in-flight idempotency marker: {err}"
        )));
    }
    state.safety.set_batch_active(true);
    let _active_guard = BatchActiveGuard {
        safety: &state.safety,
        input: state.input.as_ref().as_ref(),
    };

    let t_batch = Instant::now();
    let mut results = Vec::with_capacity(req.steps.len());
    let mut batch_focused_target: Option<PinnedInputTarget> = None;

    for (idx, step) in req.steps.iter().enumerate() {
        // H2: Abort immediately if session was rotated or revoked during this batch.
        if let Err(reason) = check_auth_epoch(state, auth_epoch) {
            state.input.release_all_held();
            state.audit.record(
                AuditCategory::Session,
                role.as_str(),
                "aborted_epoch_changed",
                format!("Aborted action batch at step {idx}: {reason}"),
            );
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &reason);
            }
            let resp = ActBatchResponse {
                ok: false,
                executed_steps: idx,
                total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                paused_by_human: false,
                blocked_reason: Some(reason.clone()),
                results,
                observation: None,
                tx_id: Some(tx_id.clone()),
                tx_state: Some(ActionTxLifecycle::Failed.as_str().to_string()),
                wal_tx_id: wal_tx_id.clone(),
                idempotent_replay: false,
                action_executed: idx > 0,
            };
            state.idempotency.complete(
                &tx_id,
                ActionTxLifecycle::Failed,
                idx > 0,
                idx,
                wal_tx_id,
                401,
                serde_json::to_value(&resp).ok(),
                Some(reason),
            );
            return Ok(resp);
        }
        // `idx == 0` was just verified immediately after acquiring `act_mutex` (A-10).
        if idx > 0 && state.input.is_desktop_locked() {
            state.safety.set_workstation_locked(true);
            state.input.release_all_held();
            let reason =
                "Action halted: workstation desktop locked during batch execution".to_string();
            state.audit.record(
                AuditCategory::Safety,
                role.as_str(),
                "blocked_locked",
                &reason,
            );
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &reason);
            }
            let resp = ActBatchResponse {
                ok: false,
                executed_steps: idx,
                total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                paused_by_human: true,
                blocked_reason: Some(reason.clone()),
                results,
                observation: None,
                tx_id: Some(tx_id.clone()),
                tx_state: Some(ActionTxLifecycle::Failed.as_str().to_string()),
                wal_tx_id: wal_tx_id.clone(),
                idempotent_replay: false,
                action_executed: idx > 0,
            };
            state.idempotency.complete(
                &tx_id,
                ActionTxLifecycle::Failed,
                idx > 0,
                idx,
                wal_tx_id,
                403,
                serde_json::to_value(&resp).ok(),
                Some(reason),
            );
            return Ok(resp);
        }
        let actual_cursor = state.input.get_cursor_pos();
        let esc_down = state.input.is_escape_pressed();
        if let Some(reason) = state.safety.check_takeover(actual_cursor, esc_down) {
            state.input.release_all_held();
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &reason);
            }
            let resp = ActBatchResponse {
                ok: false,
                executed_steps: idx,
                total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                paused_by_human: true,
                blocked_reason: Some(reason.clone()),
                results,
                observation: None,
                tx_id: Some(tx_id.clone()),
                tx_state: Some(ActionTxLifecycle::Failed.as_str().to_string()),
                wal_tx_id: wal_tx_id.clone(),
                idempotent_replay: false,
                action_executed: idx > 0,
            };
            state.idempotency.complete(
                &tx_id,
                ActionTxLifecycle::Failed,
                idx > 0,
                idx,
                wal_tx_id,
                200,
                serde_json::to_value(&resp).ok(),
                Some(reason),
            );
            return Ok(resp);
        }

        let t_step = Instant::now();
        let seq_before = state.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
        let op_name = step_name(step);

        let exec_res = execute_single_step(
            state,
            step,
            resolved_launches[idx].as_ref(),
            &mut batch_focused_target,
            auth_epoch,
            req.target_process.as_deref(),
            req.target_app.as_deref(),
            req.approval_token.is_some(),
        )
        .await;
        let step_ms = t_step.elapsed().as_secs_f32() * 1000.0;

        if state.safety.is_stopped() {
            state.input.release_all_held();
            let reason = state
                .safety
                .state()
                .last_takeover_reason
                .unwrap_or_else(|| "Emergency stop activated".to_string());
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &reason);
            }
            results.push(StepResult {
                index: idx,
                op: op_name,
                ok: false,
                duration_ms: step_ms,
                visual_changed: None,
                detail: Some(reason.clone()),
            });
            let resp = ActBatchResponse {
                ok: false,
                executed_steps: idx + 1,
                total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                paused_by_human: true,
                blocked_reason: Some(reason.clone()),
                results,
                observation: None,
                tx_id: Some(tx_id.clone()),
                tx_state: Some(ActionTxLifecycle::Failed.as_str().to_string()),
                wal_tx_id: wal_tx_id.clone(),
                idempotent_replay: false,
                action_executed: true,
            };
            state.idempotency.complete(
                &tx_id,
                ActionTxLifecycle::Failed,
                true,
                idx + 1,
                wal_tx_id,
                200,
                serde_json::to_value(&resp).ok(),
                Some(reason),
            );
            return Ok(resp);
        }

        let visual_changed = if req.verify_change && is_mutating_step(step) {
            let notified = state.frame_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = tokio::time::timeout(Duration::from_millis(60), notified).await;
            let seq_after = state.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
            let changed = seq_after > seq_before
                && state
                    .ring
                    .latest()
                    .map(|(s, _)| s.diff.dirty_tiles > 0)
                    .unwrap_or(false);
            Some(changed)
        } else {
            None
        };

        match exec_res {
            Ok(detail) => {
                results.push(StepResult {
                    index: idx,
                    op: op_name,
                    ok: true,
                    duration_ms: step_ms,
                    visual_changed,
                    detail,
                });
            }
            Err(err) => {
                state.input.release_all_held();
                if let Some(rc) = wal_receipt {
                    let _ = state.audit.finalize_transaction(rc, false, &err);
                }
                results.push(StepResult {
                    index: idx,
                    op: op_name,
                    ok: false,
                    duration_ms: step_ms,
                    visual_changed,
                    detail: Some(err.clone()),
                });
                let obs = if req.return_observation {
                    observe_internal(state, ObserveRequest::default()).ok()
                } else {
                    None
                };
                let resp = ActBatchResponse {
                    ok: false,
                    executed_steps: idx + 1,
                    total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                    paused_by_human: state.safety.is_stopped(),
                    blocked_reason: Some(err.clone()),
                    results,
                    observation: obs,
                    tx_id: Some(tx_id.clone()),
                    tx_state: Some(ActionTxLifecycle::Failed.as_str().to_string()),
                    wal_tx_id: wal_tx_id.clone(),
                    idempotent_replay: false,
                    action_executed: idx > 0,
                };
                state.idempotency.complete(
                    &tx_id,
                    ActionTxLifecycle::Failed,
                    idx > 0,
                    idx + 1,
                    wal_tx_id,
                    200,
                    serde_json::to_value(&resp).ok(),
                    Some(err),
                );
                return Ok(resp);
            }
        }
    }

    if req.settle_after && !state.safety.is_stopped() {
        let _ = watch_internal(
            state,
            WatchRequest {
                event: WatchEvent::Settle,
                timeout_ms: 900,
                quiet_ms: req.settle_quiet_ms,
                min_changed_ratio: 0.002,
                region: None,
            },
        )
        .await;
    }

    state.safety.clear_synthetic_cursor();

    let mut audit_final_err: Option<String> = None;
    if let Some(rc) = wal_receipt {
        if let Err(e) =
            state
                .audit
                .finalize_transaction(rc, true, &format!("executed_steps={}", results.len()))
        {
            audit_final_err = Some(e);
        }
    }

    let obs = if req.return_observation {
        observe_internal(
            state,
            ObserveRequest {
                mode: ObserveMode::Foveal,
                ..Default::default()
            },
        )
        .ok()
    } else {
        None
    };

    if let Some(err) = audit_final_err {
        let executed_steps = results.len();
        state.idempotency.complete(
            &tx_id,
            ActionTxLifecycle::FinalizationFailed,
            true,
            executed_steps,
            wal_tx_id.clone(),
            503,
            None,
            Some(err.clone()),
        );
        return Err(ActValidationError::AuditFinalizationFailed {
            tx_id,
            wal_tx_id,
            executed_steps,
            detail: err,
        });
    }

    let resp = ActBatchResponse {
        ok: true,
        executed_steps: results.len(),
        total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
        paused_by_human: false,
        blocked_reason: None,
        results,
        observation: obs,
        tx_id: Some(tx_id.clone()),
        tx_state: Some(ActionTxLifecycle::Committed.as_str().to_string()),
        wal_tx_id: wal_tx_id.clone(),
        idempotent_replay: false,
        action_executed: true,
    };
    state.idempotency.complete(
        &tx_id,
        ActionTxLifecycle::Committed,
        true,
        resp.executed_steps,
        wal_tx_id,
        200,
        serde_json::to_value(&resp).ok(),
        None,
    );
    state.idempotency.mark_delivered(&tx_id);
    Ok(resp)
}

async fn interruptible_sleep(state: &AppState, total_ms: u64) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(total_ms);
    while Instant::now() < deadline {
        if state.safety.is_stopped() || state.input.is_escape_pressed() {
            if state.input.is_escape_pressed() {
                state
                    .safety
                    .record_takeover("Physical ESC key pressed — emergency stop activated".into());
            }
            state.input.release_all_held();
            return Err("Interrupted by emergency stop".to_string());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(rem.min(Duration::from_millis(15))).await;
    }
    Ok(())
}

/// Unified fail-closed target-window gate executed before ANY keyboard injection
/// (`Type`, `Paste`, `Press`, `KeyDown`, `KeyUp`), before every 16-char `Type` chunk,
/// and immediately before `Ctrl+V` / `Enter` in `Paste` (H4).
fn verify_input_target(
    state: &AppState,
    target_app: Option<&str>,
    target_process: Option<&str>,
    expected_target: &mut Option<PinnedInputTarget>,
    has_valid_approval: bool,
) -> Result<PinnedInputTarget, String> {
    let fg_hwnd = state.a11y.foreground_hwnd_id();
    if fg_hwnd == 0 {
        return Err("Blocked keyboard input: foreground window handle is unavailable".to_string());
    }
    let windows = state
        .a11y
        .try_list_windows()
        .map_err(|e| format!("Blocked keyboard input: window enumeration failed ({e})"))?;
    let fg_win = windows.iter().find(|w| w.id == fg_hwnd).ok_or_else(|| {
        "Blocked keyboard input: foreground window could not be verified".to_string()
    })?;

    if fg_win.process_name.trim().is_empty() {
        return Err("Blocked keyboard input: foreground process name is unresolvable".to_string());
    }

    if state.safety.is_window_blocked(fg_win) {
        return Err(format!(
            "Blocked keyboard input: foreground window is privacy-protected (hwnd={fg_hwnd})"
        ));
    }

    match state.a11y.is_process_elevated_above_self(fg_win.pid) {
        Ok(false) => {}
        Ok(true) => {
            return Err(format!(
                "Blocked keyboard input: foreground process '{}' (pid={}) has higher integrity level than MachDive",
                fg_win.process_name, fg_win.pid
            ));
        }
        Err(e) => {
            return Err(format!(
                "Blocked keyboard input: could not verify foreground integrity level ({e})"
            ));
        }
    }

    let req_proc = target_process.map(str::trim).filter(|s| !s.is_empty());
    if let Some(rp) = req_proc {
        if !fg_win.process_name.eq_ignore_ascii_case(rp) {
            return Err(format!(
                "Blocked keyboard input: foreground process '{}' does not match required target_process '{}'",
                fg_win.process_name, rp
            ));
        }
    } else if !state.safety.allow_untargeted_input() {
        return Err(
            "Blocked keyboard input: explicit target_process is required (titles are untrusted)"
                .to_string(),
        );
    }

    if SafetyGuard::is_sensitive_keyboard_target(&fg_win.process_name)
        && !state.safety.allow_terminal_input()
    {
        if state.safety.is_hardware_hooks_degraded() {
            return Err(format!(
                "Blocked keyboard input to sensitive target '{}': hardware safety hooks are degraded",
                fg_win.process_name
            ));
        }
        if !has_valid_approval {
            return Err(format!(
                "Blocked keyboard input to sensitive target '{}': requires single-use human approval",
                fg_win.process_name
            ));
        }
    }

    // `target_app` is strictly an additional narrowing check; it NEVER replaces `target_process`.
    if let Some(req_app) = target_app.map(str::trim).filter(|s| !s.is_empty()) {
        let needle = req_app.to_lowercase();
        let title_lc = fg_win.title.to_lowercase();
        let proc_lc = fg_win.process_name.to_lowercase();
        if !title_lc.contains(&needle) && !proc_lc.contains(&needle) {
            return Err(format!(
                "Blocked keyboard input: foreground window '{}' ({}) does not match required target_app '{}'",
                fg_win.title, fg_win.process_name, req_app
            ));
        }
    }

    let fg_start_time = state.a11y.process_start_time(fg_win.pid).unwrap_or(0);
    let current = PinnedInputTarget {
        hwnd: fg_hwnd,
        pid: fg_win.pid,
        start_time: fg_start_time,
    };

    if let Some(pinned) = *expected_target {
        let start_mismatch = pinned.start_time != 0
            && current.start_time != 0
            && current.start_time != pinned.start_time;
        if current.hwnd != pinned.hwnd || current.pid != pinned.pid || start_mismatch {
            // H4 (5a) / Item 11b: Release held modifiers immediately on identity mismatch.
            state.input.release_all_held();
            return Err(format!(
                "Aborted keyboard input: foreground window identity changed mid-step (expected hwnd={} pid={} start_time={}, got hwnd={} pid={} start_time={})",
                pinned.hwnd,
                pinned.pid,
                pinned.start_time,
                current.hwnd,
                current.pid,
                current.start_time
            ));
        }
    } else {
        *expected_target = Some(current);
    }
    Ok(current)
}

/// H4 (5b): Gates pointer actions against elevated windows, privacy blocklist/allowlist,
/// sensitive target denylist (unless approved), and optional batch `target_process`.
fn verify_pointer_target(
    state: &AppState,
    x: i32,
    y: i32,
    batch_target_process: Option<&str>,
    batch_target_app: Option<&str>,
    has_valid_approval: bool,
) -> Result<(), String> {
    let win_opt = state
        .a11y
        .window_at_point(x, y)
        .map_err(|e| format!("Blocked pointer input: window_at_point failed ({e})"))?;
    let Some(win) = win_opt else {
        if batch_target_process
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some()
            && !has_valid_approval
        {
            return Err(
                "Blocked pointer input: no window under target coordinates to satisfy target_process"
                    .to_string(),
            );
        }
        return Ok(());
    };
    if state.safety.is_window_blocked(&win) {
        return Err(format!(
            "Blocked pointer input to privacy-redacted window '{}'",
            win.process_name
        ));
    }
    match state.a11y.is_process_elevated_above_self(win.pid) {
        Ok(false) => {}
        Ok(true) => {
            return Err(format!(
                "Blocked pointer input to elevated window '{}' (pid={})",
                win.process_name, win.pid
            ));
        }
        Err(e) => {
            return Err(format!(
                "Blocked pointer input: could not verify target integrity level ({e})"
            ));
        }
    }
    if SafetyGuard::is_sensitive_keyboard_target(&win.process_name)
        && !state.safety.allow_terminal_input()
        && !has_valid_approval
    {
        return Err(format!(
            "Blocked pointer input to sensitive target '{}': requires single-use human approval",
            win.process_name
        ));
    }
    if let Some(rp) = batch_target_process
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !win.process_name.eq_ignore_ascii_case(rp) && !has_valid_approval {
            return Err(format!(
                "Blocked pointer input: window '{}' under ({x},{y}) does not match batch target_process '{rp}'",
                win.process_name
            ));
        }
    }
    if let Some(ra) = batch_target_app.map(str::trim).filter(|s| !s.is_empty()) {
        let needle = ra.to_lowercase();
        if !win.title.to_lowercase().contains(&needle)
            && !win.process_name.to_lowercase().contains(&needle)
            && !has_valid_approval
        {
            return Err(format!(
                "Blocked pointer input: window '{}' ({}) under ({x},{y}) does not match batch target_app '{ra}'",
                win.title, win.process_name
            ));
        }
    }
    Ok(())
}

/// H4 (5c): RAII guard restoring previous clipboard contents (or clearing if empty)
/// on every exit path from a Paste step, including aborts and panics.
struct ClipboardRestoreGuard<'a> {
    input: &'a dyn crate::platform::InputBackend,
    previous: Option<String>,
    active: bool,
}

impl<'a> Drop for ClipboardRestoreGuard<'a> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(ref old) = self.previous {
            let _ = self.input.set_clipboard_text(old);
        } else {
            let _ = self.input.clear_clipboard();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_step(
    state: &AppState,
    step: &ActionStep,
    verified_launch_path: Option<&PathBuf>,
    batch_focused_target: &mut Option<PinnedInputTarget>,
    auth_epoch: u64,
    batch_target_process: Option<&str>,
    batch_target_app: Option<&str>,
    has_valid_approval: bool,
) -> Result<Option<String>, String> {
    check_auth_epoch(state, auth_epoch)?;
    match step {
        ActionStep::Focus { app } => {
            state.a11y.focus_window(app)?;
            let fg = state.a11y.foreground_hwnd_id();
            *batch_focused_target = if fg != 0 {
                state
                    .a11y
                    .try_list_windows()
                    .ok()
                    .and_then(|wins| wins.into_iter().find(|w| w.id == fg))
                    .map(|w| PinnedInputTarget {
                        hwnd: fg,
                        pid: w.pid,
                        start_time: state.a11y.process_start_time(w.pid).unwrap_or(0),
                    })
            } else {
                None
            };
            Ok(Some(format!("focused '{app}'")))
        }
        ActionStep::Launch { command, args } => {
            *batch_focused_target = None;
            let target = verified_launch_path
                .map(|p| p.to_string_lossy().to_string())
                .ok_or_else(|| format!("Missing verified canonical path for '{command}'"))?;
            state.a11y.launch_app(&target, args)?;
            Ok(Some(format!("launched '{target}'")))
        }
        ActionStep::Minimize { app } => {
            state.a11y.minimize_window(app)?;
            Ok(None)
        }
        ActionStep::Maximize { app } => {
            state.a11y.maximize_window(app)?;
            Ok(None)
        }
        ActionStep::Restore { app } => {
            state.a11y.restore_window(app)?;
            Ok(None)
        }
        ActionStep::CloseWindow { app } => {
            state.a11y.close_window(app)?;
            Ok(None)
        }
        ActionStep::Move { x, y, smooth_ms } => {
            if batch_target_process.is_some() || batch_target_app.is_some() {
                verify_pointer_target(
                    state,
                    *x,
                    *y,
                    batch_target_process,
                    batch_target_app,
                    has_valid_approval,
                )?;
            }
            if *smooth_ms > 0 {
                let (sx, sy) = state.input.get_cursor_pos();
                let steps = (*smooth_ms / 12).clamp(4, 30);
                for i in 1..=steps {
                    if state.safety.is_stopped() {
                        return Err("Interrupted by emergency stop".to_string());
                    }
                    let t = i as f32 / steps as f32;
                    let ease = t * t * (3.0 - 2.0 * t);
                    let ix = (sx as f32 + (*x - sx) as f32 * ease).round() as i32;
                    let iy = (sy as f32 + (*y - sy) as f32 * ease).round() as i32;
                    state.input.move_mouse(ix, iy)?;
                    state.safety.record_synthetic_cursor(ix, iy);
                    interruptible_sleep(state, *smooth_ms / steps).await?;
                }
            } else {
                state.input.move_mouse(*x, *y)?;
                state.safety.record_synthetic_cursor(*x, *y);
            }
            Ok(None)
        }
        ActionStep::Hover { x, y, duration_ms } => {
            if batch_target_process.is_some() || batch_target_app.is_some() {
                verify_pointer_target(
                    state,
                    *x,
                    *y,
                    batch_target_process,
                    batch_target_app,
                    has_valid_approval,
                )?;
            }
            state.input.move_mouse(*x, *y)?;
            state.safety.record_synthetic_cursor(*x, *y);
            interruptible_sleep(state, *duration_ms).await?;
            Ok(None)
        }
        ActionStep::Click { x, y } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            *batch_focused_target = None;
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "left", 1)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::RClick { x, y } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "right", 1)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::DblClick { x, y } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "left", 2)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::TripleClick { x, y } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "left", 3)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::MouseDown { x, y, button } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.input.mouse_button(*x, *y, button, true)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::MouseUp { x, y, button } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.input.mouse_button(*x, *y, button, false)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::Drag {
            from_x,
            from_y,
            to_x,
            to_y,
            duration_ms,
        } => {
            verify_pointer_target(
                state,
                *from_x,
                *from_y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            verify_pointer_target(
                state,
                *to_x,
                *to_y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.input.mouse_button(*from_x, *from_y, "left", true)?;
            state.safety.record_synthetic_cursor(*from_x, *from_y);
            let steps = (*duration_ms / 12).clamp(5, 30);
            for i in 1..=steps {
                if state.safety.is_stopped() {
                    state.input.release_all_held();
                    return Err("Interrupted by emergency stop".to_string());
                }
                let t = i as f32 / steps as f32;
                let ix = (*from_x as f32 + (*to_x - *from_x) as f32 * t).round() as i32;
                let iy = (*from_y as f32 + (*to_y - *from_y) as f32 * t).round() as i32;
                state.input.move_mouse(ix, iy)?;
                state.safety.record_synthetic_cursor(ix, iy);
                interruptible_sleep(state, (*duration_ms / steps).max(4)).await?;
            }
            state.input.mouse_button(*to_x, *to_y, "left", false)?;
            state.safety.record_synthetic_cursor(*to_x, *to_y);
            Ok(None)
        }
        ActionStep::Scroll { x, y, delta } => {
            verify_pointer_target(
                state,
                *x,
                *y,
                batch_target_process,
                batch_target_app,
                has_valid_approval,
            )?;
            state.input.scroll(*x, *y, *delta)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::Type {
            text,
            enter,
            target_app,
            target_process,
        } => {
            let eff_proc = target_process.as_deref().or(batch_target_process);
            let eff_app = target_app.as_deref().or(batch_target_app);
            let mut expected_target = *batch_focused_target;
            verify_input_target(
                state,
                eff_app,
                eff_proc,
                &mut expected_target,
                has_valid_approval,
            )?;
            let chars: Vec<char> = text.chars().collect();
            for chunk in chars.chunks(16) {
                if state.safety.is_stopped() {
                    return Err("Interrupted by emergency stop".to_string());
                }
                check_auth_epoch(state, auth_epoch)?;
                let pinned = verify_input_target(
                    state,
                    eff_app,
                    eff_proc,
                    &mut expected_target,
                    has_valid_approval,
                )?;
                let s: String = chunk.iter().collect();
                let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
                state.input.type_text(&s)?;
                drop(_pin);
                check_hook_swallowed_after_injection(state)?;
            }
            if *enter && !state.safety.is_stopped() {
                check_auth_epoch(state, auth_epoch)?;
                let pinned = verify_input_target(
                    state,
                    eff_app,
                    eff_proc,
                    &mut expected_target,
                    has_valid_approval,
                )?;
                let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
                state.input.press_combo("enter")?;
                drop(_pin);
                check_hook_swallowed_after_injection(state)?;
            }
            *batch_focused_target = expected_target;
            Ok(None)
        }
        ActionStep::Paste {
            text,
            enter,
            restore_clipboard,
            target_app,
            target_process,
        } => {
            let eff_proc = target_process.as_deref().or(batch_target_process);
            let eff_app = target_app.as_deref().or(batch_target_app);
            let mut expected_target = *batch_focused_target;
            verify_input_target(
                state,
                eff_app,
                eff_proc,
                &mut expected_target,
                has_valid_approval,
            )?;
            let prev = if *restore_clipboard {
                state
                    .input
                    .get_clipboard_text()
                    .ok()
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
            state.input.set_clipboard_text(text)?;
            let mut clip_guard = ClipboardRestoreGuard {
                input: state.input.as_ref().as_ref(),
                previous: prev,
                active: *restore_clipboard,
            };
            interruptible_sleep(state, 6).await?;
            check_auth_epoch(state, auth_epoch)?;
            let pinned = verify_input_target(
                state,
                eff_app,
                eff_proc,
                &mut expected_target,
                has_valid_approval,
            )?;
            let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
            state.input.press_combo("ctrl+v")?;
            drop(_pin);
            check_hook_swallowed_after_injection(state)?;
            if *enter {
                interruptible_sleep(state, 6).await?;
                check_auth_epoch(state, auth_epoch)?;
                let pinned = verify_input_target(
                    state,
                    eff_app,
                    eff_proc,
                    &mut expected_target,
                    has_valid_approval,
                )?;
                let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
                state.input.press_combo("enter")?;
                drop(_pin);
                check_hook_swallowed_after_injection(state)?;
            }
            if clip_guard.active {
                let _ = interruptible_sleep(state, 20).await;
                if let Some(ref old) = clip_guard.previous {
                    let _ = state.input.set_clipboard_text(old);
                } else {
                    let _ = state.input.clear_clipboard();
                }
                clip_guard.active = false;
            }
            *batch_focused_target = expected_target;
            Ok(None)
        }
        ActionStep::Press {
            combo,
            target_app,
            target_process,
        } => {
            let eff_proc = target_process.as_deref().or(batch_target_process);
            let eff_app = target_app.as_deref().or(batch_target_app);
            let mut expected_target = *batch_focused_target;
            let pinned = verify_input_target(
                state,
                eff_app,
                eff_proc,
                &mut expected_target,
                has_valid_approval,
            )?;
            *batch_focused_target = expected_target;
            let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
            state.input.press_combo(combo)?;
            drop(_pin);
            check_hook_swallowed_after_injection(state)?;
            Ok(None)
        }
        ActionStep::KeyDown {
            key,
            target_app,
            target_process,
        } => {
            let eff_proc = target_process.as_deref().or(batch_target_process);
            let eff_app = target_app.as_deref().or(batch_target_app);
            let mut expected_target = *batch_focused_target;
            let pinned = verify_input_target(
                state,
                eff_app,
                eff_proc,
                &mut expected_target,
                has_valid_approval,
            )?;
            *batch_focused_target = expected_target;
            let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
            state.input.key_event(key, true)?;
            drop(_pin);
            check_hook_swallowed_after_injection(state)?;
            Ok(None)
        }
        ActionStep::KeyUp {
            key,
            target_app,
            target_process,
        } => {
            let eff_proc = target_process.as_deref().or(batch_target_process);
            let eff_app = target_app.as_deref().or(batch_target_app);
            let mut expected_target = *batch_focused_target;
            let pinned = verify_input_target(
                state,
                eff_app,
                eff_proc,
                &mut expected_target,
                has_valid_approval,
            )?;
            *batch_focused_target = expected_target;
            let _pin = PinnedKbGuard::activate(pinned.hwnd, pinned.pid);
            state.input.key_event(key, false)?;
            drop(_pin);
            check_hook_swallowed_after_injection(state)?;
            Ok(None)
        }
        ActionStep::WaitMotion { timeout_ms } => {
            let w = watch_internal(
                state,
                WatchRequest {
                    event: WatchEvent::Motion,
                    timeout_ms: *timeout_ms,
                    quiet_ms: 80,
                    min_changed_ratio: 0.002,
                    region: None,
                },
            )
            .await?;
            Ok(Some(format!("matched={} in {}ms", w.matched, w.elapsed_ms)))
        }
        ActionStep::WaitSettle {
            quiet_ms,
            timeout_ms,
        } => {
            let w = watch_internal(
                state,
                WatchRequest {
                    event: WatchEvent::Settle,
                    timeout_ms: *timeout_ms,
                    quiet_ms: *quiet_ms,
                    min_changed_ratio: 0.002,
                    region: None,
                },
            )
            .await?;
            Ok(Some(format!("settled={} in {}ms", w.matched, w.elapsed_ms)))
        }
        ActionStep::WaitRegionChange { region, timeout_ms } => {
            let w = watch_internal(
                state,
                WatchRequest {
                    event: WatchEvent::RegionChange,
                    timeout_ms: *timeout_ms,
                    quiet_ms: 80,
                    min_changed_ratio: 0.001,
                    region: Some(*region),
                },
            )
            .await?;
            Ok(Some(format!("matched={} in {}ms", w.matched, w.elapsed_ms)))
        }
        ActionStep::Sleep { ms } => {
            interruptible_sleep(state, (*ms).min(15_000)).await?;
            Ok(None)
        }
        ActionStep::HudAnnotate {
            rect,
            label,
            color,
            ttl_ms,
        } => {
            state
                .hud
                .annotate(*rect, label.clone(), color.clone(), *ttl_ms);
            Ok(None)
        }
        ActionStep::HudClear => {
            state.hud.clear();
            Ok(None)
        }
    }
}

fn summary_excerpt(raw: &str, max_chars: usize) -> String {
    let total = raw.chars().count();
    if total <= max_chars {
        raw.to_string()
    } else {
        let head: String = raw.chars().take(max_chars).collect();
        format!("{head}... ({total} chars)")
    }
}

/// Builds a complete, structured, immutable preview of every action step for human Admins.
pub fn preview_action_steps(steps: &[ActionStep]) -> Vec<ApprovalStepPreview> {
    let mut held_keys: Vec<String> = Vec::new();
    let mut out = Vec::with_capacity(steps.len());
    for (index, step) in steps.iter().enumerate() {
        let op = step_name(step);
        let (sensitive, summary, details) = match step {
            ActionStep::Focus { app } => (
                false,
                format!("focus app={app:?}"),
                serde_json::json!({ "app": app }),
            ),
            ActionStep::Launch { command, args } => (
                true,
                format!("launch command={command:?} args={args:?}"),
                serde_json::json!({ "command": command, "args": args }),
            ),
            ActionStep::Minimize { app } => (
                false,
                format!("minimize app={app:?}"),
                serde_json::json!({ "app": app }),
            ),
            ActionStep::Maximize { app } => (
                false,
                format!("maximize app={app:?}"),
                serde_json::json!({ "app": app }),
            ),
            ActionStep::Restore { app } => (
                false,
                format!("restore app={app:?}"),
                serde_json::json!({ "app": app }),
            ),
            ActionStep::CloseWindow { app } => (
                true,
                format!("close_window app={app:?}"),
                serde_json::json!({ "app": app }),
            ),
            ActionStep::Move { x, y, smooth_ms } => (
                false,
                format!("move ({x}, {y}) smooth_ms={smooth_ms}"),
                serde_json::json!({ "x": x, "y": y, "smooth_ms": smooth_ms }),
            ),
            ActionStep::Hover { x, y, duration_ms } => (
                false,
                format!("hover ({x}, {y}) duration_ms={duration_ms}"),
                serde_json::json!({ "x": x, "y": y, "duration_ms": duration_ms }),
            ),
            ActionStep::Click { x, y } => (
                false,
                format!("click ({x}, {y})"),
                serde_json::json!({ "x": x, "y": y }),
            ),
            ActionStep::RClick { x, y } => (
                false,
                format!("rclick ({x}, {y})"),
                serde_json::json!({ "x": x, "y": y }),
            ),
            ActionStep::DblClick { x, y } => (
                false,
                format!("dblclick ({x}, {y})"),
                serde_json::json!({ "x": x, "y": y }),
            ),
            ActionStep::TripleClick { x, y } => (
                false,
                format!("triple_click ({x}, {y})"),
                serde_json::json!({ "x": x, "y": y }),
            ),
            ActionStep::MouseDown { x, y, button } => (
                false,
                format!("mouse_down ({x}, {y}) button={button}"),
                serde_json::json!({ "x": x, "y": y, "button": button }),
            ),
            ActionStep::MouseUp { x, y, button } => (
                false,
                format!("mouse_up ({x}, {y}) button={button}"),
                serde_json::json!({ "x": x, "y": y, "button": button }),
            ),
            ActionStep::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                duration_ms,
            } => (
                false,
                format!("drag ({from_x}, {from_y}) -> ({to_x}, {to_y}) duration_ms={duration_ms}"),
                serde_json::json!({
                    "from_x": from_x, "from_y": from_y,
                    "to_x": to_x, "to_y": to_y,
                    "duration_ms": duration_ms
                }),
            ),
            ActionStep::Scroll { x, y, delta } => (
                false,
                format!("scroll ({x}, {y}) delta={delta}"),
                serde_json::json!({ "x": x, "y": y, "delta": delta }),
            ),
            ActionStep::Type {
                text,
                enter,
                target_app,
                target_process,
            } => {
                let text_len = text.chars().count();
                let text_bytes = text.len();
                let text_sha256 = sha256_hex(text.as_bytes());
                let excerpt = summary_excerpt(text, 80);
                (
                    true,
                    format!("type text={excerpt:?} enter={enter}"),
                    serde_json::json!({
                        "text": text,
                        "text_len": text_len,
                        "text_bytes": text_bytes,
                        "text_sha256": text_sha256,
                        "truncated": false,
                        "enter": enter,
                        "target_app": target_app,
                        "target_process": target_process
                    }),
                )
            }
            ActionStep::Paste {
                text,
                enter,
                restore_clipboard,
                target_app,
                target_process,
            } => {
                let text_len = text.chars().count();
                let text_bytes = text.len();
                let text_sha256 = sha256_hex(text.as_bytes());
                let excerpt = summary_excerpt(text, 80);
                (
                    true,
                    format!("paste text={excerpt:?} enter={enter}"),
                    serde_json::json!({
                        "text": text,
                        "text_len": text_len,
                        "text_bytes": text_bytes,
                        "text_sha256": text_sha256,
                        "truncated": false,
                        "enter": enter,
                        "restore_clipboard": restore_clipboard,
                        "target_app": target_app,
                        "target_process": target_process
                    }),
                )
            }
            ActionStep::Press {
                combo,
                target_app,
                target_process,
            } => {
                let destructive = SafetyGuard::is_destructive_combo(combo)
                    || SafetyGuard::is_destructive_with_held(&held_keys, combo)
                    || SafetyGuard::is_system_shell_combo(combo)
                    || SafetyGuard::is_system_shell_with_held(&held_keys, combo);
                (
                    destructive,
                    format!("press combo={combo:?}"),
                    serde_json::json!({
                        "combo": combo,
                        "held_keys": held_keys,
                        "destructive": destructive,
                        "target_app": target_app,
                        "target_process": target_process
                    }),
                )
            }
            ActionStep::KeyDown {
                key,
                target_app,
                target_process,
            } => {
                let destructive = SafetyGuard::is_destructive_with_held(&held_keys, key)
                    || SafetyGuard::is_system_shell_with_held(&held_keys, key);
                let ck = SafetyGuard::canonical_key(key);
                if !held_keys.contains(&ck) {
                    held_keys.push(ck);
                }
                (
                    destructive,
                    format!("key_down key={key:?}"),
                    serde_json::json!({
                        "key": key,
                        "destructive": destructive,
                        "target_app": target_app,
                        "target_process": target_process
                    }),
                )
            }
            ActionStep::KeyUp {
                key,
                target_app,
                target_process,
            } => {
                let ck = SafetyGuard::canonical_key(key);
                held_keys.retain(|k| k != &ck);
                (
                    false,
                    format!("key_up key={key:?}"),
                    serde_json::json!({
                        "key": key,
                        "target_app": target_app,
                        "target_process": target_process
                    }),
                )
            }
            ActionStep::WaitMotion { timeout_ms } => (
                false,
                format!("wait_motion timeout_ms={timeout_ms}"),
                serde_json::json!({ "timeout_ms": timeout_ms }),
            ),
            ActionStep::WaitSettle {
                quiet_ms,
                timeout_ms,
            } => (
                false,
                format!("wait_settle quiet_ms={quiet_ms} timeout_ms={timeout_ms}"),
                serde_json::json!({ "quiet_ms": quiet_ms, "timeout_ms": timeout_ms }),
            ),
            ActionStep::WaitRegionChange { region, timeout_ms } => (
                false,
                format!(
                    "wait_region_change ({},{},{},{}) timeout_ms={timeout_ms}",
                    region.x, region.y, region.w, region.h
                ),
                serde_json::json!({ "region": region, "timeout_ms": timeout_ms }),
            ),
            ActionStep::Sleep { ms } => (
                false,
                format!("sleep ms={ms}"),
                serde_json::json!({ "ms": ms }),
            ),
            ActionStep::HudAnnotate {
                rect,
                label,
                color,
                ttl_ms,
            } => (
                false,
                format!("hud_annotate label={label:?}"),
                serde_json::json!({ "rect": rect, "label": label, "color": color, "ttl_ms": ttl_ms }),
            ),
            ActionStep::HudClear => (false, "hud_clear".to_string(), serde_json::json!({})),
        };
        out.push(ApprovalStepPreview {
            index,
            op,
            sensitive,
            summary,
            details,
        });
    }
    out
}

pub fn summarize_approval_steps(previews: &[ApprovalStepPreview]) -> String {
    let joined = previews
        .iter()
        .map(|p| p.summary.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    if joined.chars().count() <= 240 {
        joined
    } else {
        let mut s: String = joined.chars().take(237).collect();
        s.push_str("...");
        s
    }
}

pub fn step_name(step: &ActionStep) -> String {
    match step {
        ActionStep::Focus { .. } => "focus",
        ActionStep::Launch { .. } => "launch",
        ActionStep::Minimize { .. } => "minimize",
        ActionStep::Maximize { .. } => "maximize",
        ActionStep::Restore { .. } => "restore",
        ActionStep::CloseWindow { .. } => "close_window",
        ActionStep::Move { .. } => "move",
        ActionStep::Hover { .. } => "hover",
        ActionStep::Click { .. } => "click",
        ActionStep::RClick { .. } => "rclick",
        ActionStep::DblClick { .. } => "dblclick",
        ActionStep::TripleClick { .. } => "triple_click",
        ActionStep::MouseDown { .. } => "mouse_down",
        ActionStep::MouseUp { .. } => "mouse_up",
        ActionStep::Drag { .. } => "drag",
        ActionStep::Scroll { .. } => "scroll",
        ActionStep::Type { .. } => "type",
        ActionStep::Paste { .. } => "paste",
        ActionStep::Press { .. } => "press",
        ActionStep::KeyDown { .. } => "key_down",
        ActionStep::KeyUp { .. } => "key_up",
        ActionStep::WaitMotion { .. } => "wait_motion",
        ActionStep::WaitSettle { .. } => "wait_settle",
        ActionStep::WaitRegionChange { .. } => "wait_region_change",
        ActionStep::Sleep { .. } => "sleep",
        ActionStep::HudAnnotate { .. } => "hud_annotate",
        ActionStep::HudClear => "hud_clear",
    }
    .to_string()
}

fn is_mutating_step(step: &ActionStep) -> bool {
    !matches!(
        step,
        ActionStep::WaitMotion { .. }
            | ActionStep::WaitSettle { .. }
            | ActionStep::WaitRegionChange { .. }
            | ActionStep::Sleep { .. }
            | ActionStep::HudAnnotate { .. }
            | ActionStep::HudClear
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn preview_preserves_full_untruncated_type_and_paste_payloads() {
        let long_paste: String = (0..5000)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        let long_type: String = (0..3000)
            .map(|i| char::from(b'A' + (i % 26) as u8))
            .collect();
        let steps = vec![
            ActionStep::Paste {
                text: long_paste.clone(),
                enter: false,
                restore_clipboard: true,
                target_app: None,
                target_process: None,
            },
            ActionStep::Type {
                text: long_type.clone(),
                enter: true,
                target_app: None,
                target_process: None,
            },
        ];

        let previews = preview_action_steps(&steps);
        assert_eq!(previews.len(), 2);

        let p0 = &previews[0];
        assert!(p0.sensitive);
        assert_eq!(p0.details["text"].as_str(), Some(long_paste.as_str()));
        assert_eq!(p0.details["text_len"].as_u64(), Some(5000));
        assert_eq!(p0.details["text_bytes"].as_u64(), Some(5000));
        assert_eq!(p0.details["truncated"].as_bool(), Some(false));
        let h0 = p0.details["text_sha256"].as_str().unwrap();
        assert_eq!(h0.len(), 64);
        assert_eq!(h0, sha256_hex(long_paste.as_bytes()));

        let p1 = &previews[1];
        assert!(p1.sensitive);
        assert_eq!(p1.details["text"].as_str(), Some(long_type.as_str()));
        assert_eq!(p1.details["text_len"].as_u64(), Some(3000));
        assert_eq!(p1.details["text_bytes"].as_u64(), Some(3000));
        assert_eq!(p1.details["truncated"].as_bool(), Some(false));
        let h1 = p1.details["text_sha256"].as_str().unwrap();
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, sha256_hex(long_type.as_bytes()));
    }

    struct MockInput;
    impl crate::platform::InputBackend for MockInput {
        fn get_cursor_pos(&self) -> (i32, i32) {
            (0, 0)
        }
        fn is_escape_pressed(&self) -> bool {
            false
        }
        fn move_mouse(&self, _x: i32, _y: i32) -> Result<(), String> {
            Ok(())
        }
        fn mouse_button(&self, _x: i32, _y: i32, _button: &str, _down: bool) -> Result<(), String> {
            Ok(())
        }
        fn click(&self, _x: i32, _y: i32, _button: &str, _count: u32) -> Result<(), String> {
            Ok(())
        }
        fn scroll(&self, _x: i32, _y: i32, _delta: i32) -> Result<(), String> {
            Ok(())
        }
        fn type_text(&self, _text: &str) -> Result<(), String> {
            Ok(())
        }
        fn press_combo(&self, _combo: &str) -> Result<(), String> {
            Ok(())
        }
        fn key_event(&self, _key: &str, _down: bool) -> Result<(), String> {
            Ok(())
        }
        fn get_clipboard_text(&self) -> Result<String, String> {
            Ok(String::new())
        }
        fn set_clipboard_text(&self, _text: &str) -> Result<(), String> {
            Ok(())
        }
        fn release_all_held(&self) {}
    }

    struct CountingA11y {
        close_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl crate::platform::A11yBackend for CountingA11y {
        fn list_displays(&self) -> Vec<machdive_core::protocol::DisplayInfo> {
            Vec::new()
        }
        fn list_windows(&self) -> Vec<machdive_core::protocol::WindowInfo> {
            Vec::new()
        }
        fn list_elements(
            &self,
            _app_filter: Option<&str>,
            _max_items: usize,
        ) -> Vec<machdive_core::protocol::UiElement> {
            Vec::new()
        }
        fn focus_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn minimize_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn maximize_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn restore_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn close_window(&self, _app: &str) -> Result<(), String> {
            self.close_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn launch_app(&self, _command: &str, _args: &[String]) -> Result<(), String> {
            Ok(())
        }
    }

    struct NoopHud;
    impl crate::platform::HudBackend for NoopHud {
        fn set_enabled(&self, _enabled: bool) {}
        fn is_enabled(&self) -> bool {
            false
        }
        fn annotate(&self, _rect: Rect, _label: String, _color: String, _ttl_ms: u64) {}
        fn click_ripple(&self, _x: i32, _y: i32) {}
        fn clear(&self) {}
    }

    fn make_test_state(
        audit_path: PathBuf,
        close_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> AppState {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
        use std::sync::Arc;
        let audit = Arc::new(machdive_core::audit::AuditLog::new_strict(64, audit_path).unwrap());
        let (voice_tx, _) = tokio::sync::broadcast::channel(8);
        AppState {
            started_at: Instant::now(),
            port: 0,
            tokens: Arc::new(machdive_core::security::SessionTokenStore::new(
                "sid".into(),
                "obs".into(),
                "op".into(),
                "adm".into(),
                "ref".into(),
                3600,
                7200,
            )),
            approvals: Arc::new(machdive_core::security::ApprovalStore::new()),
            idempotency: Arc::new(machdive_core::idempotency::IdempotencyStore::default()),
            idempotency_waiters: Arc::new(
                parking_lot::Mutex::new(std::collections::HashMap::new()),
            ),
            audit,
            strict_audit: true,
            strict_tx_mutex: Arc::new(tokio::sync::Mutex::new(())),
            session_transition_mutex: Arc::new(tokio::sync::Mutex::new(())),
            rotate_post_commit_hook: Arc::new(parking_lot::RwLock::new(None)),
            conversation: Arc::new(machdive_core::voice::ConversationStore::new()),
            voice_tx,
            ws_voice_subscribers: Arc::new(AtomicUsize::new(0)),
            limiter: Arc::new(machdive_core::security::TokenBucketLimiter::new()),
            launch_policy: Arc::new(machdive_core::security::LaunchPolicy::new(Vec::new())),
            target_fps: 30,
            capture_opts: crate::platform::CaptureOptions::default(),
            idle_stop_secs: 0,
            ring: Arc::new(machdive_core::ring_buffer::VideoRingBuffer::new(8)),
            input: Arc::new(Box::new(MockInput)),
            a11y: Arc::new(Box::new(CountingA11y { close_calls })),
            hud: Arc::new(Box::new(NoopHud)),
            safety: Arc::new(SafetyGuard::new()),
            events: Arc::new(machdive_core::events::EventTimeline::new(16)),
            window_cache: Arc::new(parking_lot::RwLock::new(
                crate::daemon::CachedWindows::default(),
            )),
            window_refresh_lock: Arc::new(parking_lot::Mutex::new(())),
            frame_cache: Arc::new(parking_lot::RwLock::new(
                crate::daemon::PreEncodedCache::default(),
            )),
            frame_notify: Arc::new(tokio::sync::Notify::new()),
            observe_wake: Arc::new((parking_lot::Mutex::new(()), parking_lot::Condvar::new())),
            stream_wake: Arc::new((parking_lot::Mutex::new(()), parking_lot::Condvar::new())),
            stream_notify: Arc::new(tokio::sync::Notify::new()),
            ws_stream_subscribers: Arc::new(AtomicUsize::new(0)),
            ws_delta_subscribers: Arc::new(AtomicUsize::new(0)),
            active_ws_live_clients: Arc::new(AtomicUsize::new(0)),
            active_mjpeg_clients: Arc::new(AtomicUsize::new(0)),
            epoch_transition_lock: Arc::new(parking_lot::Mutex::new(())),
            last_observe_ms: Arc::new(AtomicU64::new(0)),
            capture_healthy: Arc::new(AtomicBool::new(true)),
            capture_errors: Arc::new(AtomicU64::new(0)),
            privacy_healthy: Arc::new(AtomicBool::new(true)),
            privacy_errors: Arc::new(AtomicU64::new(0)),
            privacy_suppressed_frames: Arc::new(AtomicU64::new(0)),
            privacy_last_error: Arc::new(parking_lot::RwLock::new(None)),
            privacy_mask_updated_ms: Arc::new(AtomicU64::new(
                crate::daemon::session::now_epoch_ms(),
            )),
            privacy_transition_lock: Arc::new(parking_lot::Mutex::new(())),
            privacy_publishing_paused: Arc::new(AtomicBool::new(false)),
            capture_active: Arc::new(AtomicBool::new(false)),
            capture_wanted: Arc::new(AtomicBool::new(false)),
            capture_state: Arc::new(parking_lot::RwLock::new("idle".into())),
            capture_backend_name: Arc::new(parking_lot::RwLock::new("mock".into())),
            wgc_border_hidden: Arc::new(AtomicBool::new(false)),
            last_capture_error: Arc::new(parking_lot::RwLock::new(None)),
            last_capture_activity_ms: Arc::new(AtomicU64::new(0)),
            last_wake_ms: Arc::new(parking_lot::RwLock::new(0.0)),
            active_capture_leases: Arc::new(AtomicUsize::new(0)),
            capture_wake: Arc::new((parking_lot::Mutex::new(()), parking_lot::Condvar::new())),
            act_mutex: Arc::new(tokio::sync::Mutex::new(())),
            clip_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            managed_clips_dir: std::env::temp_dir(),
            allow_arbitrary_clip_paths: false,
            clip_retention_secs: 0,
            shutdown: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            backend_name: "mock".into(),
            session_path: std::env::temp_dir().join("machdive_unused_test_session.json"),
            session_fault_mode: Arc::new(parking_lot::RwLock::new(
                crate::daemon::session::SessionFaultMode::None,
            )),
            session_persistence_degraded: Arc::new(AtomicBool::new(false)),
            ipc_path: parking_lot::RwLock::new(None),
        }
    }

    pub(crate) fn test_state_for_privacy(
        a11y: std::sync::Arc<Box<dyn crate::platform::A11yBackend>>,
    ) -> AppState {
        let dir = std::env::temp_dir().join(format!(
            "machdive_privacy_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let audit_path = dir.join("audit.jsonl");
        let mut st = make_test_state(
            audit_path,
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        st.a11y = a11y;
        st
    }

    #[tokio::test]
    async fn wal_crash_window_intent_fail_preserves_approval_and_finalize_fail_blocks_duplicate() {
        use machdive_core::audit::AuditFaultMode;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "machdive_f13_crash_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let audit_path = dir.join("strict_wal.jsonl");
        let close_calls = Arc::new(AtomicUsize::new(0));
        let state = make_test_state(audit_path, close_calls.clone());

        let steps = vec![ActionStep::CloseWindow {
            app: "Notepad".into(),
        }];
        let fp = machdive_core::security::steps_fingerprint(&steps);
        let previews = preview_action_steps(&steps);
        state
            .approvals
            .register_hud_bound_request(
                "req_f13".into(),
                fp.clone(),
                "close".into(),
                "test".into(),
                previews,
                60,
                state.tokens.token_epoch(),
                "test-f13-summary-hash".into(),
                false,
            )
            .unwrap();
        let decided = state
            .approvals
            .decide("req_f13", true, "tok_f13_valid".into())
            .unwrap();
        let tok = decided.approval_token.unwrap();

        // 1. FailIntentWrite: 0 steps executed, approval token MUST stay unconsumed.
        state.audit.set_fault_mode(AuditFaultMode::FailIntentWrite);
        let req_fail_intent = ActBatchRequest {
            steps: steps.clone(),
            verify_change: false,
            allow_destructive: false,
            approval_token: Some(tok.clone()),
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("intent-fail-key".into()),
            target_process: None,
            target_app: None,
        };
        let err1 = act_internal(&state, req_fail_intent, Role::Operator)
            .await
            .unwrap_err();
        assert!(matches!(err1, ActValidationError::ServiceUnavailable(_)));
        assert_eq!(close_calls.load(Ordering::SeqCst), 0);
        assert!(state.approvals.verify_unconsumed(&tok, &fp).is_ok());

        // 2. SimulateCrashAfterIntent on fresh clean state: executes ONCE, returns FinalizationFailed,
        //    and replaying the same idempotency_key returns FinalizationFailed WITHOUT re-executing.
        let dir2 = std::env::temp_dir().join(format!(
            "machdive_f13_fin_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let close_calls2 = Arc::new(AtomicUsize::new(0));
        let state2 = make_test_state(dir2.join("strict_wal.jsonl"), close_calls2.clone());
        state2
            .audit
            .set_fault_mode(AuditFaultMode::SimulateCrashAfterIntent);
        let req_crash = ActBatchRequest {
            steps,
            verify_change: false,
            allow_destructive: true,
            approval_token: None,
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("crash-key-1".into()),
            target_process: None,
            target_app: None,
        };
        let err2 = act_internal(&state2, req_crash.clone(), Role::Admin)
            .await
            .unwrap_err();
        match err2 {
            ActValidationError::AuditFinalizationFailed { executed_steps, .. } => {
                assert_eq!(executed_steps, 1);
            }
            other => panic!("Expected AuditFinalizationFailed, got {other:?}"),
        }
        assert_eq!(close_calls2.load(Ordering::SeqCst), 1);

        // Replay MUST NOT re-execute the action.
        let err3 = act_internal(&state2, req_crash, Role::Admin)
            .await
            .unwrap_err();
        assert!(matches!(
            err3,
            ActValidationError::AuditFinalizationFailed { .. }
        ));
        assert_eq!(close_calls2.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    struct RecordingInput {
        typed: std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
        pasted: std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
        combos: std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
    }
    impl crate::platform::InputBackend for RecordingInput {
        fn get_cursor_pos(&self) -> (i32, i32) {
            (100, 100)
        }
        fn is_escape_pressed(&self) -> bool {
            false
        }
        fn move_mouse(&self, _x: i32, _y: i32) -> Result<(), String> {
            Ok(())
        }
        fn mouse_button(&self, _x: i32, _y: i32, _button: &str, _down: bool) -> Result<(), String> {
            Ok(())
        }
        fn click(&self, _x: i32, _y: i32, _button: &str, _count: u32) -> Result<(), String> {
            Ok(())
        }
        fn scroll(&self, _x: i32, _y: i32, _delta: i32) -> Result<(), String> {
            Ok(())
        }
        fn type_text(&self, text: &str) -> Result<(), String> {
            self.typed.lock().push(text.to_string());
            Ok(())
        }
        fn press_combo(&self, combo: &str) -> Result<(), String> {
            self.combos.lock().push(combo.to_string());
            Ok(())
        }
        fn key_event(&self, _key: &str, _down: bool) -> Result<(), String> {
            Ok(())
        }
        fn get_clipboard_text(&self) -> Result<String, String> {
            Ok("prev_clip".into())
        }
        fn set_clipboard_text(&self, text: &str) -> Result<(), String> {
            self.pasted.lock().push(text.to_string());
            Ok(())
        }
        fn release_all_held(&self) {}
    }

    struct DynamicWindowA11y {
        fg_hwnd: std::sync::Arc<std::sync::atomic::AtomicU64>,
        windows: std::sync::Arc<parking_lot::RwLock<Vec<machdive_core::protocol::WindowInfo>>>,
        switch_on_list_after: Option<(usize, u64)>,
        list_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl crate::platform::A11yBackend for DynamicWindowA11y {
        fn foreground_hwnd_id(&self) -> u64 {
            self.fg_hwnd.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn list_displays(&self) -> Vec<machdive_core::protocol::DisplayInfo> {
            Vec::new()
        }
        fn list_windows(&self) -> Vec<machdive_core::protocol::WindowInfo> {
            let n = self
                .list_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if let Some((threshold, new_hwnd)) = self.switch_on_list_after {
                if n >= threshold {
                    self.fg_hwnd
                        .store(new_hwnd, std::sync::atomic::Ordering::SeqCst);
                }
            }
            self.windows.read().clone()
        }
        fn list_elements(
            &self,
            _app_filter: Option<&str>,
            _max_items: usize,
        ) -> Vec<machdive_core::protocol::UiElement> {
            Vec::new()
        }
        fn focus_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn minimize_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn maximize_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn restore_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn close_window(&self, _app: &str) -> Result<(), String> {
            Ok(())
        }
        fn launch_app(&self, _command: &str, _args: &[String]) -> Result<(), String> {
            Ok(())
        }
    }

    fn mk_win(
        hwnd: u64,
        title: &str,
        proc_name: &str,
        fg: bool,
    ) -> machdive_core::protocol::WindowInfo {
        machdive_core::protocol::WindowInfo {
            id: hwnd,
            title: title.into(),
            process_name: proc_name.into(),
            pid: 1000,
            bounds: Rect::new(0, 0, 800, 600),
            is_foreground: fg,
            is_minimized: false,
        }
    }

    #[tokio::test]
    async fn p0_text_injection_gate_blocks_privacy_mismatch_and_mid_step_focus_change() {
        use std::sync::atomic::{AtomicU64, AtomicUsize};
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "machdive_p0_gate_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let mut state = make_test_state(dir.join("audit.jsonl"), Arc::new(AtomicUsize::new(0)));
        let typed = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let pasted = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let combos = Arc::new(parking_lot::Mutex::new(Vec::new()));
        state.input = Arc::new(Box::new(RecordingInput {
            typed: typed.clone(),
            pasted: pasted.clone(),
            combos: combos.clone(),
        }));

        let fg_hwnd = Arc::new(AtomicU64::new(10));
        let windows = Arc::new(parking_lot::RwLock::new(vec![
            mk_win(10, "Bitwarden Vault", "Bitwarden.exe", true),
            mk_win(20, "Notes - Notepad", "notepad.exe", false),
        ]));
        state.a11y = Arc::new(Box::new(DynamicWindowA11y {
            fg_hwnd: fg_hwnd.clone(),
            windows: windows.clone(),
            switch_on_list_after: None,
            list_calls: Arc::new(AtomicUsize::new(0)),
        }));

        let cur_epoch = state.tokens.token_epoch();
        // 1. Privacy-blocked foreground rejects Type and Paste with zero injection.
        let mut pinned = None;
        let err_type = execute_single_step(
            &state,
            &ActionStep::Type {
                text: "secret".into(),
                enter: false,
                target_app: None,
                target_process: None,
            },
            None,
            &mut pinned,
            cur_epoch,
            None,
            None,
            false,
        )
        .await;
        assert!(err_type.unwrap_err().contains("privacy-protected"));
        let err_paste = execute_single_step(
            &state,
            &ActionStep::Paste {
                text: "secret".into(),
                enter: false,
                restore_clipboard: true,
                target_app: None,
                target_process: None,
            },
            None,
            &mut pinned,
            cur_epoch,
            None,
            None,
            false,
        )
        .await;
        assert!(err_paste.unwrap_err().contains("privacy-protected"));
        assert!(typed.lock().is_empty());
        assert!(pasted.lock().is_empty());

        // 2. Non-blocked foreground with mismatched target_process / target_app is rejected.
        fg_hwnd.store(20, std::sync::atomic::Ordering::SeqCst);
        let mut pinned2 = None;
        let err_proc = execute_single_step(
            &state,
            &ActionStep::Type {
                text: "hello".into(),
                enter: false,
                target_app: None,
                target_process: Some("code.exe".into()),
            },
            None,
            &mut pinned2,
            cur_epoch,
            None,
            None,
            false,
        )
        .await;
        assert!(err_proc.unwrap_err().contains("target_process"));
        assert!(typed.lock().is_empty());

        // 3. Matching non-blocked foreground succeeds cleanly.
        let mut pinned3 = None;
        let ok_type = execute_single_step(
            &state,
            &ActionStep::Type {
                text: "hello world".into(),
                enter: false,
                target_app: Some("Notepad".into()),
                target_process: Some("notepad.exe".into()),
            },
            None,
            &mut pinned3,
            cur_epoch,
            None,
            None,
            false,
        )
        .await;
        assert!(ok_type.is_ok());
        assert_eq!(typed.lock().join(""), "hello world");

        // 4. Mid-typing focus change aborts chunk 2+ immediately.
        typed.lock().clear();
        fg_hwnd.store(20, std::sync::atomic::Ordering::SeqCst);
        state.a11y = Arc::new(Box::new(DynamicWindowA11y {
            fg_hwnd: fg_hwnd.clone(),
            windows: windows.clone(),
            switch_on_list_after: Some((2, 10)),
            list_calls: Arc::new(AtomicUsize::new(0)),
        }));
        let mut pinned4 = None;
        let err_switch = execute_single_step(
            &state,
            &ActionStep::Type {
                text: "abcdefghijklmnopqrstuvwxyz0123456789".into(),
                enter: true,
                target_app: Some("Notepad".into()),
                target_process: Some("notepad.exe".into()),
            },
            None,
            &mut pinned4,
            cur_epoch,
            None,
            None,
            false,
        )
        .await;
        assert!(err_switch.is_err());
        assert!(typed.lock().join("").len() <= 16);

        // 5. H2: Stale auth_epoch aborts Type with zero injected characters.
        typed.lock().clear();
        let mut pinned5 = None;
        let err_epoch = execute_single_step(
            &state,
            &ActionStep::Type {
                text: "should-not-type".into(),
                enter: false,
                target_app: Some("Notepad".into()),
                target_process: Some("notepad.exe".into()),
            },
            None,
            &mut pinned5,
            cur_epoch + 99,
            None,
            None,
            false,
        )
        .await;
        assert_eq!(err_epoch.unwrap_err(), "session_epoch_changed");
        assert!(typed.lock().is_empty());

        // 6. H4: Press without target_process is rejected at validation time (400).
        let req_untargeted = ActBatchRequest {
            steps: vec![ActionStep::Press {
                combo: "enter".into(),
                target_app: None,
                target_process: None,
            }],
            verify_change: false,
            allow_destructive: false,
            approval_token: None,
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("h4-untargeted".into()),
            target_process: None,
            target_app: None,
        };
        assert!(matches!(
            validate_batch_steps(&state, &req_untargeted, Role::Operator),
            Err(ActValidationError::BadRequest(_))
        ));

        // 7. H4: System shell combos (Win+R, Alt+Tab, Alt+F4) require approval.
        for combo in [
            "win+r",
            "alt+tab",
            "alt+f4",
            "ctrl+shift+escape",
            "alt+space",
        ] {
            let req_shell = ActBatchRequest {
                steps: vec![ActionStep::Press {
                    combo: combo.into(),
                    target_app: None,
                    target_process: Some("notepad.exe".into()),
                }],
                verify_change: false,
                allow_destructive: false,
                approval_token: None,
                settle_after: false,
                settle_quiet_ms: 60,
                return_observation: false,
                idempotency_key: Some(format!("h4-shell-{combo}")),
                target_process: None,
                target_app: None,
            };
            assert!(
                matches!(
                    validate_batch_steps(&state, &req_shell, Role::Operator),
                    Err(ActValidationError::Forbidden(_))
                ),
                "expected shell combo {combo} to require approval"
            );
        }

        // 8. H4: Sensitive terminal target requires approval even for Admin.
        let req_term = ActBatchRequest {
            steps: vec![ActionStep::Press {
                combo: "enter".into(),
                target_app: None,
                target_process: Some("powershell.exe".into()),
            }],
            verify_change: false,
            allow_destructive: false,
            approval_token: None,
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("h4-term".into()),
            target_process: None,
            target_app: None,
        };
        assert!(matches!(
            validate_batch_steps(&state, &req_term, Role::Admin),
            Err(ActValidationError::Forbidden(_) | ActValidationError::ServiceUnavailable(_))
        ));

        // 9. M1: Degraded hardware hooks block ALL input-injecting steps (Type, Press, Click).
        state
            .safety
            .set_hardware_hooks_status(false, true, Some("probe timeout".into()));
        for step in [
            ActionStep::Type {
                text: "a".into(),
                enter: false,
                target_app: None,
                target_process: Some("notepad.exe".into()),
            },
            ActionStep::Press {
                combo: "a".into(),
                target_app: None,
                target_process: Some("notepad.exe".into()),
            },
            ActionStep::Click { x: 10, y: 10 },
        ] {
            let req_deg = ActBatchRequest {
                steps: vec![step],
                verify_change: false,
                allow_destructive: false,
                approval_token: None,
                settle_after: false,
                settle_quiet_ms: 60,
                return_observation: false,
                idempotency_key: Some("m1-deg".into()),
                target_process: None,
                target_app: None,
            };
            assert!(matches!(
                validate_batch_steps(&state, &req_deg, Role::Admin),
                Err(ActValidationError::ServiceUnavailable(_))
            ));
        }
        state.safety.set_hardware_hooks_status(true, false, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h5_approval_fingerprint_binds_batch_target_process_and_flags() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "machdive_h5_fp_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let mut state = make_test_state(dir.join("audit.jsonl"), Arc::new(AtomicUsize::new(0)));
        state.strict_audit = false;
        let typed = Arc::new(parking_lot::Mutex::new(Vec::new()));
        state.input = Arc::new(Box::new(RecordingInput {
            typed: typed.clone(),
            pasted: Arc::new(parking_lot::Mutex::new(Vec::new())),
            combos: Arc::new(parking_lot::Mutex::new(Vec::new())),
        }));
        let fg_hwnd = Arc::new(std::sync::atomic::AtomicU64::new(20));
        let windows = Arc::new(parking_lot::RwLock::new(vec![
            mk_win(20, "Notes - Notepad", "notepad.exe", true),
            mk_win(30, "Browser - Chrome", "chrome.exe", false),
        ]));
        state.a11y = Arc::new(Box::new(DynamicWindowA11y {
            fg_hwnd: fg_hwnd.clone(),
            windows: windows.clone(),
            switch_on_list_after: None,
            list_calls: Arc::new(AtomicUsize::new(0)),
        }));
        state.approvals.set_physical_approval_policy(
            machdive_core::security::PhysicalApprovalPolicy::DisabledDev,
        );

        let steps = vec![ActionStep::Type {
            text: "hi".into(),
            enter: false,
            target_app: None,
            target_process: None,
        }];
        let state_arc = Arc::new(state);
        let (view_notepad, _, _sum_notepad) = crate::daemon::handlers::register_approval_request(
            &state_arc,
            &steps,
            "test".into(),
            60,
            Role::Operator,
            "http",
            Some("notepad.exe"),
            None,
            false,
        )
        .unwrap();
        let fp_notepad = view_notepad.steps_hash.clone();
        let tok = state_arc
            .approvals
            .decide(&view_notepad.request_id, true, "tok_h5_target".into())
            .unwrap()
            .approval_token
            .unwrap();

        // 1. Approve for notepad.exe, then swap batch-level target_process to chrome.exe -> MUST be denied and audited with both hashes!
        fg_hwnd.store(30, std::sync::atomic::Ordering::SeqCst);
        let req_swapped = ActBatchRequest {
            steps: steps.clone(),
            verify_change: false,
            allow_destructive: false,
            approval_token: Some(tok.clone()),
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("h5-swap-1".into()),
            target_process: Some("chrome.exe".into()),
            target_app: None,
        };
        let res = act_internal(&state_arc, req_swapped, Role::Operator).await;
        match res {
            Err(ActValidationError::Forbidden(msg)) => {
                assert!(msg.contains(&fp_notepad), "expected stored hash in {msg}");
                assert!(
                    msg.contains("submitted_hash="),
                    "expected submitted hash in {msg}"
                );
            }
            other => panic!("Expected Forbidden mismatch error, got {other:?}"),
        }
        let audit_entries = state_arc.audit.since(0, 50);
        assert!(audit_entries.iter().any(|e| {
            e.outcome == "denied"
                && e.detail.contains(&fp_notepad)
                && e.detail.contains("submitted_hash=")
        }));

        // 2. Same steps + same target_process -> allowed once, replay denied!
        fg_hwnd.store(20, std::sync::atomic::Ordering::SeqCst);
        let req_ok = ActBatchRequest {
            steps: steps.clone(),
            verify_change: false,
            allow_destructive: false,
            approval_token: Some(tok.clone()),
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("h5-ok-1".into()),
            target_process: Some("notepad.exe".into()),
            target_app: None,
        };
        assert!(act_internal(&state_arc, req_ok, Role::Operator)
            .await
            .is_ok());
        let req_replay = ActBatchRequest {
            steps: steps.clone(),
            verify_change: false,
            allow_destructive: false,
            approval_token: Some(tok),
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("h5-replay-2".into()),
            target_process: Some("notepad.exe".into()),
            target_app: None,
        };
        assert!(matches!(
            act_internal(&state_arc, req_replay, Role::Operator).await,
            Err(ActValidationError::Forbidden(_))
        ));

        // 3. Step-level target_process overriding batch-level target_process changes fingerprint.
        let steps_override = vec![ActionStep::Type {
            text: "hi".into(),
            enter: false,
            target_app: None,
            target_process: Some("chrome.exe".into()),
        }];
        let fp_override = machdive_core::security::approval_request_fingerprint(
            &steps_override,
            Some("notepad.exe"),
            None,
            false,
            false,
        );
        assert_ne!(fp_override, fp_notepad);

        // 4. target_app and verify_change also change fingerprint.
        let fp_app = machdive_core::security::approval_request_fingerprint(
            &steps,
            Some("notepad.exe"),
            Some("Notes"),
            false,
            false,
        );
        let fp_verify = machdive_core::security::approval_request_fingerprint(
            &steps,
            Some("notepad.exe"),
            None,
            true,
            false,
        );
        assert_ne!(fp_app, fp_notepad);
        assert_ne!(fp_verify, fp_notepad);

        // 5. Voice-bound foreground process matches HUD summary hash and canonical fingerprint.
        let (voice_view, _, voice_sum) = crate::daemon::handlers::register_approval_request(
            &state_arc,
            &steps_override,
            "voice bind".into(),
            60,
            Role::Operator,
            "voice",
            None,
            None,
            false,
        )
        .unwrap();
        let expected_voice_fp = machdive_core::security::approval_request_fingerprint(
            &steps_override,
            None,
            None,
            false,
            false,
        );
        assert_eq!(voice_view.steps_hash, expected_voice_fp);
        assert_eq!(
            voice_view.steps_preview[0].details["target_process"].as_str(),
            Some("chrome.exe")
        );
        assert!(!voice_sum.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h3_3d_mid_batch_crash_becomes_outcome_unknown_without_reexecution() {
        use crate::platform::InputBackend;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingInput {
            calls: Arc<AtomicUsize>,
        }
        impl InputBackend for CountingInput {
            fn get_cursor_pos(&self) -> (i32, i32) {
                (100, 100)
            }
            fn move_mouse(&self, _x: i32, _y: i32) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn mouse_button(
                &self,
                _x: i32,
                _y: i32,
                _button: &str,
                _down: bool,
            ) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn click(&self, _x: i32, _y: i32, _button: &str, _count: u32) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn scroll(&self, _x: i32, _y: i32, _delta: i32) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn type_text(&self, _text: &str) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn press_combo(&self, _combo: &str) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn key_event(&self, _key: &str, _down: bool) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn get_clipboard_text(&self) -> Result<String, String> {
                Ok(String::new())
            }
            fn set_clipboard_text(&self, _text: &str) -> Result<(), String> {
                Ok(())
            }
            fn is_escape_pressed(&self) -> bool {
                false
            }
            fn release_all_held(&self) {}
        }

        let dir = std::env::temp_dir().join(format!(
            "machdive_h3_3d_actions_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let idem_path = dir.join("idempotency.jsonl");
        let calls = Arc::new(AtomicUsize::new(0));

        // Phase 1: Simulate daemon beginning a non-strict mutating batch, durably marking
        // in-flight, injecting step 1 (calls == 1), then crashing (dropping state without complete).
        {
            let mut st = test_state_for_privacy(Arc::new(crate::platform::create_a11y_backend()));
            st.input = Arc::new(Box::new(CountingInput {
                calls: calls.clone(),
            }));
            st.idempotency = Arc::new(
                machdive_core::idempotency::IdempotencyStore::with_persistence(
                    64,
                    60_000,
                    idem_path.clone(),
                ),
            );
            let began = st.idempotency.try_begin_in_epoch(
                "operator",
                Some("k-crash-3d"),
                "tx-crash-3d-1".into(),
                "act_batch",
                Some("hash-3d"),
                st.tokens.token_epoch(),
            );
            assert!(matches!(
                began,
                machdive_core::idempotency::BeginOutcome::Started(_)
            ));
            st.idempotency
                .mark_executing_durable("tx-crash-3d-1", None, true)
                .unwrap();
            st.input.click(10, 10, "left", 1).unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            // Crash: drop without calling complete().
        }

        // Phase 2: Restart daemon pointing at the same idempotency.jsonl & counting injector.
        let mut st2 = test_state_for_privacy(Arc::new(crate::platform::create_a11y_backend()));
        st2.input = Arc::new(Box::new(CountingInput {
            calls: calls.clone(),
        }));
        st2.idempotency = Arc::new(
            machdive_core::idempotency::IdempotencyStore::with_persistence(
                64,
                60_000,
                idem_path.clone(),
            ),
        );
        let state_arc = Arc::new(st2);
        let retry_req = ActBatchRequest {
            steps: vec![ActionStep::Click { x: 10, y: 10 }],
            verify_change: false,
            allow_destructive: false,
            approval_token: None,
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: Some("k-crash-3d".into()),
            target_process: None,
            target_app: None,
        };
        let res = act_internal(&state_arc, retry_req, Role::Operator).await;
        match res {
            Err(ActValidationError::Conflict(msg)) => {
                assert!(
                    msg.contains("outcome_unknown"),
                    "expected outcome_unknown message, got: {msg}"
                );
            }
            other => {
                panic!("expected Conflict(outcome_unknown) after mid-batch crash, got {other:?}")
            }
        }
        // Fake injector MUST NOT have been invoked a second time.
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Phase 3: Admin reconciles the non-strict OutcomeUnknown marker and restarts again.
        let reconciled = state_arc
            .idempotency
            .reconcile_outcome_unknown("tx-crash-3d-1", "committed")
            .unwrap();
        assert!(reconciled);
        let st3 = machdive_core::idempotency::IdempotencyStore::with_persistence(
            64,
            60_000,
            idem_path.clone(),
        );
        let rec = st3.get_by_key("operator", "k-crash-3d").unwrap();
        assert_eq!(rec.state, ActionTxLifecycle::ResultDelivered);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h4_held_keys_released_pointer_gated_and_clipboard_restored_on_abort() {
        use crate::platform::{A11yBackend, InputBackend};
        use machdive_core::protocol::{DisplayInfo, UiElement, WindowInfo};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct TrackingInput {
            releases: Arc<AtomicUsize>,
            clicks: Arc<AtomicUsize>,
            clipboard: Arc<parking_lot::Mutex<Option<String>>>,
        }
        impl InputBackend for TrackingInput {
            fn get_cursor_pos(&self) -> (i32, i32) {
                (10, 10)
            }
            fn is_escape_pressed(&self) -> bool {
                false
            }
            fn move_mouse(&self, _x: i32, _y: i32) -> Result<(), String> {
                Ok(())
            }
            fn mouse_button(&self, _x: i32, _y: i32, _b: &str, _d: bool) -> Result<(), String> {
                Ok(())
            }
            fn click(&self, _x: i32, _y: i32, _b: &str, _c: u32) -> Result<(), String> {
                self.clicks.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn scroll(&self, _x: i32, _y: i32, _d: i32) -> Result<(), String> {
                Ok(())
            }
            fn type_text(&self, _t: &str) -> Result<(), String> {
                Ok(())
            }
            fn press_combo(&self, _c: &str) -> Result<(), String> {
                Ok(())
            }
            fn key_event(&self, _k: &str, _d: bool) -> Result<(), String> {
                Ok(())
            }
            fn get_clipboard_text(&self) -> Result<String, String> {
                Ok(self.clipboard.lock().clone().unwrap_or_default())
            }
            fn set_clipboard_text(&self, text: &str) -> Result<(), String> {
                *self.clipboard.lock() = Some(text.to_string());
                Ok(())
            }
            fn clear_clipboard(&self) -> Result<(), String> {
                *self.clipboard.lock() = None;
                Ok(())
            }
            fn release_all_held(&self) {
                self.releases.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct FakePointA11y {
            fg: Arc<AtomicUsize>,
        }
        impl A11yBackend for FakePointA11y {
            fn foreground_hwnd_id(&self) -> u64 {
                self.fg.load(Ordering::SeqCst) as u64
            }
            fn list_displays(&self) -> Vec<DisplayInfo> {
                vec![]
            }
            fn list_windows(&self) -> Vec<WindowInfo> {
                let fg = self.fg.load(Ordering::SeqCst) as u64;
                vec![
                    WindowInfo {
                        id: 20,
                        title: "Notes".into(),
                        process_name: "notepad.exe".into(),
                        pid: 200,
                        bounds: Rect::new(0, 0, 500, 500),
                        is_foreground: fg == 20,
                        is_minimized: false,
                    },
                    WindowInfo {
                        id: 30,
                        title: "Command Prompt".into(),
                        process_name: "cmd.exe".into(),
                        pid: 300,
                        bounds: Rect::new(600, 0, 500, 500),
                        is_foreground: fg == 30,
                        is_minimized: false,
                    },
                ]
            }
            fn list_elements(&self, _: Option<&str>, _: usize) -> Vec<UiElement> {
                vec![]
            }
            fn focus_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn minimize_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn maximize_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn restore_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn close_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn launch_app(&self, _: &str, _: &[String]) -> Result<(), String> {
                Ok(())
            }
        }

        let fg = Arc::new(AtomicUsize::new(20));
        let releases = Arc::new(AtomicUsize::new(0));
        let clicks = Arc::new(AtomicUsize::new(0));
        let clipboard = Arc::new(parking_lot::Mutex::new(Some("original_clip".to_string())));

        let mut st = test_state_for_privacy(Arc::new(Box::new(FakePointA11y { fg: fg.clone() })));
        st.input = Arc::new(Box::new(TrackingInput {
            releases: releases.clone(),
            clicks: clicks.clone(),
            clipboard: clipboard.clone(),
        }));
        let state_arc = Arc::new(st);

        // 5a: Batch ending on KeyDown("ctrl") MUST call release_all_held() via BatchActiveGuard.
        let r_hold = act_internal(
            &state_arc,
            ActBatchRequest {
                steps: vec![ActionStep::KeyDown {
                    key: "ctrl".into(),
                    target_app: None,
                    target_process: Some("notepad.exe".into()),
                }],
                verify_change: false,
                allow_destructive: false,
                approval_token: None,
                settle_after: false,
                settle_quiet_ms: 50,
                return_observation: false,
                idempotency_key: Some("h4-5a-hold".into()),
                target_process: Some("notepad.exe".into()),
                target_app: None,
            },
            Role::Operator,
        )
        .await
        .unwrap();
        assert!(r_hold.ok);
        assert!(
            releases.load(Ordering::SeqCst) >= 1,
            "BatchActiveGuard must release held keys on normal exit"
        );

        // 5b: Click onto sensitive cmd.exe at (700, 100) without approval MUST be blocked.
        let r_sens = act_internal(
            &state_arc,
            ActBatchRequest {
                steps: vec![ActionStep::Click { x: 700, y: 100 }],
                verify_change: false,
                allow_destructive: false,
                approval_token: None,
                settle_after: false,
                settle_quiet_ms: 50,
                return_observation: false,
                idempotency_key: Some("h4-5b-sens".into()),
                target_process: None,
                target_app: None,
            },
            Role::Operator,
        )
        .await;
        assert!(r_sens.is_ok() && !r_sens.unwrap().ok);
        assert_eq!(clicks.load(Ordering::SeqCst), 0);

        // 5b (target_process mismatch): Click onto cmd.exe while batch target_process="notepad.exe" blocked.
        let r_mismatch = act_internal(
            &state_arc,
            ActBatchRequest {
                steps: vec![ActionStep::Click { x: 700, y: 100 }],
                verify_change: false,
                allow_destructive: false,
                approval_token: None,
                settle_after: false,
                settle_quiet_ms: 50,
                return_observation: false,
                idempotency_key: Some("h4-5b-mismatch".into()),
                target_process: Some("notepad.exe".into()),
                target_app: None,
            },
            Role::Operator,
        )
        .await;
        assert!(r_mismatch.is_ok() && !r_mismatch.unwrap().ok);
        assert_eq!(clicks.load(Ordering::SeqCst), 0);

        // 5b (matching target): Click onto notepad.exe at (100, 100) succeeds.
        let r_ok_click = act_internal(
            &state_arc,
            ActBatchRequest {
                steps: vec![ActionStep::Click { x: 100, y: 100 }],
                verify_change: false,
                allow_destructive: false,
                approval_token: None,
                settle_after: false,
                settle_quiet_ms: 50,
                return_observation: false,
                idempotency_key: Some("h4-5b-ok".into()),
                target_process: Some("notepad.exe".into()),
                target_app: None,
            },
            Role::Operator,
        )
        .await
        .unwrap();
        assert!(r_ok_click.ok);
        assert_eq!(clicks.load(Ordering::SeqCst), 1);

        // 5c: Paste with empty clipboard and mid-paste emergency stop clears clipboard on abort.
        *clipboard.lock() = None;
        fg.store(20, Ordering::SeqCst);
        let mut pinned = Some(PinnedInputTarget {
            hwnd: 20,
            pid: 200,
            start_time: 0,
        });
        state_arc.safety.set_manual_pause(true);
        let _ = execute_single_step(
            &state_arc,
            &ActionStep::Paste {
                text: "TOP_SECRET_VALUE".into(),
                enter: false,
                restore_clipboard: true,
                target_app: None,
                target_process: Some("notepad.exe".into()),
            },
            None,
            &mut pinned,
            state_arc.tokens.token_epoch(),
            Some("notepad.exe"),
            None,
            false,
        )
        .await;
        assert_eq!(
            clipboard.lock().clone(),
            None,
            "ClipboardRestoreGuard must clear pasted secret when previous clipboard was empty"
        );

        // 5c (restore existing clipboard on mid-paste abort).
        *clipboard.lock() = Some("original_clip".to_string());
        let mut pinned2 = Some(PinnedInputTarget {
            hwnd: 20,
            pid: 200,
            start_time: 0,
        });
        let _ = execute_single_step(
            &state_arc,
            &ActionStep::Paste {
                text: "TOP_SECRET_VALUE".into(),
                enter: false,
                restore_clipboard: true,
                target_app: None,
                target_process: Some("notepad.exe".into()),
            },
            None,
            &mut pinned2,
            state_arc.tokens.token_epoch(),
            Some("notepad.exe"),
            None,
            false,
        )
        .await;
        assert_eq!(
            clipboard.lock().as_deref(),
            Some("original_clip"),
            "ClipboardRestoreGuard must restore previous clipboard on abort"
        );

        // 5c (sensitive foreground blocks Paste and secret text is never logged in audit).
        state_arc.safety.set_manual_pause(false);
        fg.store(30, Ordering::SeqCst);
        let mut pinned3 = Some(PinnedInputTarget {
            hwnd: 30,
            pid: 300,
            start_time: 0,
        });
        let paste_sens = execute_single_step(
            &state_arc,
            &ActionStep::Paste {
                text: "TOP_SECRET_VALUE".into(),
                enter: false,
                restore_clipboard: true,
                target_app: None,
                target_process: Some("cmd.exe".into()),
            },
            None,
            &mut pinned3,
            state_arc.tokens.token_epoch(),
            Some("cmd.exe"),
            None,
            false,
        )
        .await;
        assert!(paste_sens.is_err());
        let audit_entries = state_arc.audit.since(0, 100);
        for entry in audit_entries {
            assert!(
                !entry.detail.contains("TOP_SECRET_VALUE"),
                "pasted secret must never appear in audit log"
            );
        }
    }

    #[test]
    fn item11b_verify_input_target_rejects_pid_and_start_time_reuse() {
        use crate::platform::{A11yBackend, InputBackend};
        use machdive_core::protocol::{DisplayInfo, UiElement, WindowInfo};
        use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
        use std::sync::Arc;

        struct ReleaseCounterInput {
            releases: Arc<AtomicUsize>,
        }
        impl InputBackend for ReleaseCounterInput {
            fn get_cursor_pos(&self) -> (i32, i32) {
                (0, 0)
            }
            fn is_escape_pressed(&self) -> bool {
                false
            }
            fn move_mouse(&self, _x: i32, _y: i32) -> Result<(), String> {
                Ok(())
            }
            fn mouse_button(&self, _x: i32, _y: i32, _b: &str, _d: bool) -> Result<(), String> {
                Ok(())
            }
            fn click(&self, _x: i32, _y: i32, _b: &str, _c: u32) -> Result<(), String> {
                Ok(())
            }
            fn scroll(&self, _x: i32, _y: i32, _d: i32) -> Result<(), String> {
                Ok(())
            }
            fn type_text(&self, _t: &str) -> Result<(), String> {
                Ok(())
            }
            fn press_combo(&self, _c: &str) -> Result<(), String> {
                Ok(())
            }
            fn key_event(&self, _k: &str, _d: bool) -> Result<(), String> {
                Ok(())
            }
            fn get_clipboard_text(&self) -> Result<String, String> {
                Ok(String::new())
            }
            fn set_clipboard_text(&self, _t: &str) -> Result<(), String> {
                Ok(())
            }
            fn release_all_held(&self) {
                self.releases.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct MutableIdentityA11y {
            pid: Arc<AtomicU32>,
            start_time: Arc<AtomicU64>,
        }
        impl A11yBackend for MutableIdentityA11y {
            fn foreground_hwnd_id(&self) -> u64 {
                42
            }
            fn list_displays(&self) -> Vec<DisplayInfo> {
                vec![]
            }
            fn list_windows(&self) -> Vec<WindowInfo> {
                vec![WindowInfo {
                    id: 42,
                    title: "Notes".into(),
                    process_name: "notepad.exe".into(),
                    pid: self.pid.load(Ordering::SeqCst),
                    bounds: Rect::new(0, 0, 500, 500),
                    is_foreground: true,
                    is_minimized: false,
                }]
            }
            fn list_elements(&self, _: Option<&str>, _: usize) -> Vec<UiElement> {
                vec![]
            }
            fn process_start_time(&self, _pid: u32) -> Option<u64> {
                Some(self.start_time.load(Ordering::SeqCst))
            }
            fn focus_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn minimize_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn maximize_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn restore_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn close_window(&self, _: &str) -> Result<(), String> {
                Ok(())
            }
            fn launch_app(&self, _: &str, _: &[String]) -> Result<(), String> {
                Ok(())
            }
        }

        let pid = Arc::new(AtomicU32::new(200));
        let start_time = Arc::new(AtomicU64::new(1000));
        let releases = Arc::new(AtomicUsize::new(0));
        let mut st = test_state_for_privacy(Arc::new(Box::new(MutableIdentityA11y {
            pid: pid.clone(),
            start_time: start_time.clone(),
        })));
        st.input = Arc::new(Box::new(ReleaseCounterInput {
            releases: releases.clone(),
        }));

        let mut pinned = None;
        let first = verify_input_target(&st, None, Some("notepad.exe"), &mut pinned, false)
            .expect("initial identity pin should succeed");
        assert_eq!(
            first,
            PinnedInputTarget {
                hwnd: 42,
                pid: 200,
                start_time: 1000
            }
        );

        // 1. Same hwnd + pid + process_name, different start_time (PID reuse) -> abort + release!
        start_time.store(2000, Ordering::SeqCst);
        let err_start =
            verify_input_target(&st, None, Some("notepad.exe"), &mut pinned, false).unwrap_err();
        assert!(
            err_start.contains("identity changed"),
            "unexpected error: {err_start}"
        );
        assert_eq!(releases.load(Ordering::SeqCst), 1);

        // 2. Same hwnd + start_time, different pid -> abort + release!
        start_time.store(1000, Ordering::SeqCst);
        pid.store(201, Ordering::SeqCst);
        let err_pid =
            verify_input_target(&st, None, Some("notepad.exe"), &mut pinned, false).unwrap_err();
        assert!(
            err_pid.contains("identity changed"),
            "unexpected error: {err_pid}"
        );
        assert_eq!(releases.load(Ordering::SeqCst), 2);
    }
}
