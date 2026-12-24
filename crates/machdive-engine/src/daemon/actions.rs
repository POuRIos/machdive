use crate::daemon::handlers::{observe_internal, watch_internal};
use crate::daemon::AppState;
use machdive_core::audit::AuditCategory;
use machdive_core::protocol::{
    ActBatchRequest, ActBatchResponse, ActionStep, ObserveMode, ObserveRequest, Rect, StepResult,
    WatchEvent, WatchRequest,
};
use machdive_core::safety::SafetyGuard;
use machdive_core::security::{sha256_hex, steps_fingerprint, ApprovalStepPreview, Role};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct BatchActiveGuard<'a>(&'a SafetyGuard);
impl<'a> Drop for BatchActiveGuard<'a> {
    fn drop(&mut self) {
        self.0.set_batch_active(false);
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
/// and malformed input (HTTP 400).
#[derive(Debug, Clone)]
pub enum ActValidationError {
    Forbidden(String),
    BadRequest(String),
    ServiceUnavailable(String),
}

impl ActValidationError {
    pub fn into_message(self) -> String {
        match self {
            ActValidationError::Forbidden(m)
            | ActValidationError::BadRequest(m)
            | ActValidationError::ServiceUnavailable(m) => m,
        }
    }
}

fn batch_has_destructive_step(steps: &[ActionStep]) -> bool {
    let mut held_keys: Vec<String> = Vec::new();
    for step in steps {
        match step {
            ActionStep::Press { combo } => {
                if SafetyGuard::is_destructive_combo(combo)
                    || SafetyGuard::is_destructive_with_held(&held_keys, combo)
                {
                    return true;
                }
            }
            ActionStep::KeyDown { key } => {
                if SafetyGuard::is_destructive_with_held(&held_keys, key) {
                    return true;
                }
                let ck = SafetyGuard::canonical_key(key);
                if !held_keys.contains(&ck) {
                    held_keys.push(ck);
                }
            }
            ActionStep::KeyUp { key } => {
                let ck = SafetyGuard::canonical_key(key);
                held_keys.retain(|k| k != &ck);
            }
            ActionStep::CloseWindow { .. } => return true,
            _ => {}
        }
    }
    false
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
    let destructive_authorized = if role == Role::Admin && req.allow_destructive {
        true
    } else if let Some(ref tok) = req.approval_token {
        let fp = steps_fingerprint(&req.steps);
        match state.approvals.verify_unconsumed(tok, &fp) {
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

    // When hardware safety hooks are degraded, fallback GetAsyncKeyState cannot distinguish
    // synthetic Escape from physical Escape, so block non-Admin synthetic escape injection.
    if state.safety.is_hardware_hooks_degraded() && role != Role::Admin {
        let injects_esc = req.steps.iter().any(|s| match s {
            ActionStep::Press { combo } => combo
                .split('+')
                .any(|k| SafetyGuard::canonical_key(k) == "escape"),
            ActionStep::KeyDown { key } => SafetyGuard::canonical_key(key) == "escape",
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
    if state.input.is_desktop_locked() {
        state.safety.set_workstation_locked(true);
        state.audit.record(
            AuditCategory::Safety,
            role.as_str(),
            "blocked_locked",
            "Desktop is locked or on a secure desktop",
        );
        return Err(ActValidationError::Forbidden(
            "Action blocked: workstation desktop is locked or on a secure desktop".to_string(),
        ));
    }

    let resolved_launches = validate_batch_steps(state, &req, role)?;
    let has_sensitive = batch_has_destructive_step(&req.steps)
        || req
            .steps
            .iter()
            .any(|s| matches!(s, ActionStep::Launch { .. }))
        || req.approval_token.is_some();

    // Serialize all ReflexBus batches (and strict-audit WAL transactions for sensitive batches).
    let _serial = state.act_mutex.lock().await;
    let _tx_guard = if state.strict_audit && has_sensitive {
        Some(state.strict_tx_mutex.lock().await)
    } else {
        None
    };

    let wal_receipt = if state.strict_audit && has_sensitive {
        let fp = steps_fingerprint(&req.steps);
        let detail = format!("steps={} hash={}", req.steps.len(), &fp[..12]);
        Some(
            state
                .audit
                .begin_transaction(
                    AuditCategory::Destructive,
                    role.as_str(),
                    "act_batch",
                    &detail,
                )
                .map_err(ActValidationError::ServiceUnavailable)?,
        )
    } else {
        None
    };

    // Consume single-use approval_token ONLY AFTER durable write-ahead INTENT has succeeded.
    if let Some(ref tok) = req.approval_token {
        let fp = steps_fingerprint(&req.steps);
        if let Err(e) = state.approvals.consume(tok, &fp) {
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &e);
            }
            return Err(ActValidationError::Forbidden(e));
        }
        state.audit.record(
            AuditCategory::Approval,
            role.as_str(),
            "consumed",
            format!("steps_hash={}", &fp[..12]),
        );
    }

    state.safety.set_batch_active(true);
    let _active_guard = BatchActiveGuard(&state.safety);

    let t_batch = Instant::now();
    let mut results = Vec::with_capacity(req.steps.len());

    for (idx, step) in req.steps.iter().enumerate() {
        let actual_cursor = state.input.get_cursor_pos();
        let esc_down = state.input.is_escape_pressed();
        if let Some(reason) = state.safety.check_takeover(actual_cursor, esc_down) {
            state.input.release_all_held();
            if let Some(rc) = wal_receipt {
                let _ = state.audit.finalize_transaction(rc, false, &reason);
            }
            return Ok(ActBatchResponse {
                ok: false,
                executed_steps: idx,
                total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                paused_by_human: true,
                blocked_reason: Some(reason),
                results,
                observation: None,
            });
        }

        let t_step = Instant::now();
        let seq_before = state.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
        let op_name = step_name(step);

        let exec_res = execute_single_step(state, step, resolved_launches[idx].as_ref()).await;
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
            return Ok(ActBatchResponse {
                ok: false,
                executed_steps: idx + 1,
                total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                paused_by_human: true,
                blocked_reason: Some(reason),
                results,
                observation: None,
            });
        }

        let visual_changed = if req.verify_change && is_mutating_step(step) {
            let _ = tokio::time::timeout(Duration::from_millis(60), state.frame_notify.notified())
                .await;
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
                return Ok(ActBatchResponse {
                    ok: false,
                    executed_steps: idx + 1,
                    total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                    paused_by_human: state.safety.is_stopped(),
                    blocked_reason: Some(err),
                    results,
                    observation: obs,
                });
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
        return Err(ActValidationError::ServiceUnavailable(format!(
            "Action executed but strict-audit finalization failed; subsystem degraded: {err}"
        )));
    }

    Ok(ActBatchResponse {
        ok: true,
        executed_steps: results.len(),
        total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
        paused_by_human: false,
        blocked_reason: None,
        results,
        observation: obs,
    })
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

async fn execute_single_step(
    state: &AppState,
    step: &ActionStep,
    verified_launch_path: Option<&PathBuf>,
) -> Result<Option<String>, String> {
    match step {
        ActionStep::Focus { app } => {
            state.a11y.focus_window(app)?;
            Ok(Some(format!("focused '{app}'")))
        }
        ActionStep::Launch { command, args } => {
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
            state.input.move_mouse(*x, *y)?;
            state.safety.record_synthetic_cursor(*x, *y);
            interruptible_sleep(state, *duration_ms).await?;
            Ok(None)
        }
        ActionStep::Click { x, y } => {
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "left", 1)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::RClick { x, y } => {
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "right", 1)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::DblClick { x, y } => {
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "left", 2)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::TripleClick { x, y } => {
            state.hud.click_ripple(*x, *y);
            state.input.click(*x, *y, "left", 3)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::MouseDown { x, y, button } => {
            state.input.mouse_button(*x, *y, button, true)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::MouseUp { x, y, button } => {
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
            state.input.scroll(*x, *y, *delta)?;
            state.safety.record_synthetic_cursor(*x, *y);
            Ok(None)
        }
        ActionStep::Type { text, enter } => {
            let chars: Vec<char> = text.chars().collect();
            for chunk in chars.chunks(16) {
                if state.safety.is_stopped() {
                    return Err("Interrupted by emergency stop".to_string());
                }
                let s: String = chunk.iter().collect();
                state.input.type_text(&s)?;
            }
            if *enter && !state.safety.is_stopped() {
                state.input.press_combo("enter")?;
            }
            Ok(None)
        }
        ActionStep::Paste {
            text,
            enter,
            restore_clipboard,
        } => {
            let prev = if *restore_clipboard {
                state.input.get_clipboard_text().ok()
            } else {
                None
            };
            state.input.set_clipboard_text(text)?;
            interruptible_sleep(state, 6).await?;
            state.input.press_combo("ctrl+v")?;
            if *enter {
                interruptible_sleep(state, 6).await?;
                state.input.press_combo("enter")?;
            }
            if let Some(old) = prev {
                let _ = interruptible_sleep(state, 20).await;
                let _ = state.input.set_clipboard_text(&old);
            }
            Ok(None)
        }
        ActionStep::Press { combo } => {
            state.input.press_combo(combo)?;
            Ok(None)
        }
        ActionStep::KeyDown { key } => {
            state.input.key_event(key, true)?;
            Ok(None)
        }
        ActionStep::KeyUp { key } => {
            state.input.key_event(key, false)?;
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
            ActionStep::Type { text, enter } => {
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
                        "enter": enter
                    }),
                )
            }
            ActionStep::Paste {
                text,
                enter,
                restore_clipboard,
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
                        "restore_clipboard": restore_clipboard
                    }),
                )
            }
            ActionStep::Press { combo } => {
                let destructive = SafetyGuard::is_destructive_combo(combo)
                    || SafetyGuard::is_destructive_with_held(&held_keys, combo);
                (
                    destructive,
                    format!("press combo={combo:?}"),
                    serde_json::json!({ "combo": combo, "held_keys": held_keys, "destructive": destructive }),
                )
            }
            ActionStep::KeyDown { key } => {
                let destructive = SafetyGuard::is_destructive_with_held(&held_keys, key);
                let ck = SafetyGuard::canonical_key(key);
                if !held_keys.contains(&ck) {
                    held_keys.push(ck);
                }
                (
                    destructive,
                    format!("key_down key={key:?}"),
                    serde_json::json!({ "key": key, "destructive": destructive }),
                )
            }
            ActionStep::KeyUp { key } => {
                let ck = SafetyGuard::canonical_key(key);
                held_keys.retain(|k| k != &ck);
                (
                    false,
                    format!("key_up key={key:?}"),
                    serde_json::json!({ "key": key }),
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
mod tests {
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
            },
            ActionStep::Type {
                text: long_type.clone(),
                enter: true,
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
}
