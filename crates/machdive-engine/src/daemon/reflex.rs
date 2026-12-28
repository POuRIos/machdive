use crate::daemon::actions::{act_internal, ActValidationError};
use crate::daemon::handlers::observe_internal;
use crate::daemon::pipeline::get_cached_windows;
use crate::daemon::AppState;
use machdive_core::audit::AuditCategory;
use machdive_core::events::VisualEventKind;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, MotionState, ObserveMode, ObserveRequest, ReflexRequest,
    ReflexResponse, ReflexTriggerKind,
};
use machdive_core::safety::SafetyGuard;
use machdive_core::security::Role;
use std::time::{Duration, Instant};

fn validate_reflex_request(req: &ReflexRequest) -> Result<(), String> {
    if req.allow_destructive {
        return Err(
            "Visual reflexes cannot enable allow_destructive; use POST /act with an out-of-band human approval_token"
                .to_string(),
        );
    }
    if req.then_steps.len() > 16 {
        return Err("Maximum 16 then_steps per visual reflex".to_string());
    }
    if req.max_fires == 0 || req.max_fires > 1 {
        return Err("Visual reflexes are single-shot (max_fires must be 1)".to_string());
    }
    let mut held_keys: Vec<String> = Vec::new();
    for step in &req.then_steps {
        match step {
            ActionStep::Launch { .. } | ActionStep::CloseWindow { .. } => {
                return Err(
                    "Visual reflexes cannot execute launch or close_window steps".to_string(),
                );
            }
            ActionStep::Press { combo, .. } => {
                if SafetyGuard::is_destructive_combo(combo)
                    || SafetyGuard::is_destructive_with_held(&held_keys, combo)
                    || SafetyGuard::is_system_shell_combo(combo)
                    || SafetyGuard::is_system_shell_with_held(&held_keys, combo)
                {
                    return Err(format!(
                        "Visual reflexes cannot execute destructive or system shell combo '{combo}'"
                    ));
                }
            }
            ActionStep::KeyDown { key, .. } => {
                if SafetyGuard::is_destructive_with_held(&held_keys, key)
                    || SafetyGuard::is_system_shell_with_held(&held_keys, key)
                {
                    return Err(format!(
                        "Visual reflexes cannot execute multi-step destructive or shell sequence ending in '{key}'"
                    ));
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
            _ => {}
        }
    }
    Ok(())
}

pub async fn reflex_internal(
    state: &AppState,
    req: ReflexRequest,
    role: Role,
) -> Result<ReflexResponse, String> {
    if let Err(e) = validate_reflex_request(&req) {
        state
            .audit
            .record(AuditCategory::Reflex, role.as_str(), "rejected", e.clone());
        return Err(e);
    }

    if state.input.is_desktop_locked() {
        let lock_state = state.input.desktop_lock_state_str();
        state.safety.set_workstation_lock_state(lock_state, true);
        let msg =
            format!("Visual reflex blocked: desktop lock state is '{lock_state}' (fail-closed)");
        state.audit.record(
            AuditCategory::Reflex,
            role.as_str(),
            "blocked_locked",
            msg.clone(),
        );
        return Err(msg);
    }

    if state.safety.is_hardware_hooks_degraded() {
        let msg = "Visual reflexes disabled while low-level hardware safety hooks are degraded"
            .to_string();
        state.audit.record(
            AuditCategory::Reflex,
            role.as_str(),
            "blocked_hooks_degraded",
            msg.clone(),
        );
        return Err(msg);
    }

    state.audit.record(
        AuditCategory::Reflex,
        role.as_str(),
        "armed",
        format!(
            "kind={:?} app={:?} process={:?} steps={}",
            req.trigger.kind,
            req.trigger.app,
            req.trigger.process_name,
            req.then_steps.len()
        ),
    );

    let t0 = Instant::now();
    let timeout = Duration::from_millis(req.timeout_ms.clamp(100, 30_000));
    let start_seq = state.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
    let mut triggered = false;
    let mut trigger_seq = start_seq;
    let mut t_trigger = Instant::now();

    loop {
        let notified = state.frame_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if state.safety.is_stopped() || state.input.is_escape_pressed() {
            if state.input.is_escape_pressed() {
                state
                    .safety
                    .record_takeover("Physical ESC key pressed during reflex wait".to_string());
            }
            state.audit.record(
                AuditCategory::Reflex,
                role.as_str(),
                "aborted_safety",
                format!("kind={:?}", req.trigger.kind),
            );
            return Ok(ReflexResponse {
                ok: false,
                triggered: false,
                wait_ms: t0.elapsed().as_secs_f32() * 1000.0,
                reaction_ms: 0.0,
                total_ms: t0.elapsed().as_secs_f32() * 1000.0,
                event_seq: trigger_seq,
                trigger_kind: req.trigger.kind,
                batch: None,
                observation: None,
            });
        }
        if let Some((slot, metrics)) = state.ring.latest() {
            let matched = match req.trigger.kind {
                ReflexTriggerKind::Motion => {
                    slot.seq > start_seq && metrics.changed_ratio >= req.trigger.min_changed_ratio
                }
                ReflexTriggerKind::Settle => metrics.quiet_ms >= req.trigger.quiet_ms,
                ReflexTriggerKind::Popup => {
                    slot.seq > start_seq && metrics.motion_state == MotionState::PopupDetected
                }
                ReflexTriggerKind::RegionChange => {
                    if let Some(region) = req.trigger.region {
                        state.ring.region_changed_since(start_seq, region)
                    } else {
                        slot.seq > start_seq && metrics.dirty_tiles > 0
                    }
                }
                ReflexTriggerKind::WindowAppear => {
                    let (_, wins) = get_cached_windows(state);
                    wins.iter().any(|w| {
                        if state.safety.is_window_blocked(w) {
                            return false;
                        }
                        if let Some(ref expected_proc) = req.trigger.process_name {
                            if !w.process_name.eq_ignore_ascii_case(expected_proc.trim()) {
                                return false;
                            }
                            if let Some(ref app) = req.trigger.app {
                                let needle = app.to_lowercase();
                                return w.title.to_lowercase().contains(&needle)
                                    || w.process_name.to_lowercase().contains(&needle);
                            }
                            return true;
                        }
                        if let Some(ref app) = req.trigger.app {
                            let needle = app.to_lowercase();
                            w.title.to_lowercase().contains(&needle)
                                || w.process_name.to_lowercase().contains(&needle)
                        } else {
                            false
                        }
                    })
                }
            };
            if matched {
                triggered = true;
                trigger_seq = slot.seq;
                t_trigger = Instant::now();
                break;
            }
        }
        if t0.elapsed() >= timeout {
            break;
        }
        let _ = tokio::time::timeout(Duration::from_millis(15), notified).await;
    }

    let wait_ms = t_trigger.duration_since(t0).as_secs_f32() * 1000.0;
    if !triggered {
        state.audit.record(
            AuditCategory::Reflex,
            role.as_str(),
            "timeout",
            format!("kind={:?} wait_ms={wait_ms:.1}", req.trigger.kind),
        );
        return Ok(ReflexResponse {
            ok: true,
            triggered: false,
            wait_ms: t0.elapsed().as_secs_f32() * 1000.0,
            reaction_ms: 0.0,
            total_ms: t0.elapsed().as_secs_f32() * 1000.0,
            event_seq: trigger_seq,
            trigger_kind: req.trigger.kind,
            batch: None,
            observation: None,
        });
    }

    let batch = act_internal(
        state,
        ActBatchRequest {
            steps: req.then_steps,
            verify_change: false,
            allow_destructive: false,
            approval_token: None,
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
            idempotency_key: req.idempotency_key,
            target_process: req.target_process,
            target_app: req.target_app,
        },
        role,
    )
    .await
    .map_err(ActValidationError::into_message)?;
    let reaction_ms = t_trigger.elapsed().as_secs_f32() * 1000.0;

    state.events.push(
        VisualEventKind::ReflexFired,
        trigger_seq,
        None,
        0.0,
        Some(format!("reaction_ms={reaction_ms:.2}")),
    );
    state.audit.record(
        AuditCategory::Reflex,
        role.as_str(),
        "fired",
        format!(
            "kind={:?} seq={trigger_seq} wait_ms={wait_ms:.1} reaction_ms={reaction_ms:.1} ok={}",
            req.trigger.kind, batch.ok
        ),
    );

    let obs = if req.return_observation {
        observe_internal(
            state,
            ObserveRequest {
                mode: ObserveMode::DeltaPatch,
                ..Default::default()
            },
        )
        .ok()
    } else {
        None
    };

    Ok(ReflexResponse {
        ok: batch.ok,
        triggered: true,
        wait_ms,
        reaction_ms,
        total_ms: t0.elapsed().as_secs_f32() * 1000.0,
        event_seq: trigger_seq,
        trigger_kind: req.trigger.kind,
        batch: Some(batch),
        observation: obs,
    })
}
