use crate::daemon::session::now_epoch_ms;
use crate::daemon::AppState;
use crate::platform::{create_capture_backend_with_options, CaptureBackend, CaptureOutcome};
use machdive_core::audit::AuditCategory;
use machdive_core::compositor::{
    apply_allowlist_mask_in_frame, apply_privacy_masks_in_frame, encode_bgra_scaled_jpeg_parallel,
    render_observation,
};
use machdive_core::events::VisualEventKind;
use machdive_core::protocol::{DisplayInfo, ImageFormat, MotionState, ObserveMode, WindowInfo};
use machdive_core::safety::PrivacyMode;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const OBSERVE_WARM_WINDOW_MS: u64 = 30_000;

/// Applies active privacy policy (`blocklist` drag-padded masks or `allowlist` outside mask)
/// directly to captured BGRA pixels in RAM BEFORE ring-buffer insertion, translating global
/// window bounds into frame-local coordinates relative to `(origin_x, origin_y)`.
pub fn redact_frame_in_place(
    state: &AppState,
    bgra: &mut [u8],
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
    windows: &[WindowInfo],
) -> usize {
    match state.safety.privacy_mode() {
        PrivacyMode::Blocklist => {
            let masks = state.safety.privacy_masks_for_windows(windows);
            let count = masks.len();
            if !masks.is_empty() {
                apply_privacy_masks_in_frame(bgra, width, height, origin_x, origin_y, &masks);
            }
            count
        }
        PrivacyMode::Allowlist => {
            let allowed = state.safety.allowlisted_window_rects(windows);
            apply_allowlist_mask_in_frame(bgra, width, height, origin_x, origin_y, &allowed);
            windows
                .iter()
                .filter(|w| !w.is_minimized && state.safety.is_window_blocked(w))
                .count()
        }
    }
}

/// Returns cached window snapshot unless focus changed or cache expired (> 33 ms).
pub fn get_cached_windows(state: &AppState) -> (Vec<DisplayInfo>, Vec<WindowInfo>) {
    let fg_now = state.a11y.foreground_hwnd_id();
    {
        let cache = state.window_cache.read();
        let fresh = cache
            .updated_at
            .map(|t| t.elapsed() < Duration::from_millis(33))
            .unwrap_or(false);
        if fresh && cache.fg_hwnd == fg_now && !cache.displays.is_empty() {
            return (cache.displays.clone(), cache.windows.clone());
        }
    }
    refresh_window_cache(state)
}

/// Fast metadata-only foreground window lookup (avoids cloning all displays/windows on `/observe`).
/// Does NOT relax ingress pixel redaction's strict 80 ms / 250 ms fail-closed window cache boundary.
pub fn get_cached_foreground_window(state: &AppState) -> Option<WindowInfo> {
    let fg_now = state.a11y.foreground_hwnd_id();
    let capture_fresh =
        state.capture_active.load(Ordering::Acquire) && privacy_mask_is_fresh(state);
    {
        let cache = state.window_cache.read();
        let fresh = capture_fresh
            || cache
                .updated_at
                .map(|t| t.elapsed() < Duration::from_millis(120))
                .unwrap_or(false);
        if fresh && cache.fg_hwnd == fg_now && !cache.windows.is_empty() {
            return cache.windows.iter().find(|w| w.is_foreground).cloned();
        }
    }
    let (_, wins) = refresh_window_cache(state);
    wins.into_iter().find(|w| w.is_foreground)
}

/// Fast metadata-only window list for conversational/UI endpoints (150 ms TTL when focus unchanged).
pub fn get_cached_windows_for_metadata(state: &AppState) -> (Vec<DisplayInfo>, Vec<WindowInfo>) {
    let fg_now = state.a11y.foreground_hwnd_id();
    {
        let cache = state.window_cache.read();
        let fresh = cache
            .updated_at
            .map(|t| t.elapsed() < Duration::from_millis(150))
            .unwrap_or(false);
        if fresh && cache.fg_hwnd == fg_now && !cache.displays.is_empty() {
            return (cache.displays.clone(), cache.windows.clone());
        }
    }
    refresh_window_cache(state)
}

/// Returns `true` when the privacy mask cache was refreshed within `MAX_PRIVACY_MASK_AGE_MS`.
pub fn privacy_mask_is_fresh(state: &AppState) -> bool {
    now_epoch_ms().saturating_sub(state.privacy_mask_updated_ms.load(Ordering::Acquire))
        <= crate::daemon::MAX_PRIVACY_MASK_AGE_MS
}

/// Unified fail-closed privacy gate shared by `/observe`, `/ws/live`, `/stream/mjpeg`, and `/clip`.
/// Returns the active `policy_epoch` when pixels may safely be exposed, or a short reason code.
pub fn privacy_stream_epoch(state: &AppState) -> Result<u64, &'static str> {
    if state.privacy_publishing_paused.load(Ordering::Acquire) {
        return Err("privacy_transition");
    }
    if !state.privacy_healthy.load(Ordering::Acquire) {
        return Err("privacy_suppressed");
    }
    if !privacy_mask_is_fresh(state) {
        return Err("privacy_mask_stale");
    }
    Ok(state.safety.policy_epoch())
}

/// Immediately purges/zeroizes all ring & pre-encoded cache frames, marks privacy & capture
/// unhealthy, records the error, and wakes both frame and stream subscribers so live streams
/// emit fail-closed telemetry immediately.
pub fn invalidate_frames_fail_closed(state: &AppState, err: String) {
    {
        let _tx = state.privacy_transition_lock.lock();
        state.ring.clear_and_zeroize();
        state.frame_cache.write().clear_and_zeroize();
        state.privacy_healthy.store(false, Ordering::Release);
        state.capture_healthy.store(false, Ordering::Release);
        state.privacy_errors.fetch_add(1, Ordering::Relaxed);
        state
            .privacy_suppressed_frames
            .fetch_add(1, Ordering::Relaxed);
        *state.privacy_last_error.write() = Some(err);
    }
    state.frame_notify.notify_waiters();
    state.stream_notify.notify_waiters();
    state.observe_wake.1.notify_all();
    state.stream_wake.1.notify_all();
}

/// Refreshes window cache when the caller already holds `privacy_transition_lock`.
fn refresh_window_cache_locked_state(
    state: &AppState,
) -> Result<(Vec<DisplayInfo>, Vec<WindowInfo>), String> {
    let displays = state.a11y.list_displays();
    let windows = state.a11y.try_list_windows()?;
    let fg_hwnd = state.a11y.foreground_hwnd_id();
    {
        let mut cache = state.window_cache.write();
        cache.displays = displays.clone();
        cache.windows = windows.clone();
        cache.fg_hwnd = fg_hwnd;
        cache.updated_at = Some(Instant::now());
    }
    state
        .privacy_mask_updated_ms
        .store(now_epoch_ms(), Ordering::Release);
    state.privacy_healthy.store(true, Ordering::Release);
    *state.privacy_last_error.write() = None;
    Ok((displays, windows))
}

pub fn refresh_window_cache_checked(
    state: &AppState,
) -> Result<(Vec<DisplayInfo>, Vec<WindowInfo>), String> {
    // Serialize background/caller refreshes to prevent concurrent EnumWindows/DWM LPC stampedes.
    // Lock order is strictly `window_refresh_lock -> privacy_transition_lock`.
    let _refresh_guard = state.window_refresh_lock.lock();
    let epoch_before = state.safety.policy_epoch();
    // Perform OS enumeration outside `privacy_transition_lock` so transitions never stall on Win32.
    let displays = state.a11y.list_displays();
    let windows = state.a11y.try_list_windows()?;
    let fg_hwnd = state.a11y.foreground_hwnd_id();
    {
        let _tx = state.privacy_transition_lock.lock();
        // Do not let a slow pre-transition enumeration overwrite state or flip privacy_healthy=true
        // after a policy transition has bumped policy_epoch or paused publishing.
        if state.safety.policy_epoch() != epoch_before
            || state.privacy_publishing_paused.load(Ordering::Acquire)
        {
            let cache = state.window_cache.read();
            return Ok((cache.displays.clone(), cache.windows.clone()));
        }
        {
            let mut cache = state.window_cache.write();
            cache.displays = displays.clone();
            cache.windows = windows.clone();
            cache.fg_hwnd = fg_hwnd;
            cache.updated_at = Some(Instant::now());
        }
        state
            .privacy_mask_updated_ms
            .store(now_epoch_ms(), Ordering::Release);
        state.privacy_healthy.store(true, Ordering::Release);
        *state.privacy_last_error.write() = None;
    }
    Ok((displays, windows))
}

pub fn refresh_window_cache(state: &AppState) -> (Vec<DisplayInfo>, Vec<WindowInfo>) {
    match refresh_window_cache_checked(state) {
        Ok(res) => res,
        Err(err) => {
            invalidate_frames_fail_closed(state, err);
            let cache = state.window_cache.read();
            (cache.displays.clone(), cache.windows.clone())
        }
    }
}

pub fn cleanup_expired_clips(dir: &std::path::Path, retention_secs: u64) {
    if retention_secs == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let max_age = Duration::from_secs(retention_secs);
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("mp4") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if modified.elapsed().unwrap_or(Duration::ZERO) > max_age {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
}

/// Atomically transitions privacy policy:
/// 1. Acquires `privacy_transition_lock`
/// 2. Pauses frame publication
/// 3. Zeroizes/purges `ring` and clears all cached frames (`frame_cache`)
/// 4. Applies `mutate()` (which bumps `SafetyGuard::policy_epoch`)
/// 5. Synchronously refreshes window cache & masks; fails closed if enumeration fails
/// 6. Resumes publication only after the new policy is confirmed active
pub fn transition_privacy_policy<F>(state: &AppState, mutate: F) -> Result<u64, String>
where
    F: FnOnce() -> Result<(), String>,
{
    let result = {
        let _guard = state.privacy_transition_lock.lock();
        state
            .privacy_publishing_paused
            .store(true, Ordering::Release);

        state.ring.clear_and_zeroize();
        state.frame_cache.write().clear_and_zeroize();
        // Wake subscribers immediately so active streams blank stale pixels during refresh.
        state.frame_notify.notify_waiters();
        state.stream_notify.notify_waiters();

        let epoch_before = state.safety.policy_epoch();
        let mutate_res = mutate();
        if let Err(err) = mutate_res {
            state
                .privacy_publishing_paused
                .store(false, Ordering::Release);
            return Err(err);
        }

        if state.safety.policy_epoch() == epoch_before {
            state.safety.bump_policy_epoch();
        }
        let new_epoch = state.safety.policy_epoch();
        match refresh_window_cache_locked_state(state) {
            Ok(_) => {
                state
                    .privacy_publishing_paused
                    .store(false, Ordering::Release);
                Ok(new_epoch)
            }
            Err(err) => {
                state.ring.clear_and_zeroize();
                state.frame_cache.write().clear_and_zeroize();
                state.privacy_healthy.store(false, Ordering::Release);
                state.capture_healthy.store(false, Ordering::Release);
                state.privacy_errors.fetch_add(1, Ordering::Relaxed);
                state
                    .privacy_suppressed_frames
                    .fetch_add(1, Ordering::Relaxed);
                *state.privacy_last_error.write() = Some(err.clone());
                // Keep ring & frame cache empty; privacy_healthy=false suppresses all downstream frames.
                state
                    .privacy_publishing_paused
                    .store(false, Ordering::Release);
                Err(format!(
                    "Privacy policy transition failed closed (window enumeration error): {err}"
                ))
            }
        }
    };

    state.frame_notify.notify_waiters();
    state.stream_notify.notify_waiters();
    state.observe_wake.1.notify_all();
    state.stream_wake.1.notify_all();
    result
}

pub fn prime_first_frame(state: &AppState, capturer: &mut Box<dyn CaptureBackend>) {
    let epoch_before = state.safety.policy_epoch();
    // Synchronous window/privacy refresh before frame #1; fail closed if enumeration fails.
    let windows = match refresh_window_cache_checked(state) {
        Ok((_, w)) => w,
        Err(err) => {
            invalidate_frames_fail_closed(state, err);
            return;
        }
    };
    for _ in 0..16 {
        let t0 = Instant::now();
        if let Ok(CaptureOutcome::Frame {
            width,
            height,
            origin_x,
            origin_y,
            mut bgra,
            backend,
        }) = capturer.capture_frame(200)
        {
            let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
            let t_red = Instant::now();
            let rc = redact_frame_in_place(
                state, &mut bgra, width, height, origin_x, origin_y, &windows,
            );
            let _tx = state.privacy_transition_lock.lock();
            if state.privacy_publishing_paused.load(Ordering::Acquire)
                || state.safety.policy_epoch() != epoch_before
                || !state.privacy_healthy.load(Ordering::Acquire)
            {
                machdive_core::security::zeroize_bytes(&mut bgra);
                return;
            }
            state.ring.push_redacted_frame_with_epoch(
                bgra,
                width,
                height,
                origin_x,
                origin_y,
                cap_ms,
                t_red.elapsed().as_secs_f32() * 1000.0,
                rc,
                epoch_before,
                backend,
            );
            state.frame_notify.notify_waiters();
            state.observe_wake.1.notify_all();
            state.stream_wake.1.notify_all();
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(windows)]
fn elevate_safety_thread_priority() {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
    };
    // SAFETY: Elevates only the current lightweight safety/privacy thread above normal
    // encoder workers so privacy mask refreshes and hardware hook checks are not starved.
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

#[cfg(not(windows))]
fn elevate_safety_thread_priority() {}

/// Spawns the shared hardened background pipeline used by both `daemon` and stdio `mcp`:
/// - Thread 1 (`machdive-foveastream`): Lazy/on-demand capture + ingress redaction + auto-idle stop
/// - Thread 2 (`machdive-wincache`): Background window/display snapshot refresher
/// - Thread 3A (`machdive-stream-enc`): Dedicated WS/MJPEG live stream encoder
/// - Thread 3B (`machdive-observe-enc`): On-demand Foveal/DeltaPatch pre-encoder
/// - Thread 4 (`machdive-safety-watch`): Always-on 200 Hz active / 20 Hz idle hardware safety watchdog
pub fn spawn_background_threads(
    state: Arc<AppState>,
    initial_capturer: Option<Box<dyn CaptureBackend>>,
) -> Result<(), String> {
    state.input.drain_escape_latch();
    state.safety.set_hardware_hooks_status(
        state.input.hardware_hooks_active(),
        state.input.hardware_hooks_degraded(),
        state.input.hardware_hooks_error(),
    );
    state.safety.set_workstation_lock_state(
        state.input.desktop_lock_state_str(),
        state.input.is_desktop_locked(),
    );

    // Thread 1: Lazy/on-demand FoveaStream capture + ingress redaction + auto-idle stop
    let st_cap = state.clone();
    let frame_interval = Duration::from_micros((1_000_000 / st_cap.target_fps.max(5)) as u64);
    std::thread::Builder::new()
        .name("machdive-foveastream".to_string())
        .spawn(move || {
            let mut capturer: Option<Box<dyn CaptureBackend>> = initial_capturer;
            let mut last_state = MotionState::Idle;
            let mut last_fg = st_cap.a11y.foreground_hwnd_id();
            let mut last_topology: Option<(i32, i32, u32, u32)> = None;
            let pool = st_cap.ring.pool();

            if let Some(cap) = capturer.as_ref() {
                *st_cap.capture_backend_name.write() = cap.backend_name().to_string();
                st_cap
                    .wgc_border_hidden
                    .store(cap.wgc_border_hidden(), Ordering::Release);
                st_cap.capture_active.store(true, Ordering::Release);
                st_cap.capture_wanted.store(true, Ordering::Release);
                *st_cap.capture_state.write() = "active".to_string();
                st_cap
                    .last_capture_activity_ms
                    .store(now_epoch_ms(), Ordering::Release);
            }

            while !st_cap.shutdown.load(Ordering::Relaxed) {
                let has_stream_sub = st_cap.ws_stream_subscribers.load(Ordering::Relaxed) > 0
                    || st_cap.ws_delta_subscribers.load(Ordering::Relaxed) > 0;
                let wanted = st_cap.capture_wanted.load(Ordering::Acquire) || has_stream_sub;

                // Park cleanly when idle (no WGC session open, 0% GPU usage, no OS capture border).
                if capturer.is_none() {
                    if !wanted {
                        let mut guard = st_cap.capture_wake.0.lock();
                        if !st_cap.shutdown.load(Ordering::Relaxed)
                            && !st_cap.capture_wanted.load(Ordering::Acquire)
                            && st_cap.ws_stream_subscribers.load(Ordering::Relaxed) == 0
                            && st_cap.ws_delta_subscribers.load(Ordering::Relaxed) == 0
                        {
                            st_cap
                                .capture_wake
                                .1
                                .wait_for(&mut guard, Duration::from_millis(200));
                        }
                        continue;
                    }

                    let t_wake = Instant::now();
                    *st_cap.capture_state.write() = "starting".to_string();
                    *st_cap.last_capture_error.write() = None;
                    match create_capture_backend_with_options(st_cap.capture_opts) {
                        Ok(mut cap) => {
                            *st_cap.capture_backend_name.write() = cap.backend_name().to_string();
                            st_cap
                                .wgc_border_hidden
                                .store(cap.wgc_border_hidden(), Ordering::Release);
                            prime_first_frame(&st_cap, &mut cap);
                            let wake_ms = t_wake.elapsed().as_secs_f32() * 1000.0;
                            *st_cap.last_wake_ms.write() = wake_ms;
                            st_cap
                                .last_capture_activity_ms
                                .store(now_epoch_ms(), Ordering::Release);
                            st_cap.capture_active.store(true, Ordering::Release);
                            st_cap.capture_healthy.store(true, Ordering::Release);
                            *st_cap.capture_state.write() = "active".to_string();
                            st_cap.audit.record(
                                AuditCategory::Idle,
                                "system",
                                "wake",
                                format!("backend={} wake_ms={wake_ms:.1}", cap.backend_name()),
                            );
                            last_state = MotionState::Idle;
                            last_fg = st_cap.a11y.foreground_hwnd_id();
                            capturer = Some(cap);
                            st_cap.frame_notify.notify_waiters();
                        }
                        Err(e) => {
                            st_cap.audit.record(
                                AuditCategory::Idle,
                                "system",
                                "wake_error",
                                e.clone(),
                            );
                            *st_cap.last_capture_error.write() = Some(e);
                            *st_cap.capture_state.write() = "error".to_string();
                            st_cap.capture_wanted.store(false, Ordering::Release);
                            st_cap.capture_active.store(false, Ordering::Release);
                            st_cap.capture_healthy.store(false, Ordering::Release);
                            st_cap.wgc_border_hidden.store(false, Ordering::Release);
                            st_cap.capture_errors.fetch_add(1, Ordering::Relaxed);
                            st_cap.frame_notify.notify_waiters();
                            std::thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    }
                }

                // Auto-idle stop: release WGC session & zeroize frame buffers when inactive.
                if st_cap.idle_stop_secs > 0
                    && st_cap.active_capture_leases.load(Ordering::Acquire) == 0
                    && !has_stream_sub
                {
                    let last_act = st_cap.last_capture_activity_ms.load(Ordering::Acquire);
                    if now_epoch_ms().saturating_sub(last_act) >= st_cap.idle_stop_secs * 1000 {
                        capturer = None;
                        {
                            let _tx = st_cap.privacy_transition_lock.lock();
                            st_cap.ring.clear_and_zeroize();
                            st_cap.frame_cache.write().clear_and_zeroize();
                        }
                        st_cap.capture_active.store(false, Ordering::Release);
                        st_cap.capture_wanted.store(false, Ordering::Release);
                        st_cap.wgc_border_hidden.store(false, Ordering::Release);
                        *st_cap.capture_state.write() = "idle".to_string();
                        st_cap.audit.record(
                            AuditCategory::Idle,
                            "system",
                            "parked",
                            format!("idle_stop_secs={}", st_cap.idle_stop_secs),
                        );
                        st_cap.frame_notify.notify_waiters();
                        st_cap.stream_notify.notify_waiters();
                        continue;
                    }
                }

                let cap = capturer.as_mut().unwrap();
                let t0 = Instant::now();
                let (dw, dh) = cap.dimensions();
                let expected = (dw as usize).saturating_mul(dh as usize).saturating_mul(4);
                let reuse = if expected > 0 {
                    Some(pool.acquire(expected))
                } else {
                    None
                };

                match cap.capture_frame_into(16, reuse) {
                    Ok(CaptureOutcome::Frame {
                        width,
                        height,
                        origin_x,
                        origin_y,
                        mut bgra,
                        backend,
                    }) => {
                        let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
                        let cur_topo = (origin_x, origin_y, width, height);
                        let topo_changed =
                            last_topology.map(|prev| prev != cur_topo).unwrap_or(false);
                        last_topology = Some(cur_topo);
                        let epoch_before = if topo_changed {
                            let new_ep = {
                                let _tx = st_cap.privacy_transition_lock.lock();
                                st_cap
                                    .privacy_publishing_paused
                                    .store(true, Ordering::Release);
                                st_cap.ring.clear_and_zeroize();
                                st_cap.frame_cache.write().clear_and_zeroize();
                                let ep = st_cap.safety.bump_policy_epoch();
                                st_cap
                                    .privacy_publishing_paused
                                    .store(false, Ordering::Release);
                                ep
                            };
                            st_cap.frame_notify.notify_waiters();
                            st_cap.stream_notify.notify_waiters();
                            new_ep
                        } else {
                            st_cap.safety.policy_epoch()
                        };
                        *st_cap.capture_backend_name.write() = backend.to_string();
                        st_cap
                            .wgc_border_hidden
                            .store(cap.wgc_border_hidden(), Ordering::Release);

                        // Refresh window cache synchronously if focus changed, topology shifted, or > 100 ms stale.
                        let fg_now = st_cap.a11y.foreground_hwnd_id();
                        let cache_stale = topo_changed || {
                            let wc = st_cap.window_cache.read();
                            wc.fg_hwnd != fg_now
                                || wc
                                    .updated_at
                                    .map(|u| u.elapsed() > Duration::from_millis(100))
                                    .unwrap_or(true)
                        };
                        let windows = if cache_stale {
                            match refresh_window_cache_checked(&st_cap) {
                                Ok((_, w)) => {
                                    st_cap.capture_healthy.store(true, Ordering::Release);
                                    w
                                }
                                Err(err) => {
                                    // Fail closed: zeroize raw frame, purge ring/cache, and wake streams.
                                    machdive_core::security::zeroize_bytes(&mut bgra);
                                    invalidate_frames_fail_closed(&st_cap, err);
                                    continue;
                                }
                            }
                        } else {
                            let mask_age_ms = now_epoch_ms().saturating_sub(
                                st_cap.privacy_mask_updated_ms.load(Ordering::Acquire),
                            );
                            if mask_age_ms > crate::daemon::MAX_PRIVACY_MASK_AGE_MS {
                                machdive_core::security::zeroize_bytes(&mut bgra);
                                invalidate_frames_fail_closed(
                                    &st_cap,
                                    format!(
                                        "Privacy mask cache stale ({mask_age_ms} ms > {} ms)",
                                        crate::daemon::MAX_PRIVACY_MASK_AGE_MS
                                    ),
                                );
                                continue;
                            }
                            st_cap.capture_healthy.store(true, Ordering::Release);
                            st_cap.window_cache.read().windows.clone()
                        };

                        let t_red = Instant::now();
                        let redacted_count = redact_frame_in_place(
                            &st_cap, &mut bgra, width, height, origin_x, origin_y, &windows,
                        );
                        let redact_ms = t_red.elapsed().as_secs_f32() * 1000.0;

                        let slot = {
                            let _tx = st_cap.privacy_transition_lock.lock();
                            if st_cap.privacy_publishing_paused.load(Ordering::Acquire)
                                || st_cap.safety.policy_epoch() != epoch_before
                                || !st_cap.privacy_healthy.load(Ordering::Acquire)
                            {
                                machdive_core::security::zeroize_bytes(&mut bgra);
                                continue;
                            }
                            st_cap.ring.push_redacted_frame_with_epoch(
                                bgra,
                                width,
                                height,
                                origin_x,
                                origin_y,
                                cap_ms,
                                redact_ms,
                                redacted_count,
                                epoch_before,
                                backend,
                            )
                        };
                        let ms = slot.diff.motion_state;

                        if ms == MotionState::PopupDetected
                            && last_state != MotionState::PopupDetected
                        {
                            st_cap.events.push(
                                VisualEventKind::PopupAppeared,
                                slot.seq,
                                slot.diff.dirty_bbox,
                                slot.diff.changed_ratio,
                                None,
                            );
                        } else if ms == MotionState::Animating
                            && last_state != MotionState::Animating
                        {
                            st_cap.events.push(
                                VisualEventKind::MotionStarted,
                                slot.seq,
                                slot.diff.dirty_bbox,
                                slot.diff.changed_ratio,
                                None,
                            );
                        } else if ms == MotionState::Settled && last_state == MotionState::Animating
                        {
                            st_cap.events.push(
                                VisualEventKind::UiSettled,
                                slot.seq,
                                None,
                                0.0,
                                None,
                            );
                        } else if slot.diff.dirty_tiles >= 4 {
                            st_cap.events.push(
                                VisualEventKind::RegionMutated,
                                slot.seq,
                                slot.diff.dirty_bbox,
                                slot.diff.changed_ratio,
                                None,
                            );
                        }
                        last_state = ms;

                        if fg_now != last_fg {
                            last_fg = fg_now;
                            st_cap.events.push(
                                VisualEventKind::WindowFocusChanged,
                                slot.seq,
                                None,
                                slot.diff.changed_ratio,
                                None,
                            );
                        }

                        st_cap.frame_notify.notify_waiters();
                        if st_cap.ws_stream_subscribers.load(Ordering::Relaxed) > 0
                            || st_cap.ws_delta_subscribers.load(Ordering::Relaxed) > 0
                        {
                            st_cap.stream_wake.1.notify_all();
                        }
                        let obs_hot = now_epoch_ms()
                            .saturating_sub(st_cap.last_observe_ms.load(Ordering::Relaxed))
                            <= OBSERVE_WARM_WINDOW_MS;
                        if obs_hot {
                            st_cap.observe_wake.1.notify_all();
                        }
                    }
                    Ok(CaptureOutcome::Unchanged) => {
                        st_cap.capture_healthy.store(true, Ordering::Release);
                        st_cap.ring.mark_unchanged();
                        let fg_now = st_cap.a11y.foreground_hwnd_id();
                        if fg_now != last_fg {
                            last_fg = fg_now;
                            let seq = st_cap.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
                            st_cap.events.push(
                                VisualEventKind::WindowFocusChanged,
                                seq,
                                None,
                                0.0,
                                None,
                            );
                            st_cap.frame_notify.notify_waiters();
                        }
                    }
                    Err(_) => {
                        st_cap.capture_errors.fetch_add(1, Ordering::Relaxed);
                        st_cap.capture_healthy.store(false, Ordering::Release);
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                let elapsed = t0.elapsed();
                if elapsed < frame_interval {
                    std::thread::sleep(frame_interval - elapsed);
                }
            }
        })
        .map_err(|e| format!("failed to spawn capture thread: {e}"))?;

    // Thread 2: WindowCache refresher (45 ms active, 250 ms idle) + periodic clip retention cleanup
    let st_win = state.clone();
    std::thread::Builder::new()
        .name("machdive-wincache".to_string())
        .spawn(move || {
            elevate_safety_thread_priority();
            let mut last_cleanup = Instant::now();
            while !st_win.shutdown.load(Ordering::Relaxed) {
                let _ = refresh_window_cache(&st_win);
                if last_cleanup.elapsed() >= Duration::from_secs(60) {
                    cleanup_expired_clips(&st_win.managed_clips_dir, st_win.clip_retention_secs);
                    last_cleanup = Instant::now();
                }
                let sleep_ms = if st_win.capture_active.load(Ordering::Acquire) {
                    45
                } else {
                    250
                };
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
        })
        .map_err(|e| format!("failed to spawn wincache thread: {e}"))?;

    // Thread 3A: Event-driven WS/MJPEG live video stream encoder (direct SIMD BGRA->JPEG)
    let st_stream = state.clone();
    std::thread::Builder::new()
        .name("machdive-stream-enc".to_string())
        .spawn(move || {
            let mut last_seq = 0u64;
            let mut last_epoch = u64::MAX;
            while !st_stream.shutdown.load(Ordering::Relaxed) {
                if !st_stream.capture_active.load(Ordering::Acquire) {
                    last_seq = 0;
                    last_epoch = u64::MAX;
                    let mut lk = st_stream.stream_wake.0.lock();
                    st_stream
                        .stream_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(100));
                    continue;
                }
                let has_stream_sub = st_stream.ws_stream_subscribers.load(Ordering::Relaxed) > 0;
                let has_delta_sub = st_stream.ws_delta_subscribers.load(Ordering::Relaxed) > 0;
                if !has_stream_sub && !has_delta_sub {
                    let mut lk = st_stream.stream_wake.0.lock();
                    st_stream
                        .stream_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(100));
                    continue;
                }
                let cur_epoch = st_stream.safety.policy_epoch();
                if st_stream.privacy_publishing_paused.load(Ordering::Acquire)
                    || !st_stream.privacy_healthy.load(Ordering::Acquire)
                {
                    let mut lk = st_stream.stream_wake.0.lock();
                    st_stream
                        .stream_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(16));
                    continue;
                }
                let Some((latest, _)) = st_stream.ring.latest_for_epoch(cur_epoch) else {
                    let mut lk = st_stream.stream_wake.0.lock();
                    st_stream
                        .stream_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(16));
                    continue;
                };
                if latest.seq == last_seq && cur_epoch == last_epoch {
                    let mut lk = st_stream.stream_wake.0.lock();
                    st_stream
                        .stream_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(25));
                    continue;
                }
                last_seq = latest.seq;
                last_epoch = cur_epoch;
                let cursor = st_stream.input.get_cursor_pos();

                let mut stream_img = None;
                if has_stream_sub {
                    let t_s = Instant::now();
                    stream_img = encode_bgra_scaled_jpeg_parallel(
                        Arc::clone(&latest.bgra),
                        latest.width,
                        latest.height,
                        0.5,
                        68,
                    )
                    .ok()
                    .map(|(bytes, mime_type, sw, sh)| {
                        crate::daemon::CachedImage {
                            seq: latest.seq,
                            timestamp_us: latest.timestamp_us,
                            width: sw,
                            height: sh,
                            mime_type,
                            bytes: Arc::new(bytes),
                            base64: Arc::new(String::new()),
                            foveal_crop_rect: None,
                            redacted_windows: latest.redacted_windows,
                            encode_ms: t_s.elapsed().as_secs_f32() * 1000.0,
                            processing_ms: latest.processing_ms,
                            policy_epoch: cur_epoch,
                        }
                    });
                }

                let mut delta_img = None;
                if has_delta_sub {
                    let t_d = Instant::now();
                    delta_img = render_observation(
                        &latest,
                        &[],
                        ObserveMode::DeltaPatch,
                        1.0,
                        78,
                        ImageFormat::Jpeg,
                        cursor,
                        &[],
                        false,
                        &[],
                    )
                    .ok()
                    .map(|r| {
                        use base64::Engine;
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&r.bytes);
                        crate::daemon::CachedImage {
                            seq: latest.seq,
                            timestamp_us: latest.timestamp_us,
                            width: r.width,
                            height: r.height,
                            mime_type: r.mime_type,
                            bytes: Arc::new(r.bytes),
                            base64: Arc::new(b64),
                            foveal_crop_rect: r.foveal_crop_rect,
                            redacted_windows: latest.redacted_windows,
                            encode_ms: t_d.elapsed().as_secs_f32() * 1000.0,
                            processing_ms: latest.processing_ms,
                            policy_epoch: cur_epoch,
                        }
                    });
                }

                {
                    let _tx = st_stream.privacy_transition_lock.lock();
                    if privacy_stream_epoch(&st_stream) != Ok(cur_epoch) {
                        if let Some(img) = stream_img.take() {
                            img.zeroize_if_unique();
                        }
                        if let Some(img) = delta_img.take() {
                            img.zeroize_if_unique();
                        }
                        continue;
                    }
                    let mut fc = st_stream.frame_cache.write();
                    if stream_img.is_some() {
                        if let Some(old) = fc.stream.take() {
                            old.zeroize_if_unique();
                        }
                        fc.stream = stream_img;
                    }
                    if delta_img.is_some() {
                        if let Some(old) = fc.delta_patch.take() {
                            old.zeroize_if_unique();
                        }
                        fc.delta_patch = delta_img;
                    }
                }
                st_stream.stream_notify.notify_waiters();
            }
        })
        .map_err(|e| format!("failed to spawn stream encoder thread: {e}"))?;

    // Thread 3B: Event-driven Foveal / DeltaPatch pre-encoder with staged publish
    let st_obs = state.clone();
    std::thread::Builder::new()
        .name("machdive-observe-enc".to_string())
        .spawn(move || {
            let mut last_seq = 0u64;
            let mut last_encoded_dirty_seq = 0u64;
            let mut last_encoded_epoch = u64::MAX;
            let mut warmed = false;
            while !st_obs.shutdown.load(Ordering::Relaxed) {
                if !st_obs.capture_active.load(Ordering::Acquire) {
                    last_seq = 0;
                    last_encoded_dirty_seq = 0;
                    last_encoded_epoch = u64::MAX;
                    warmed = false;
                    let mut lk = st_obs.observe_wake.0.lock();
                    st_obs
                        .observe_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(100));
                    continue;
                }
                let last_obs = st_obs.last_observe_ms.load(Ordering::Relaxed);
                let now_ms = now_epoch_ms();
                let obs_active =
                    !warmed || now_ms.saturating_sub(last_obs) <= OBSERVE_WARM_WINDOW_MS;
                if !obs_active {
                    let mut lk = st_obs.observe_wake.0.lock();
                    st_obs
                        .observe_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(100));
                    continue;
                }
                let cur_epoch = st_obs.safety.policy_epoch();
                if st_obs.privacy_publishing_paused.load(Ordering::Acquire)
                    || !st_obs.privacy_healthy.load(Ordering::Acquire)
                {
                    std::thread::sleep(Duration::from_millis(8));
                    continue;
                }
                let Some((latest, _)) = st_obs.ring.latest_for_epoch(cur_epoch) else {
                    let mut lk = st_obs.observe_wake.0.lock();
                    st_obs
                        .observe_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(25));
                    continue;
                };
                let dirty_seq = st_obs.ring.last_dirty_seq();
                let cache_ready = {
                    let fc = st_obs.frame_cache.read();
                    fc.delta_patch
                        .as_ref()
                        .map(|c| c.policy_epoch == cur_epoch)
                        .unwrap_or(false)
                        && fc
                            .foveal
                            .as_ref()
                            .map(|c| c.policy_epoch == cur_epoch)
                            .unwrap_or(false)
                };
                if (latest.seq == last_seq
                    || (dirty_seq == last_encoded_dirty_seq && cur_epoch == last_encoded_epoch))
                    && cache_ready
                {
                    let mut lk = st_obs.observe_wake.0.lock();
                    st_obs
                        .observe_wake
                        .1
                        .wait_for(&mut lk, Duration::from_millis(25));
                    continue;
                }
                last_seq = latest.seq;
                warmed = true;
                let cursor = st_obs.input.get_cursor_pos();

                // Stage 1: encode and immediately publish compact delta_patch (~1-3 ms)
                let t_d = Instant::now();
                let delta_img = render_observation(
                    &latest,
                    &[],
                    ObserveMode::DeltaPatch,
                    1.0,
                    78,
                    ImageFormat::Jpeg,
                    cursor,
                    &[],
                    false,
                    &[],
                )
                .ok()
                .map(|r| {
                    use base64::Engine;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&r.bytes);
                    crate::daemon::CachedImage {
                        seq: latest.seq,
                        timestamp_us: latest.timestamp_us,
                        width: r.width,
                        height: r.height,
                        mime_type: r.mime_type,
                        bytes: Arc::new(r.bytes),
                        base64: Arc::new(b64),
                        foveal_crop_rect: r.foveal_crop_rect,
                        redacted_windows: latest.redacted_windows,
                        encode_ms: t_d.elapsed().as_secs_f32() * 1000.0,
                        processing_ms: latest.processing_ms,
                        policy_epoch: cur_epoch,
                    }
                });
                if let Some(d_img) = delta_img {
                    let _tx = st_obs.privacy_transition_lock.lock();
                    if privacy_stream_epoch(&st_obs) == Ok(cur_epoch) {
                        let mut fc = st_obs.frame_cache.write();
                        if let Some(old) = fc.delta_patch.take() {
                            old.zeroize_if_unique();
                        }
                        fc.delta_patch = Some(d_img);
                    } else {
                        d_img.zeroize_if_unique();
                        continue;
                    }
                }

                // Stage 2: encode and publish foveal overview + 1:1 crop
                let t_f = Instant::now();
                let foveal_img = render_observation(
                    &latest,
                    &[],
                    ObserveMode::Foveal,
                    0.55,
                    78,
                    ImageFormat::Jpeg,
                    cursor,
                    &[],
                    true,
                    &[],
                )
                .ok()
                .map(|r| {
                    use base64::Engine;
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&r.bytes);
                    crate::daemon::CachedImage {
                        seq: latest.seq,
                        timestamp_us: latest.timestamp_us,
                        width: r.width,
                        height: r.height,
                        mime_type: r.mime_type,
                        bytes: Arc::new(r.bytes),
                        base64: Arc::new(b64),
                        foveal_crop_rect: r.foveal_crop_rect,
                        redacted_windows: latest.redacted_windows,
                        encode_ms: t_f.elapsed().as_secs_f32() * 1000.0,
                        processing_ms: latest.processing_ms,
                        policy_epoch: cur_epoch,
                    }
                });
                if let Some(f_img) = foveal_img {
                    let _tx = st_obs.privacy_transition_lock.lock();
                    if privacy_stream_epoch(&st_obs) == Ok(cur_epoch) {
                        let mut fc = st_obs.frame_cache.write();
                        if let Some(old) = fc.foveal.take() {
                            old.zeroize_if_unique();
                        }
                        fc.foveal = Some(f_img);
                        last_encoded_dirty_seq = dirty_seq;
                        last_encoded_epoch = cur_epoch;
                    } else {
                        f_img.zeroize_if_unique();
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn observe encoder thread: {e}"))?;

    // Thread 4: Always-on Hardware Emergency Stop Watchdog (200 Hz active batch, 20 Hz idle).
    // NEVER stops during lazy capture idle so physical ESC and Ctrl+Alt+Shift+R always respond.
    let st_safe = state;
    std::thread::Builder::new()
        .name("machdive-safety-watch".to_string())
        .spawn(move || {
            elevate_safety_thread_priority();
            let mut lock_check_tick = 0u32;
            let mut prev_hooks_degraded = st_safe.input.hardware_hooks_degraded();
            let mut last_probe_at = Instant::now()
                .checked_sub(Duration::from_secs(9))
                .unwrap_or_else(Instant::now);
            while !st_safe.shutdown.load(Ordering::Relaxed) {
                let batch_active = st_safe.safety.is_batch_active();

                // Update workstation lock state, hook health (with bounded retry), and audit sink health.
                lock_check_tick = lock_check_tick.wrapping_add(1);
                let lock_div = if batch_active { 40 } else { 20 };
                if lock_check_tick.is_multiple_of(lock_div) {
                    let lock_state = st_safe.input.desktop_lock_state_str();
                    let is_locked = st_safe.input.is_desktop_locked();
                    st_safe
                        .safety
                        .set_workstation_lock_state(lock_state, is_locked);

                    if st_safe.input.hardware_hooks_degraded() {
                        let _ = st_safe.input.retry_hardware_hooks();
                    } else if st_safe.input.hardware_hooks_active() {
                        let ping_ok = st_safe.input.ping_hardware_hooks();
                        let age_ms = st_safe.input.hardware_hook_heartbeat_age_ms();
                        st_safe.safety.set_hook_heartbeat_age_ms(age_ms);
                        let stale_age = age_ms.unwrap_or(0);
                        if !ping_ok || stale_age > 3_000 {
                            st_safe.input.report_hooks_heartbeat_lost(stale_age);
                            st_safe.audit.record(
                                AuditCategory::Safety,
                                "hardware",
                                "hooks_heartbeat_lost",
                                format!("ping_ok={ping_ok} heartbeat_age_ms={stale_age}"),
                            );
                        } else if !is_locked {
                            // M1: Active hook probe every 2s during active batch / 10s otherwise.
                            let probe_interval = if batch_active {
                                Duration::from_secs(2)
                            } else {
                                Duration::from_secs(10)
                            };
                            if last_probe_at.elapsed() >= probe_interval {
                                last_probe_at = Instant::now();
                                match st_safe.input.run_hardware_hook_probe(250) {
                                    Ok(ts) => {
                                        st_safe
                                            .safety
                                            .set_hardware_hooks_last_probe_ok_ms(Some(ts));
                                    }
                                    Err(reason) => {
                                        st_safe.input.report_hooks_probe_failed(reason.clone());
                                        st_safe.audit.record(
                                            AuditCategory::Safety,
                                            "hardware",
                                            "hooks_probe_failed",
                                            reason,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    let hooks_active = st_safe.input.hardware_hooks_active();
                    let hooks_degraded = st_safe.input.hardware_hooks_degraded();
                    let hooks_err = st_safe.input.hardware_hooks_error();
                    st_safe.safety.set_hardware_hooks_status(
                        hooks_active,
                        hooks_degraded,
                        hooks_err.clone(),
                    );
                    if let Some(ts) = st_safe.input.hardware_hooks_last_probe_ok_ms() {
                        st_safe
                            .safety
                            .set_hardware_hooks_last_probe_ok_ms(Some(ts));
                    }
                    if hooks_degraded != prev_hooks_degraded {
                        prev_hooks_degraded = hooks_degraded;
                        st_safe.audit.record(
                            AuditCategory::Safety,
                            "hardware",
                            if hooks_degraded {
                                "hooks_degraded"
                            } else {
                                "hooks_recovered"
                            },
                            hooks_err.unwrap_or_else(|| "hook status changed".to_string()),
                        );
                    }

                    let sink = st_safe.audit.sink_status();
                    st_safe
                        .safety
                        .set_audit_sink_health(sink.degraded, sink.write_errors);
                }

                // Physical hardware approval/deny hotkeys (Ctrl+Alt+Shift+Y / N) bound to displayed request (H5).
                if let Some(ts) = st_safe.input.consume_hardware_approve() {
                    if let Some((req_id, sum_hash)) =
                        st_safe.approvals.record_physical_approve_for_displayed(ts)
                    {
                        st_safe.audit.record(
                            AuditCategory::Approval,
                            "hardware",
                            "physical_approve_attested",
                            format!(
                                "Physical Ctrl+Alt+Shift+Y bound to request_id={req_id} displayed_summary_hash={sum_hash}"
                            ),
                        );
                    }
                }
                if st_safe.input.consume_hardware_deny() {
                    st_safe.hud.clear_approval_prompt();
                    if let Some(req_id) = st_safe.approvals.deny_displayed_pending() {
                        st_safe.audit.record(
                            AuditCategory::Approval,
                            "hardware",
                            "physical_deny_triggered",
                            format!(
                                "Denied displayed approval request {req_id} via Ctrl+Alt+Shift+N"
                            ),
                        );
                    }
                }

                // Physical hardware resume hotkey (Ctrl+Alt+Shift+R) clears emergency stop.
                if st_safe.input.consume_hardware_resume() && st_safe.safety.is_stopped() {
                    st_safe.safety.resume_by_hardware();
                    st_safe.input.drain_escape_latch();
                    st_safe.audit.record(
                        AuditCategory::Safety,
                        "hardware",
                        "resumed",
                        "Physical Ctrl+Alt+Shift+R cleared emergency stop",
                    );
                } else if batch_active || !st_safe.safety.is_stopped() {
                    if st_safe.input.is_escape_pressed() {
                        st_safe.safety.record_takeover(
                            "Physical ESC key pressed — emergency stop activated".to_string(),
                        );
                        st_safe.input.release_all_held();
                        st_safe.audit.record(
                            AuditCategory::Safety,
                            "hardware",
                            "emergency_stop",
                            "Physical ESC key pressed",
                        );
                    } else if batch_active {
                        let cursor = st_safe.input.get_cursor_pos();
                        if let Some(reason) = st_safe.safety.check_takeover(cursor, false) {
                            st_safe.input.release_all_held();
                            st_safe.audit.record(
                                AuditCategory::Safety,
                                "hardware",
                                "mouse_takeover",
                                reason,
                            );
                        }
                    }
                }
                let sleep_ms = if batch_active { 5 } else { 50 };
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
        })
        .map_err(|e| format!("failed to spawn safety watchdog thread: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod privacy_race_tests {
    use super::*;
    use machdive_core::ring_buffer::VideoRingBuffer;
    use machdive_core::safety::SafetyGuard;
    use parking_lot::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;

    #[test]
    fn privacy_epoch_monotonicity_under_2000_concurrent_transitions() {
        let ring = Arc::new(VideoRingBuffer::new(16));
        let safety = Arc::new(SafetyGuard::new());
        let transition_lock = Arc::new(Mutex::new(()));
        let paused = Arc::new(AtomicBool::new(false));
        let healthy = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let leaked = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        // Writer thread: simulates capture -> redact -> locked publish
        let r_w = ring.clone();
        let s_w = safety.clone();
        let l_w = transition_lock.clone();
        let p_w = paused.clone();
        let h_w = healthy.clone();
        let st_w = stop.clone();
        let writer = std::thread::spawn(move || {
            let mut seq = 0u64;
            while !st_w.load(Ordering::Acquire) {
                seq += 1;
                let epoch_before = s_w.policy_epoch();
                let mut frame = vec![(seq & 0xFF) as u8; 64 * 64 * 4];
                let _guard = l_w.lock();
                if p_w.load(Ordering::Acquire)
                    || s_w.policy_epoch() != epoch_before
                    || !h_w.load(Ordering::Acquire)
                {
                    machdive_core::security::zeroize_bytes(&mut frame);
                    assert!(frame.iter().all(|&b| b == 0));
                    continue;
                }
                r_w.push_redacted_frame_with_epoch(
                    frame,
                    64,
                    64,
                    0,
                    0,
                    0.1,
                    0.1,
                    0,
                    epoch_before,
                    "race_test",
                );
            }
        });

        // Reader thread: simulates /observe & /ws/live verifying epoch monotonicity
        let r_r = ring.clone();
        let s_r = safety.clone();
        let p_r = paused.clone();
        let h_r = healthy.clone();
        let st_r = stop.clone();
        let lk_r = leaked.clone();
        let reader = std::thread::spawn(move || {
            while !st_r.load(Ordering::Acquire) {
                let ep = s_r.policy_epoch();
                if p_r.load(Ordering::Acquire) || !h_r.load(Ordering::Acquire) {
                    continue;
                }
                if let Some((slot, _)) = r_r.latest_for_epoch(ep) {
                    if slot.policy_epoch != ep {
                        lk_r.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });

        // Policy transitioner: 2,000 atomic policy epoch bumps + ring zeroize
        for i in 0..2_000usize {
            let _guard = transition_lock.lock();
            paused.store(true, Ordering::Release);
            ring.clear_and_zeroize();
            let before = safety.policy_epoch();
            safety.add_blocklist(vec![format!("secret_app_{i}")]);
            let after = safety.policy_epoch();
            assert!(after > before, "policy_epoch must strictly increase");
            // Simulate intermittent mask refresh failure (every 50th iteration)
            let fail = i % 50 == 49;
            healthy.store(!fail, Ordering::Release);
            paused.store(false, Ordering::Release);
            drop(_guard);
            if fail {
                assert!(
                    ring.is_empty(),
                    "ring must stay empty during failed mask refresh"
                );
            }
            if i % 250 == 0 {
                std::thread::yield_now();
            }
        }

        stop.store(true, Ordering::Release);
        writer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(leaked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn barrier_forced_stale_epoch_frame_is_zeroized_and_suppressed() {
        let ring = Arc::new(VideoRingBuffer::new(8));
        let safety = Arc::new(SafetyGuard::new());
        let transition_lock = Arc::new(Mutex::new(()));
        let paused = Arc::new(AtomicBool::new(false));
        let healthy = Arc::new(AtomicBool::new(true));
        let captured_barrier = Arc::new(Barrier::new(2));
        let transitioned_barrier = Arc::new(Barrier::new(2));

        let epoch_start = safety.policy_epoch();
        let r_w = ring.clone();
        let s_w = safety.clone();
        let l_w = transition_lock.clone();
        let p_w = paused.clone();
        let h_w = healthy.clone();
        let cb_w = captured_barrier.clone();
        let tb_w = transitioned_barrier.clone();

        let t_cap = std::thread::spawn(move || {
            let epoch_before = s_w.policy_epoch();
            let mut raw = vec![0xABu8; 32 * 32 * 4];
            cb_w.wait();
            tb_w.wait();
            let _tx = l_w.lock();
            if p_w.load(Ordering::Acquire)
                || s_w.policy_epoch() != epoch_before
                || !h_w.load(Ordering::Acquire)
            {
                machdive_core::security::zeroize_bytes(&mut raw);
                assert!(raw.iter().all(|&b| b == 0));
                return false;
            }
            r_w.push_redacted_frame_with_epoch(
                raw,
                32,
                32,
                0,
                0,
                0.1,
                0.1,
                0,
                epoch_before,
                "barrier_test",
            );
            true
        });

        captured_barrier.wait();
        {
            let _tx = transition_lock.lock();
            paused.store(true, Ordering::Release);
            ring.clear_and_zeroize();
            safety.add_blocklist(vec!["password_vault".to_string()]);
            paused.store(false, Ordering::Release);
        }
        transitioned_barrier.wait();

        let published = t_cap.join().unwrap();
        assert!(!published, "stale pre-transition frame must never publish");
        assert!(ring.latest_for_epoch(epoch_start).is_none());
        assert!(ring.latest_for_epoch(safety.policy_epoch()).is_none());
    }

    #[test]
    fn cached_image_and_pre_encoded_cache_clear_zeroizes_unique_buffers() {
        use crate::daemon::{CachedImage, PreEncodedCache};

        let bytes = vec![0xDEu8; 256];
        let b64 = "SECRET_BASE64_PAYLOAD_DATA".to_string();
        let make_img = |seq: u64, ep: u64| CachedImage {
            seq,
            timestamp_us: 1,
            width: 8,
            height: 8,
            mime_type: "image/jpeg".to_string(),
            bytes: Arc::new(bytes.clone()),
            base64: Arc::new(b64.clone()),
            foveal_crop_rect: None,
            redacted_windows: 0,
            encode_ms: 0.1,
            processing_ms: 0.1,
            policy_epoch: ep,
        };

        let mut cache = PreEncodedCache {
            foveal: Some(make_img(1, 1)),
            delta_patch: Some(make_img(1, 1)),
            stream: Some(make_img(1, 1)),
        };
        cache.clear_and_zeroize();
        assert!(cache.foveal.is_none());
        assert!(cache.delta_patch.is_none());
        assert!(cache.stream.is_none());
    }

    #[test]
    fn frame_cache_and_privacy_stream_epoch_fail_closed_and_wake_streams() {
        use crate::daemon::CachedImage;
        use machdive_core::protocol::DisplayInfo;

        struct ToggleA11y {
            fail: Arc<AtomicBool>,
        }
        impl crate::platform::A11yBackend for ToggleA11y {
            fn list_displays(&self) -> Vec<DisplayInfo> {
                vec![DisplayInfo {
                    index: 0,
                    name: "test".to_string(),
                    origin_x: 0,
                    origin_y: 0,
                    width: 64,
                    height: 64,
                    scale_factor: 1.0,
                    is_primary: true,
                }]
            }
            fn list_windows(&self) -> Vec<WindowInfo> {
                if self.fail.load(Ordering::Acquire) {
                    Vec::new()
                } else {
                    vec![WindowInfo {
                        id: 1,
                        title: "ok".to_string(),
                        process_name: "ok.exe".to_string(),
                        pid: 1234,
                        bounds: machdive_core::protocol::Rect::new(0, 0, 64, 64),
                        is_foreground: true,
                        is_minimized: false,
                    }]
                }
            }
            fn try_list_windows(&self) -> Result<Vec<WindowInfo>, String> {
                if self.fail.load(Ordering::Acquire) {
                    Err("simulated EnumWindows failure".to_string())
                } else {
                    Ok(self.list_windows())
                }
            }
            fn list_elements(
                &self,
                _app_filter: Option<&str>,
                _limit: usize,
            ) -> Vec<machdive_core::protocol::UiElement> {
                Vec::new()
            }
            fn foreground_hwnd_id(&self) -> u64 {
                1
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

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let st =
            crate::daemon::actions::tests::test_state_for_privacy(Arc::new(Box::new(ToggleA11y {
                fail: fail.clone(),
            })));
        st.privacy_mask_updated_ms
            .store(now_epoch_ms(), Ordering::Release);
        let state = Arc::new(st);

        let ep1 = privacy_stream_epoch(&state).expect("fresh healthy mask must pass");
        state.ring.push_redacted_frame_with_epoch(
            vec![0xAA; 16 * 16 * 4],
            16,
            16,
            0,
            0,
            0.1,
            0.1,
            0,
            ep1,
            "test",
        );
        state.frame_cache.write().stream = Some(CachedImage {
            seq: 1,
            timestamp_us: 1,
            width: 16,
            height: 16,
            mime_type: "image/jpeg".to_string(),
            bytes: Arc::new(vec![0xFF; 64]),
            base64: Arc::new(String::new()),
            foveal_crop_rect: None,
            redacted_windows: 0,
            encode_ms: 0.1,
            processing_ms: 0.1,
            policy_epoch: ep1,
        });

        // Simulate paused transition: refresh_window_cache_checked must NOT flip privacy_healthy true.
        state
            .privacy_publishing_paused
            .store(true, Ordering::Release);
        state.privacy_healthy.store(false, Ordering::Release);
        let _ = refresh_window_cache_checked(&state);
        assert!(
            !state.privacy_healthy.load(Ordering::Acquire),
            "wincache refresh must not flip privacy_healthy=true while paused"
        );
        assert_eq!(privacy_stream_epoch(&state), Err("privacy_transition"));
        state
            .privacy_publishing_paused
            .store(false, Ordering::Release);
        state.privacy_healthy.store(true, Ordering::Release);

        // Simulate EnumWindows failure: invalidate_frames_fail_closed purges ring & cache and wakes stream_notify.
        fail.store(true, Ordering::Release);
        rt.block_on(async {
            let notified = state.stream_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let _ = refresh_window_cache(&state);
            tokio::time::timeout(Duration::from_millis(50), notified)
                .await
                .expect("stream_notify must wake immediately on fail-closed invalidation");
        });
        assert!(state.ring.is_empty());
        assert!(state.frame_cache.read().stream.is_none());
        assert_eq!(privacy_stream_epoch(&state), Err("privacy_suppressed"));

        // Stale mask timestamp must fail closed even when healthy=true.
        fail.store(false, Ordering::Release);
        state.privacy_healthy.store(true, Ordering::Release);
        state.privacy_mask_updated_ms.store(
            now_epoch_ms().saturating_sub(crate::daemon::MAX_PRIVACY_MASK_AGE_MS + 100),
            Ordering::Release,
        );
        assert_eq!(privacy_stream_epoch(&state), Err("privacy_mask_stale"));

        // Healthy transition must strictly advance policy_epoch and restore privacy_stream_epoch.
        let ep2 = transition_privacy_policy(&state, || Ok(())).expect("transition must recover");
        assert!(ep2 > ep1);
        assert_eq!(privacy_stream_epoch(&state), Ok(ep2));
    }
}
