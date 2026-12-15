use crate::platform::{
    create_a11y_backend, create_capture_backend, create_hud_backend, create_input_backend,
    A11yBackend, CaptureOutcome, HudBackend, InputBackend,
};
use crate::video_clip::encode_ring_clip;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use futures_util::stream;
use machdive_core::compositor::render_observation;
use machdive_core::mcp::{mcp_initialize_result, mcp_tools_list, JsonRpcRequest, JsonRpcResponse};
use machdive_core::protocol::{
    ActBatchRequest, ActBatchResponse, ActionStep, ClipRequest, DaemonStatus, ImageFormat,
    ObserveMode, ObserveRequest, ObserveResponse, Rect, StepResult, WatchEvent, WatchRequest,
    WatchResponse,
};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::SafetyGuard;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const COCKPIT_HTML: &str = include_str!("cockpit.html");

#[derive(Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub started_at: String,
    pub backend: String,
}

pub struct AppState {
    pub started_at: Instant,
    pub port: u16,
    pub token: String,
    pub target_fps: u32,
    pub ring: Arc<VideoRingBuffer>,
    pub input: Arc<Box<dyn InputBackend>>,
    pub a11y: Arc<Box<dyn A11yBackend>>,
    pub hud: Arc<Box<dyn HudBackend>>,
    pub safety: Arc<SafetyGuard>,
    pub shutdown: Arc<AtomicBool>,
    pub shutdown_notify: Arc<Notify>,
    pub backend_name: String,
}

pub fn session_file_path() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".machdive").join("session.json")
}

pub fn read_session_file() -> Option<SessionInfo> {
    let path = session_file_path();
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&txt).ok()
}

pub async fn run_daemon(
    port: u16,
    fps: u32,
    display_index: usize,
    hud_on: bool,
) -> Result<(), String> {
    let fps = fps.clamp(5, 60);
    let ring = Arc::new(VideoRingBuffer::new(180));
    let mut capturer = create_capture_backend(display_index)?;
    let backend_name = capturer.backend_name().to_string();

    // Prime ring buffer with first frame synchronously so immediate observe calls never see empty buffer
    for _ in 0..5 {
        let t0 = Instant::now();
        if let Ok(CaptureOutcome::Frame {
            width,
            height,
            bgra,
            backend,
        }) = capturer.capture_frame(200)
        {
            ring.push_frame(bgra, width, height, t0.elapsed().as_secs_f32() * 1000.0, backend);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_cap = shutdown.clone();
    let ring_cap = ring.clone();
    let frame_interval = Duration::from_micros((1_000_000 / fps) as u64);

    std::thread::Builder::new()
        .name("machdive-foveastream".to_string())
        .spawn(move || {
            while !shutdown_cap.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                match capturer.capture_frame(16) {
                    Ok(CaptureOutcome::Frame {
                        width,
                        height,
                        bgra,
                        backend,
                    }) => {
                        let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
                        ring_cap.push_frame(bgra, width, height, cap_ms, backend);
                    }
                    Ok(CaptureOutcome::Unchanged) => {
                        ring_cap.mark_unchanged();
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(30));
                    }
                }
                let elapsed = t0.elapsed();
                if elapsed < frame_interval {
                    std::thread::sleep(frame_interval - elapsed);
                }
            }
        })
        .map_err(|e| format!("failed to spawn capture thread: {e}"))?;

    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{port} failed: {e}"))?;
    let actual_port = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();

    let session = SessionInfo {
        pid: std::process::id(),
        port: actual_port,
        token: token.clone(),
        started_at: chrono::Utc::now().to_rfc3339(),
        backend: backend_name.clone(),
    };
    let s_path = session_file_path();
    if let Some(parent) = s_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&s_path, serde_json::to_string_pretty(&session).unwrap_or_default());

    let shutdown_notify = Arc::new(Notify::new());
    let state = Arc::new(AppState {
        started_at: Instant::now(),
        port: actual_port,
        token,
        target_fps: fps,
        ring,
        input: Arc::new(create_input_backend()),
        a11y: Arc::new(create_a11y_backend()),
        hud: Arc::new(create_hud_backend(hud_on)),
        safety: Arc::new(SafetyGuard::new()),
        shutdown: shutdown.clone(),
        shutdown_notify: shutdown_notify.clone(),
        backend_name,
    });

    let app = Router::new()
        .route("/", get(handle_cockpit))
        .route("/health", get(handle_health))
        .route("/status", get(handle_status))
        .route("/observe", post(handle_observe))
        .route("/watch", post(handle_watch))
        .route("/act", post(handle_act))
        .route("/clip", post(handle_clip))
        .route("/windows", get(handle_windows))
        .route("/elements", get(handle_elements))
        .route("/hud", post(handle_hud))
        .route("/safety", post(handle_safety))
        .route("/stop", post(handle_stop))
        .route("/stream/mjpeg", get(handle_mjpeg))
        .route("/ws/live", get(handle_ws_live))
        .route("/mcp", post(handle_http_mcp))
        .with_state(state.clone());

    let shutdown_wait = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_notify.notified() => {}
        }
        shutdown.store(true, Ordering::Relaxed);
        state.input.release_all_held();
        let _ = std::fs::remove_file(&s_path);
    };

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_wait)
        .await
        .map_err(|e| format!("axum serve error: {e}"))?;

    Ok(())
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    token: Option<String>,
    fps: Option<u32>,
    scale: Option<f32>,
    q: Option<u8>,
    app: Option<String>,
}

fn check_auth(state: &AppState, headers: &HeaderMap, query_token: Option<&str>) -> Result<(), StatusCode> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            if tok == state.token {
                return Ok(());
            }
        }
    }
    if let Some(qt) = query_token {
        if qt == state.token {
            return Ok(());
        }
    }
    Err(StatusCode::UNAUTHORIZED)
}

async fn handle_cockpit() -> Html<&'static str> {
    Html(COCKPIT_HTML)
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "port": state.port,
        "backend": state.backend_name,
        "frames": state.ring.len()
    }))
}

async fn handle_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<Json<DaemonStatus>, StatusCode> {
    check_auth(&state, &headers, q.token.as_deref())?;
    Ok(Json(build_status(&state)))
}

pub fn build_status(state: &AppState) -> DaemonStatus {
    let latest = state.ring.latest();
    let (sw, sh, fps, cap_ms, diff_ms) = match latest {
        Some((slot, m)) => (slot.width, slot.height, m.fps, m.capture_ms, m.diff_ms),
        None => (0, 0, 0.0, 0.0, 0.0),
    };
    DaemonStatus {
        ok: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        pid: std::process::id(),
        port: state.port,
        uptime_seconds: state.started_at.elapsed().as_secs_f64(),
        capture_backend: state.backend_name.clone(),
        screen_width: sw,
        screen_height: sh,
        ring_capacity: state.ring.capacity(),
        ring_len: state.ring.len(),
        target_fps: state.target_fps,
        actual_fps: fps,
        last_capture_ms: cap_ms,
        last_diff_ms: diff_ms,
        hud_enabled: state.hud.is_enabled(),
        safety: state.safety.state(),
    }
}

async fn handle_observe(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ObserveRequest>,
) -> Result<Json<ObserveResponse>, (StatusCode, String)> {
    check_auth(&state, &headers, None).map_err(|s| (s, "Unauthorized".into()))?;
    observe_internal(&state, req).map(Json).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub fn observe_internal(state: &AppState, req: ObserveRequest) -> Result<ObserveResponse, String> {
    let t_enc = Instant::now();
    let (latest, metrics) = state
        .ring
        .latest()
        .ok_or_else(|| "Ring buffer has no captured frames yet".to_string())?;

    let windows = state.a11y.list_windows();
    let masks = state.safety.privacy_masks_for_windows(&windows);
    let active_window = windows.iter().find(|w| w.is_foreground).cloned();
    let elements = if req.include_elements {
        state
            .a11y
            .list_elements(req.app_filter.as_deref(), 50)
    } else {
        Vec::new()
    };
    let cursor = state.input.get_cursor_pos();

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
        &masks,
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
        redacted_windows: masks.len(),
        encode_ms: t_enc.elapsed().as_secs_f32() * 1000.0,
    })
}

async fn handle_watch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WatchRequest>,
) -> Result<Json<WatchResponse>, (StatusCode, String)> {
    check_auth(&state, &headers, None).map_err(|s| (s, "Unauthorized".into()))?;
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
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
}

async fn handle_act(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ActBatchRequest>,
) -> Result<Json<ActBatchResponse>, (StatusCode, String)> {
    check_auth(&state, &headers, None).map_err(|s| (s, "Unauthorized".into()))?;
    act_internal(&state, req)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

pub async fn act_internal(state: &AppState, req: ActBatchRequest) -> Result<ActBatchResponse, String> {
    if req.steps.len() > 64 {
        return Err("Maximum 64 steps per ReflexBus batch".to_string());
    }

    let t_batch = Instant::now();
    let mut results = Vec::with_capacity(req.steps.len());

    for (idx, step) in req.steps.iter().enumerate() {
        // Hardware human-takeover preemption check before every step
        let actual_cursor = state.input.get_cursor_pos();
        let esc_down = state.input.is_escape_pressed();
        if let Some(reason) = state.safety.check_takeover(actual_cursor, esc_down) {
            state.input.release_all_held();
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

        // Destructive combo check
        if let ActionStep::Press { combo } = step {
            if !req.allow_destructive && SafetyGuard::is_destructive_combo(combo) {
                return Ok(ActBatchResponse {
                    ok: false,
                    executed_steps: idx,
                    total_duration_ms: t_batch.elapsed().as_secs_f32() * 1000.0,
                    paused_by_human: false,
                    blocked_reason: Some(format!(
                        "Blocked destructive combo '{combo}' (set allow_destructive=true to override)"
                    )),
                    results,
                    observation: None,
                });
            }
        }

        let exec_res = execute_single_step(state, step).await;
        let step_ms = t_step.elapsed().as_secs_f32() * 1000.0;

        let visual_changed = if req.verify_change && is_mutating_step(step) {
            tokio::time::sleep(Duration::from_millis(35)).await;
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
                    paused_by_human: false,
                    blocked_reason: Some(err),
                    results,
                    observation: obs,
                });
            }
        }
    }

    if req.settle_after {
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

    // Clear synthetic cursor anchor after batch completes so subsequent human movement isn't treated as mid-batch takeover
    state.safety.clear_synthetic_cursor();

    let obs = if req.return_observation {
        observe_internal(state, ObserveRequest::default()).ok()
    } else {
        None
    };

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

async fn execute_single_step(state: &AppState, step: &ActionStep) -> Result<Option<String>, String> {
    match step {
        ActionStep::Focus { app } => {
            state.a11y.focus_window(app)?;
            Ok(Some(format!("focused '{app}'")))
        }
        ActionStep::Launch { command, args } => {
            state.a11y.launch_app(command, args)?;
            Ok(Some(format!("launched '{command}'")))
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
                    let t = i as f32 / steps as f32;
                    let ease = t * t * (3.0 - 2.0 * t);
                    let ix = (sx as f32 + (*x - sx) as f32 * ease).round() as i32;
                    let iy = (sy as f32 + (*y - sy) as f32 * ease).round() as i32;
                    state.input.move_mouse(ix, iy)?;
                    state.safety.record_synthetic_cursor(ix, iy);
                    tokio::time::sleep(Duration::from_millis(*smooth_ms / steps)).await;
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
            tokio::time::sleep(Duration::from_millis(*duration_ms)).await;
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
                let t = i as f32 / steps as f32;
                let ix = (*from_x as f32 + (*to_x - *from_x) as f32 * t).round() as i32;
                let iy = (*from_y as f32 + (*to_y - *from_y) as f32 * t).round() as i32;
                state.input.move_mouse(ix, iy)?;
                state.safety.record_synthetic_cursor(ix, iy);
                tokio::time::sleep(Duration::from_millis((*duration_ms / steps).max(4))).await;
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
            state.input.type_text(text)?;
            if *enter {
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
            tokio::time::sleep(Duration::from_millis(8)).await;
            state.input.press_combo("ctrl+v")?;
            if *enter {
                tokio::time::sleep(Duration::from_millis(8)).await;
                state.input.press_combo("enter")?;
            }
            if let Some(old) = prev {
                tokio::time::sleep(Duration::from_millis(30)).await;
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
            tokio::time::sleep(Duration::from_millis((*ms).min(30_000))).await;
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

fn step_name(step: &ActionStep) -> String {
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

async fn handle_clip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ClipRequest>,
) -> Result<Json<machdive_core::protocol::ClipResponse>, (StatusCode, String)> {
    check_auth(&state, &headers, None).map_err(|s| (s, "Unauthorized".into()))?;
    let frames = state.ring.window_seconds(req.seconds);
    encode_ring_clip(&frames, req.fps, req.out_path)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))
}

async fn handle_windows(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, None)?;
    let windows = state.a11y.list_windows();
    let displays = state.a11y.list_displays();
    Ok(Json(json!({ "ok": true, "displays": displays, "windows": windows })))
}

async fn handle_elements(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, q.token.as_deref())?;
    let elements = state.a11y.list_elements(q.app.as_deref(), 60);
    Ok(Json(json!({ "ok": true, "elements": elements })))
}

#[derive(Deserialize)]
struct HudReq {
    action: String,
    rect: Option<Rect>,
    label: Option<String>,
    color: Option<String>,
    ttl_ms: Option<u64>,
}

async fn handle_hud(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<HudReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    check_auth(&state, &headers, None).map_err(|s| (s, "Unauthorized".into()))?;
    match req.action.as_str() {
        "on" => state.hud.set_enabled(true),
        "off" => state.hud.set_enabled(false),
        "clear" => state.hud.clear(),
        "annotate" => {
            let r = req.rect.unwrap_or_else(|| Rect::new(100, 100, 200, 80));
            state.hud.set_enabled(true);
            state.hud.annotate(
                r,
                req.label.unwrap_or_default(),
                req.color.unwrap_or_else(|| "#00E5FF".to_string()),
                req.ttl_ms.unwrap_or(2500),
            );
        }
        other => return Err((StatusCode::BAD_REQUEST, format!("Unknown HUD action: {other}"))),
    }
    Ok(Json(json!({ "ok": true, "hud_enabled": state.hud.is_enabled() })))
}

#[derive(Deserialize)]
struct SafetyReq {
    action: String,
    blocklist: Option<Vec<String>>,
}

async fn handle_safety(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SafetyReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    check_auth(&state, &headers, None).map_err(|s| (s, "Unauthorized".into()))?;
    match req.action.as_str() {
        "status" => {}
        "pause" => {
            state.safety.set_manual_pause(true);
            state.input.release_all_held();
        }
        "resume" => state.safety.resume(),
        "set_blocklist" => {
            if let Some(list) = req.blocklist {
                state.safety.update_blocklist(list);
            }
        }
        other => return Err((StatusCode::BAD_REQUEST, format!("Unknown safety action: {other}"))),
    }
    Ok(Json(json!({ "ok": true, "safety": state.safety.state() })))
}

async fn handle_stop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, None)?;
    state.shutdown.store(true, Ordering::Relaxed);
    state.shutdown_notify.notify_one();
    Ok(Json(json!({ "ok": true, "stopping": true })))
}

async fn handle_mjpeg(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<Response, StatusCode> {
    check_auth(&state, &headers, q.token.as_deref())?;
    let fps = q.fps.unwrap_or(20).clamp(2, 60);
    let scale = q.scale.unwrap_or(0.55).clamp(0.2, 1.0);
    let quality = q.q.unwrap_or(72).clamp(35, 95);
    let interval = Duration::from_millis((1000 / fps) as u64);

    let stream = stream::unfold(state, move |st| async move {
        if st.shutdown.load(Ordering::Relaxed) {
            return None;
        }
        let chunk = if let Some((slot, _)) = st.ring.latest() {
            let cursor = st.input.get_cursor_pos();
            let masks = st.safety.privacy_masks_for_windows(&st.a11y.list_windows());
            if let Ok(rendered) = render_observation(
                &slot,
                &[],
                ObserveMode::Full,
                scale,
                quality,
                ImageFormat::Jpeg,
                cursor,
                &[],
                false,
                &masks,
            ) {
                let mut part = format!(
                    "--machdiveframe\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                    rendered.bytes.len()
                )
                .into_bytes();
                part.extend_from_slice(&rendered.bytes);
                part.extend_from_slice(b"\r\n");
                Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(part))
            } else {
                Ok(axum::body::Bytes::new())
            }
        } else {
            Ok(axum::body::Bytes::new())
        };
        tokio::time::sleep(interval).await;
        Some((chunk, st))
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "multipart/x-mixed-replace; boundary=machdiveframe")
        .header("Cache-Control", "no-store")
        .body(Body::from_stream(stream))
        .unwrap())
}

async fn handle_ws_live(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    check_auth(&state, &headers, q.token.as_deref())?;
    Ok(ws.on_upgrade(move |socket| ws_live_loop(socket, state)))
}

async fn ws_live_loop(mut socket: WebSocket, state: Arc<AppState>) {
    let mut last_seq = 0u64;
    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if let Some((slot, metrics)) = state.ring.latest() {
            if slot.seq != last_seq {
                last_seq = slot.seq;
                let payload = json!({
                    "type": "telemetry",
                    "motion": metrics,
                    "cursor": state.input.get_cursor_pos(),
                });
                if socket.send(Message::Text(payload.to_string())).await.is_err() {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(33)).await;
    }
}

async fn handle_http_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Json<JsonRpcResponse>, StatusCode> {
    check_auth(&state, &headers, None)?;
    Ok(Json(dispatch_mcp_request(&state, req).await))
}

pub async fn dispatch_mcp_request(state: &AppState, req: JsonRpcRequest) -> JsonRpcResponse {
    match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(req.id, mcp_initialize_result()),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(req.id, json!({})),
        "tools/list" => JsonRpcResponse::ok(req.id, mcp_tools_list()),
        "tools/call" => {
            let name = req.params["name"].as_str().unwrap_or("");
            let args = req.params["arguments"].clone();
            match execute_mcp_tool(state, name, args).await {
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

async fn execute_mcp_tool(state: &AppState, name: &str, args: Value) -> Result<Value, String> {
    match name {
        "machdive_status" => {
            let st = build_status(state);
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&st).unwrap_or_default() }]
            }))
        }
        "machdive_observe" => {
            let req: ObserveRequest = serde_json::from_value(args).unwrap_or_default();
            let resp = observe_internal(state, req)?;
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
                "encode_ms": resp.encode_ms
            });
            content.push(json!({ "type": "text", "text": serde_json::to_string(&summary).unwrap_or_default() }));
            Ok(json!({ "content": content }))
        }
        "machdive_watch" => {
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
            let req: ActBatchRequest = serde_json::from_value(args).map_err(|e| format!("invalid act args: {e}"))?;
            let resp = act_internal(state, req).await?;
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
        "machdive_clip" => {
            let req: ClipRequest = serde_json::from_value(args).unwrap_or(ClipRequest {
                seconds: 2.0,
                out_path: None,
                fps: 30,
            });
            let frames = state.ring.window_seconds(req.seconds);
            let resp = encode_ring_clip(&frames, req.fps, req.out_path)?;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
        }
        "machdive_windows" => {
            let include_elements = args["include_elements"].as_bool().unwrap_or(false);
            let app_filter = args["app_filter"].as_str();
            let windows = state.a11y.list_windows();
            let displays = state.a11y.list_displays();
            let elements = if include_elements {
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
            let action = args["action"].as_str().unwrap_or("status");
            match action {
                "on" => state.hud.set_enabled(true),
                "off" => state.hud.set_enabled(false),
                "clear" => state.hud.clear(),
                "annotate" => {
                    let rect: Rect = serde_json::from_value(args["rect"].clone())
                        .unwrap_or_else(|_| Rect::new(100, 100, 200, 80));
                    let label = args["label"].as_str().unwrap_or("").to_string();
                    let color = args["color"].as_str().unwrap_or("#00E5FF").to_string();
                    let ttl = args["ttl_ms"].as_u64().unwrap_or(2500);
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
            match action {
                "status" => {}
                "pause" => {
                    state.safety.set_manual_pause(true);
                    state.input.release_all_held();
                }
                "resume" => state.safety.resume(),
                "set_blocklist" => {
                    if let Ok(list) = serde_json::from_value::<Vec<String>>(args["blocklist"].clone()) {
                        state.safety.update_blocklist(list);
                    }
                }
                other => return Err(format!("Unknown safety action: {other}")),
            }
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&state.safety.state()).unwrap_or_default() }]
            }))
        }
        other => Err(format!("Unknown MCP tool: {other}")),
    }
}
