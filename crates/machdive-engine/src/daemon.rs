use crate::platform::{
    create_a11y_backend, create_capture_backend, create_hud_backend, create_input_backend,
    A11yBackend, CaptureBackend, CaptureOutcome, HudBackend, InputBackend,
};
use crate::video_clip::encode_ring_clip;
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use futures_util::stream;
use machdive_core::compositor::{apply_privacy_masks, render_observation};
use machdive_core::events::{EventTimeline, VisualEventKind};
use machdive_core::mcp::{mcp_initialize_result, mcp_tools_list, JsonRpcRequest, JsonRpcResponse};
use machdive_core::protocol::{
    ActBatchRequest, ActBatchResponse, ActionStep, ClipRequest, DaemonStatus, DisplayInfo,
    ImageFormat, MotionState, ObserveMode, ObserveRequest, ObserveResponse, Rect, ReflexRequest,
    ReflexResponse, ReflexTriggerKind, StepResult, WatchEvent, WatchRequest, WatchResponse,
    WindowInfo,
};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::SafetyGuard;
use machdive_core::security::{
    validate_clip_path, validate_host_header, validate_origin_header, AuthError, LaunchPolicy,
    Role, SessionTokenStore, TokenBucketLimiter,
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};

const COCKPIT_HTML: &str = include_str!("cockpit.html");
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const WS_SEND_TIMEOUT: Duration = Duration::from_millis(500);
const STALE_FRAME_MS: u64 = 250;
const OBSERVE_WARM_WINDOW_MS: u64 = 5000;

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct SessionTokens {
    pub observer: String,
    pub operator: String,
    pub admin: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub pid: u32,
    pub port: u16,
    #[serde(default)]
    pub session_id: String,
    /// Kept for backward compatibility (maps to the operator token).
    pub token: String,
    #[serde(default)]
    pub tokens: SessionTokens,
    pub started_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub ttl_seconds: u64,
    pub backend: String,
}

#[derive(Clone, Default)]
pub struct CachedWindows {
    pub displays: Vec<DisplayInfo>,
    pub windows: Vec<WindowInfo>,
    pub fg_hwnd: u64,
    pub updated_at: Option<Instant>,
}

#[derive(Clone)]
pub struct CachedImage {
    pub seq: u64,
    pub timestamp_us: u64,
    pub width: u32,
    pub height: u32,
    pub mime_type: String,
    pub bytes: Arc<Vec<u8>>,
    pub base64: Arc<String>,
    pub foveal_crop_rect: Option<Rect>,
    pub redacted_windows: usize,
    pub encode_ms: f32,
    pub processing_ms: f32,
}

#[derive(Default)]
pub struct PreEncodedCache {
    pub foveal: Option<CachedImage>,
    pub delta_patch: Option<CachedImage>,
    pub stream: Option<CachedImage>,
}

#[derive(Clone)]
pub struct DaemonConfig {
    pub port: u16,
    pub fps: u32,
    pub display_index: usize,
    pub hud_on: bool,
    pub token_ttl_secs: u64,
    pub ring_frames: usize,
    pub ring_max_mb: usize,
    pub launch_allowlist: Vec<String>,
    pub clip_retention_secs: u64,
    pub allow_arbitrary_clip_paths: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            port: 17420,
            fps: 60,
            display_index: 0,
            hud_on: false,
            token_ttl_secs: 28_800,
            ring_frames: 60,
            ring_max_mb: 512,
            launch_allowlist: Vec::new(),
            clip_retention_secs: 3_600,
            allow_arbitrary_clip_paths: false,
        }
    }
}

pub struct AppState {
    pub started_at: Instant,
    pub port: u16,
    pub tokens: Arc<SessionTokenStore>,
    pub limiter: Arc<TokenBucketLimiter>,
    pub launch_policy: Arc<LaunchPolicy>,
    pub target_fps: u32,
    pub ring: Arc<VideoRingBuffer>,
    pub input: Arc<Box<dyn InputBackend>>,
    pub a11y: Arc<Box<dyn A11yBackend>>,
    pub hud: Arc<Box<dyn HudBackend>>,
    pub safety: Arc<SafetyGuard>,
    pub events: Arc<EventTimeline>,
    pub window_cache: Arc<RwLock<CachedWindows>>,
    pub frame_cache: Arc<RwLock<PreEncodedCache>>,
    pub frame_notify: Arc<Notify>,
    pub stream_notify: Arc<Notify>,
    pub ws_stream_subscribers: Arc<AtomicUsize>,
    pub ws_delta_subscribers: Arc<AtomicUsize>,
    pub last_observe_ms: Arc<AtomicU64>,
    pub capture_healthy: Arc<AtomicBool>,
    pub capture_errors: Arc<AtomicU64>,
    pub act_mutex: Arc<AsyncMutex<()>>,
    pub clip_semaphore: Arc<Semaphore>,
    pub managed_clips_dir: PathBuf,
    pub allow_arbitrary_clip_paths: bool,
    pub clip_retention_secs: u64,
    pub shutdown: Arc<AtomicBool>,
    pub shutdown_notify: Arc<Notify>,
    pub backend_name: String,
    pub session_path: PathBuf,
}

pub fn machdive_home_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".machdive")
}

pub fn session_file_path() -> PathBuf {
    machdive_home_dir().join("session.json")
}

pub fn managed_clips_dir() -> PathBuf {
    machdive_home_dir().join("clips")
}

pub fn read_session_file() -> Option<SessionInfo> {
    let path = session_file_path();
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&txt).ok()
}

fn new_random_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Restricts directory/file ACLs strictly to the current user (owner-only).
fn restrict_owner_only(path: &std::path::Path, is_dir: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let who = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("whoami failed: {e}"))?;
        if !who.status.success() {
            return Err("whoami returned non-zero status".to_string());
        }
        let line = String::from_utf8_lossy(&who.stdout);
        let sid = line
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| s.starts_with("S-1-"))
            .ok_or_else(|| "Could not parse current user SID".to_string())?;

        let grant = if is_dir {
            format!("*{sid}:(OI)(CI)(F)")
        } else {
            format!("*{sid}:(F)")
        };
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("icacls failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "icacls failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod failed: {e}"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, is_dir);
        Ok(())
    }
}

/// Atomically writes `~/.machdive/session.json` with owner-only permissions.
pub fn write_session_file_secure(session: &SessionInfo) -> Result<PathBuf, String> {
    let s_path = session_file_path();
    let dir = s_path
        .parent()
        .ok_or_else(|| "Invalid session file path".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create ~/.machdive failed: {e}"))?;
    let _ = restrict_owner_only(dir, true);

    let tmp_path = dir.join(format!("session.json.tmp.{}", std::process::id()));
    let body = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
    std::fs::write(&tmp_path, body).map_err(|e| format!("write session tmp failed: {e}"))?;
    if let Err(e) = restrict_owner_only(&tmp_path, false) {
        eprintln!("[machdive] warning: failed to tighten session.json ACL: {e}");
    }

    if let Err(err) = std::fs::rename(&tmp_path, &s_path) {
        // Windows rename fails if destination already exists; remove then rename.
        let _ = std::fs::remove_file(&s_path);
        std::fs::rename(&tmp_path, &s_path)
            .map_err(|e| format!("atomic replace session.json failed ({err}; {e})"))?;
    }
    let _ = restrict_owner_only(&s_path, false);
    Ok(s_path)
}

fn cleanup_expired_clips(dir: &std::path::Path, retention_secs: u64) {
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

/// Returns cached window snapshot in ~0.002 ms unless focus changed or cache expired (>100 ms).
pub fn get_cached_windows(state: &AppState) -> (Vec<DisplayInfo>, Vec<WindowInfo>) {
    let fg_now = state.a11y.foreground_hwnd_id();
    {
        let cache = state.window_cache.read();
        let fresh = cache
            .updated_at
            .map(|t| t.elapsed() < Duration::from_millis(100))
            .unwrap_or(false);
        if fresh && cache.fg_hwnd == fg_now && !cache.displays.is_empty() {
            return (cache.displays.clone(), cache.windows.clone());
        }
    }
    refresh_window_cache(state)
}

fn refresh_window_cache(state: &AppState) -> (Vec<DisplayInfo>, Vec<WindowInfo>) {
    let displays = state.a11y.list_displays();
    let windows = state.a11y.list_windows();
    let fg_hwnd = state.a11y.foreground_hwnd_id();
    {
        let mut cache = state.window_cache.write();
        cache.displays = displays.clone();
        cache.windows = windows.clone();
        cache.fg_hwnd = fg_hwnd;
        cache.updated_at = Some(Instant::now());
    }
    (displays, windows)
}

/// Spawns the shared hardened background pipeline used by both `daemon` and stdio `mcp`:
/// - Thread 1 (`machdive-foveastream`): Capture into pooled buffer + ingress privacy redaction + RingBuffer push
/// - Thread 2 (`machdive-wincache`): Background window/display snapshot refresher (100 ms)
/// - Thread 3A (`machdive-stream-enc`): Dedicated WS/MJPEG live stream encoder (runs only with active subscribers)
/// - Thread 3B (`machdive-observe-enc`): On-demand Foveal/DeltaPatch pre-encoder (active when observed recently)
/// - Thread 4 (`machdive-safety-watch`): 200 Hz hardware ESC + mouse divergence emergency stop monitor
pub fn spawn_background_threads(
    state: Arc<AppState>,
    mut capturer: Box<dyn CaptureBackend>,
) -> Result<(), String> {
    state.input.drain_escape_latch();

    // Thread 1: High-frequency FoveaStream capture + ingress redaction + event detector
    let st_cap = state.clone();
    let frame_interval = Duration::from_micros((1_000_000 / st_cap.target_fps.max(5)) as u64);
    std::thread::Builder::new()
        .name("machdive-foveastream".to_string())
        .spawn(move || {
            let mut last_state = MotionState::Idle;
            let mut last_fg = st_cap.a11y.foreground_hwnd_id();
            let pool = st_cap.ring.pool();

            while !st_cap.shutdown.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let (dw, dh) = capturer.dimensions();
                let expected = (dw as usize).saturating_mul(dh as usize).saturating_mul(4);
                let reuse = if expected > 0 {
                    Some(pool.acquire(expected))
                } else {
                    None
                };

                match capturer.capture_frame_into(16, reuse) {
                    Ok(CaptureOutcome::Frame {
                        width,
                        height,
                        mut bgra,
                        backend,
                    }) => {
                        let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
                        st_cap.capture_healthy.store(true, Ordering::Release);

                        // Refresh window cache synchronously if focus changed or cache > 50 ms old
                        let fg_now = st_cap.a11y.foreground_hwnd_id();
                        let cache_stale = {
                            let wc = st_cap.window_cache.read();
                            wc.fg_hwnd != fg_now
                                || wc
                                    .updated_at
                                    .map(|u| u.elapsed() > Duration::from_millis(50))
                                    .unwrap_or(true)
                        };
                        let windows = if cache_stale {
                            refresh_window_cache(&st_cap).1
                        } else {
                            st_cap.window_cache.read().windows.clone()
                        };

                        // INGRESS PRIVACY REDACTION: mask blocklisted windows BEFORE entering RingBuffer,
                        // TileGrid, DeltaPatch, WebSocket stream, or MP4 clip encoder.
                        let t_red = Instant::now();
                        let masks = st_cap.safety.privacy_masks_for_windows(&windows);
                        let redacted_count = masks.len();
                        if !masks.is_empty() {
                            apply_privacy_masks(&mut bgra, width, height, &masks);
                        }
                        let redact_ms = t_red.elapsed().as_secs_f32() * 1000.0;

                        let slot = st_cap.ring.push_redacted_frame(
                            bgra,
                            width,
                            height,
                            cap_ms,
                            redact_ms,
                            redacted_count,
                            backend,
                        );
                        let ms = slot.diff.motion_state;

                        if ms == MotionState::PopupDetected && last_state != MotionState::PopupDetected {
                            st_cap.events.push(
                                VisualEventKind::PopupAppeared,
                                slot.seq,
                                slot.diff.dirty_bbox,
                                slot.diff.changed_ratio,
                                None,
                            );
                        } else if ms == MotionState::Animating && last_state != MotionState::Animating {
                            st_cap.events.push(
                                VisualEventKind::MotionStarted,
                                slot.seq,
                                slot.diff.dirty_bbox,
                                slot.diff.changed_ratio,
                                None,
                            );
                        } else if ms == MotionState::Settled && last_state == MotionState::Animating {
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
                            // Do not leak sensitive window titles/handles unnecessarily in events.
                            st_cap.events.push(
                                VisualEventKind::WindowFocusChanged,
                                slot.seq,
                                None,
                                slot.diff.changed_ratio,
                                None,
                            );
                        }

                        st_cap.frame_notify.notify_waiters();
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

    // Thread 2: Background WindowCache refresher (100 ms) + periodic clip retention cleanup
    let st_win = state.clone();
    std::thread::Builder::new()
        .name("machdive-wincache".to_string())
        .spawn(move || {
            let mut last_cleanup = Instant::now();
            while !st_win.shutdown.load(Ordering::Relaxed) {
                let _ = refresh_window_cache(&st_win);
                if last_cleanup.elapsed() >= Duration::from_secs(60) {
                    cleanup_expired_clips(&st_win.managed_clips_dir, st_win.clip_retention_secs);
                    last_cleanup = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
        .map_err(|e| format!("failed to spawn wincache thread: {e}"))?;

    // Thread 3A: Dedicated WS/MJPEG live video stream encoder (never blocked by Foveal/Base64!)
    let st_stream = state.clone();
    std::thread::Builder::new()
        .name("machdive-stream-enc".to_string())
        .spawn(move || {
            let mut last_seq = 0u64;
            while !st_stream.shutdown.load(Ordering::Relaxed) {
                let has_stream_sub = st_stream.ws_stream_subscribers.load(Ordering::Relaxed) > 0;
                let has_delta_sub = st_stream.ws_delta_subscribers.load(Ordering::Relaxed) > 0;
                if !has_stream_sub && !has_delta_sub {
                    std::thread::sleep(Duration::from_millis(15));
                    continue;
                }
                let Some((latest, _)) = st_stream.ring.latest() else {
                    std::thread::sleep(Duration::from_millis(8));
                    continue;
                };
                if latest.seq == last_seq {
                    std::thread::sleep(Duration::from_millis(4));
                    continue;
                }
                last_seq = latest.seq;
                let cursor = st_stream.input.get_cursor_pos();

                let mut stream_img = None;
                if has_stream_sub {
                    let t_s = Instant::now();
                    // Frames in ring buffer are already ingress-redacted, so pass empty masks here.
                    stream_img = render_observation(
                        &latest,
                        &[],
                        ObserveMode::Full,
                        0.5,
                        68,
                        ImageFormat::Jpeg,
                        cursor,
                        &[],
                        false,
                        &[],
                    )
                    .ok()
                    .map(|r| CachedImage {
                        seq: latest.seq,
                        timestamp_us: latest.timestamp_us,
                        width: r.width,
                        height: r.height,
                        mime_type: r.mime_type,
                        bytes: Arc::new(r.bytes),
                        base64: Arc::new(String::new()),
                        foveal_crop_rect: None,
                        redacted_windows: latest.redacted_windows,
                        encode_ms: t_s.elapsed().as_secs_f32() * 1000.0,
                        processing_ms: latest.processing_ms,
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
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&r.bytes);
                        CachedImage {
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
                        }
                    });
                }

                {
                    let mut fc = st_stream.frame_cache.write();
                    if stream_img.is_some() {
                        fc.stream = stream_img;
                    }
                    if delta_img.is_some() {
                        fc.delta_patch = delta_img;
                    }
                }
                st_stream.stream_notify.notify_waiters();
            }
        })
        .map_err(|e| format!("failed to spawn stream encoder thread: {e}"))?;

    // Thread 3B: On-demand Foveal / DeltaPatch pre-encoder (keeps /observe sub-5ms without starving WS)
    let st_obs = state.clone();
    std::thread::Builder::new()
        .name("machdive-observe-enc".to_string())
        .spawn(move || {
            let mut last_seq = 0u64;
            let mut warmed = false;
            while !st_obs.shutdown.load(Ordering::Relaxed) {
                let last_obs = st_obs.last_observe_ms.load(Ordering::Relaxed);
                let now_ms = now_epoch_ms();
                let obs_active = !warmed || now_ms.saturating_sub(last_obs) <= OBSERVE_WARM_WINDOW_MS;
                if !obs_active {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                let Some((latest, _)) = st_obs.ring.latest() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                if latest.seq == last_seq {
                    std::thread::sleep(Duration::from_millis(8));
                    continue;
                }
                last_seq = latest.seq;
                warmed = true;
                let cursor = st_obs.input.get_cursor_pos();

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
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&r.bytes);
                    CachedImage {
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
                    }
                });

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
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&r.bytes);
                    CachedImage {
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
                    }
                });

                {
                    let mut fc = st_obs.frame_cache.write();
                    if delta_img.is_some() {
                        fc.delta_patch = delta_img;
                    }
                    if foveal_img.is_some() {
                        fc.foveal = foveal_img;
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn observe encoder thread: {e}"))?;

    // Thread 4: Independent 200 Hz Hardware Emergency Stop Watchdog
    let st_safe = state;
    std::thread::Builder::new()
        .name("machdive-safety-watch".to_string())
        .spawn(move || {
            while !st_safe.shutdown.load(Ordering::Relaxed) {
                if st_safe.safety.is_batch_active() || !st_safe.safety.is_stopped() {
                    let esc = st_safe.input.is_escape_pressed();
                    if esc {
                        st_safe.safety.record_takeover(
                            "Hardware ESC key pressed — emergency stop activated".to_string(),
                        );
                        st_safe.input.release_all_held();
                    } else if st_safe.safety.is_batch_active() {
                        let cursor = st_safe.input.get_cursor_pos();
                        if st_safe.safety.check_takeover(cursor, false).is_some() {
                            st_safe.input.release_all_held();
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        })
        .map_err(|e| format!("failed to spawn safety watchdog thread: {e}"))?;

    Ok(())
}

pub async fn run_daemon(cfg: DaemonConfig) -> Result<(), String> {
    let fps = cfg.fps.clamp(5, 60);
    let ring = Arc::new(VideoRingBuffer::new_with_memory_budget(
        cfg.ring_frames,
        cfg.ring_max_mb,
    ));
    let mut capturer = create_capture_backend(cfg.display_index)?;
    let backend_name = capturer.backend_name().to_string();

    let input: Arc<Box<dyn InputBackend>> = Arc::new(create_input_backend());
    let a11y: Arc<Box<dyn A11yBackend>> = Arc::new(create_a11y_backend());
    let hud: Arc<Box<dyn HudBackend>> = Arc::new(create_hud_backend(cfg.hud_on));
    let safety = Arc::new(SafetyGuard::new_with_allowlist(cfg.launch_allowlist.clone()));
    let launch_policy = Arc::new(LaunchPolicy::new(cfg.launch_allowlist));
    let window_cache = Arc::new(RwLock::new(CachedWindows::default()));

    // Prime window cache synchronously before first frame so ingress redaction is active from frame #1.
    {
        let displays = a11y.list_displays();
        let windows = a11y.list_windows();
        let fg_hwnd = a11y.foreground_hwnd_id();
        let mut wc = window_cache.write();
        wc.displays = displays;
        wc.windows = windows;
        wc.fg_hwnd = fg_hwnd;
        wc.updated_at = Some(Instant::now());
    }

    // Prime ring buffer with first ingress-redacted frame synchronously.
    for _ in 0..8 {
        let t0 = Instant::now();
        if let Ok(CaptureOutcome::Frame {
            width,
            height,
            mut bgra,
            backend,
        }) = capturer.capture_frame(200)
        {
            let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
            let t_red = Instant::now();
            let masks = safety.privacy_masks_for_windows(&window_cache.read().windows);
            let rc = masks.len();
            if !masks.is_empty() {
                apply_privacy_masks(&mut bgra, width, height, &masks);
            }
            ring.push_redacted_frame(
                bgra,
                width,
                height,
                cap_ms,
                t_red.elapsed().as_secs_f32() * 1000.0,
                rc,
                backend,
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(12));
    }

    let clips_dir = managed_clips_dir();
    let _ = std::fs::create_dir_all(&clips_dir);
    cleanup_expired_clips(&clips_dir, cfg.clip_retention_secs);

    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let obs_token = new_random_token();
    let op_token = new_random_token();
    let adm_token = new_random_token();
    let ttl_secs = cfg.token_ttl_secs.max(30);
    let token_store = Arc::new(SessionTokenStore::new(
        session_id.clone(),
        obs_token.clone(),
        op_token.clone(),
        adm_token.clone(),
        ttl_secs,
    ));

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{} failed: {e}", cfg.port))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let now = chrono::Utc::now();
    let expires_at = now + chrono::Duration::seconds(ttl_secs as i64);
    let session = SessionInfo {
        pid: std::process::id(),
        port: actual_port,
        session_id,
        token: op_token.clone(),
        tokens: SessionTokens {
            observer: obs_token,
            operator: op_token,
            admin: adm_token,
        },
        started_at: now.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        ttl_seconds: ttl_secs,
        backend: backend_name.clone(),
    };
    let s_path = write_session_file_secure(&session)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());

    let state = Arc::new(AppState {
        started_at: Instant::now(),
        port: actual_port,
        tokens: token_store,
        limiter: Arc::new(TokenBucketLimiter::new()),
        launch_policy,
        target_fps: fps,
        ring,
        input,
        a11y,
        hud,
        safety,
        events: Arc::new(EventTimeline::new(256)),
        window_cache,
        frame_cache: Arc::new(RwLock::new(PreEncodedCache::default())),
        frame_notify: Arc::new(Notify::new()),
        stream_notify: Arc::new(Notify::new()),
        ws_stream_subscribers: Arc::new(AtomicUsize::new(0)),
        ws_delta_subscribers: Arc::new(AtomicUsize::new(0)),
        last_observe_ms: Arc::new(AtomicU64::new(now_epoch_ms())),
        capture_healthy: Arc::new(AtomicBool::new(true)),
        capture_errors: Arc::new(AtomicU64::new(0)),
        act_mutex: Arc::new(AsyncMutex::new(())),
        clip_semaphore: Arc::new(Semaphore::new(2)),
        managed_clips_dir: clips_dir,
        allow_arbitrary_clip_paths: cfg.allow_arbitrary_clip_paths,
        clip_retention_secs: cfg.clip_retention_secs,
        shutdown: shutdown.clone(),
        shutdown_notify: shutdown_notify.clone(),
        backend_name,
        session_path: s_path.clone(),
    });

    spawn_background_threads(state.clone(), capturer)?;

    let app = Router::new()
        .route("/", get(handle_cockpit))
        .route("/health", get(handle_health))
        .route("/auth/ws-ticket", post(handle_ws_ticket))
        .route("/session/rotate", post(handle_session_rotate))
        .route("/session/revoke", post(handle_session_revoke))
        .route("/status", get(handle_status))
        .route("/observe", post(handle_observe))
        .route("/watch", post(handle_watch))
        .route("/act", post(handle_act))
        .route("/reflex", post(handle_reflex))
        .route("/events", get(handle_events))
        .route("/clip", post(handle_clip))
        .route("/windows", get(handle_windows))
        .route("/elements", get(handle_elements))
        .route("/hud", post(handle_hud))
        .route("/safety", post(handle_safety))
        .route("/stop", post(handle_stop))
        .route("/stream/mjpeg", get(handle_mjpeg))
        .route("/ws/live", get(handle_ws_live))
        .route("/mcp", post(handle_http_mcp))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_origin_guard,
        ))
        .with_state(state.clone());

    let shutdown_wait = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_notify.notified() => {}
        }
        shutdown.store(true, Ordering::Relaxed);
        state.tokens.revoke_all();
        state.input.release_all_held();
        let _ = std::fs::remove_file(&s_path);
    };

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_wait)
        .await
        .map_err(|e| format!("axum serve error: {e}"))?;

    Ok(())
}

async fn host_origin_guard(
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

#[derive(Deserialize, Default)]
struct StreamQuery {
    ticket: Option<String>,
    fps: Option<u32>,
    frames: Option<u32>,
    mode: Option<String>,
    app: Option<String>,
    since_id: Option<u64>,
    limit: Option<usize>,
}

fn map_auth_err(e: AuthError) -> StatusCode {
    match e {
        AuthError::Unauthorized => StatusCode::UNAUTHORIZED,
        AuthError::Forbidden => StatusCode::FORBIDDEN,
    }
}

fn check_auth(
    state: &AppState,
    headers: &HeaderMap,
    required: Role,
) -> Result<Role, StatusCode> {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok());
    state
        .tokens
        .authenticate_bearer(auth, required)
        .map_err(map_auth_err)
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

async fn handle_cockpit() -> Html<&'static str> {
    Html(COCKPIT_HTML)
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "port": state.port,
        "backend": state.backend_name,
        "frames": state.ring.len(),
        "capture_healthy": state.capture_healthy.load(Ordering::Acquire)
    }))
}

async fn handle_ws_ticket(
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

async fn handle_session_rotate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Admin)?;
    let ttl = state.tokens.ttl_secs();
    let obs = new_random_token();
    let op = new_random_token();
    let adm = new_random_token();
    state.tokens.rotate(
        [
            (Role::Observer, obs.clone()),
            (Role::Operator, op.clone()),
            (Role::Admin, adm.clone()),
        ],
        ttl,
    );

    let now = chrono::Utc::now();
    let expires_at = now + chrono::Duration::seconds(ttl as i64);
    let session = SessionInfo {
        pid: std::process::id(),
        port: state.port,
        session_id: state.tokens.session_id(),
        token: op.clone(),
        tokens: SessionTokens {
            observer: obs,
            operator: op,
            admin: adm,
        },
        started_at: now.to_rfc3339(),
        expires_at: expires_at.to_rfc3339(),
        ttl_seconds: ttl,
        backend: state.backend_name.clone(),
    };
    write_session_file_secure(&session).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({
        "ok": true,
        "rotated": true,
        "expires_at": session.expires_at,
        "ttl_seconds": ttl
    })))
}

async fn handle_session_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Admin)?;
    state.tokens.revoke_all();
    let _ = std::fs::remove_file(&state.session_path);
    Ok(Json(json!({ "ok": true, "revoked": true })))
}

async fn handle_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<DaemonStatus>, StatusCode> {
    let role = check_auth(&state, &headers, Role::Observer)?;
    Ok(Json(build_status(&state, role)))
}

pub fn build_status(state: &AppState, role: Role) -> DaemonStatus {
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
        hud_enabled: state.hud.is_enabled(),
        safety: state.safety.state(),
    }
}

async fn handle_observe(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ObserveRequest>,
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Observer) {
        return (s, Json(json!({ "ok": false, "error": "Unauthorized or forbidden" }))).into_response();
    }
    if let Err(resp) = check_rate_limit(&state, "/observe", 120.0, 120.0) {
        return resp;
    }
    match observe_internal(&state, req) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

pub fn observe_internal(state: &AppState, req: ObserveRequest) -> Result<ObserveResponse, String> {
    let t_enc = Instant::now();
    state.last_observe_ms.store(now_epoch_ms(), Ordering::Relaxed);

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
        });
    }

    // Serve PreEncodedCache ONLY when request parameters match the cached encoding AND frame is fresh!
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
                });
            }
        }
    }

    // Fresh on-demand render (ring buffer frames are ALREADY ingress-redacted!).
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
    })
}

async fn handle_watch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WatchRequest>,
) -> Result<Json<WatchResponse>, (StatusCode, String)> {
    check_auth(&state, &headers, Role::Observer).map_err(|s| (s, "Unauthorized or forbidden".into()))?;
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

        let _ = tokio::time::timeout(Duration::from_millis(20), state.frame_notify.notified()).await;
    }
}

async fn handle_reflex(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ReflexRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => return (s, Json(json!({ "ok": false, "error": "Unauthorized or forbidden" }))).into_response(),
    };
    if let Err(resp) = check_rate_limit(&state, "/reflex", 10.0, 20.0) {
        return resp;
    }
    match reflex_internal(&state, req, role).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

pub async fn reflex_internal(
    state: &AppState,
    req: ReflexRequest,
    role: Role,
) -> Result<ReflexResponse, String> {
    let t0 = Instant::now();
    let timeout = Duration::from_millis(req.timeout_ms.clamp(100, 30_000));
    let start_seq = state.ring.latest().map(|(s, _)| s.seq).unwrap_or(0);
    let mut triggered = false;
    let mut trigger_seq = start_seq;
    let mut t_trigger = Instant::now();

    loop {
        if state.safety.is_stopped() || state.input.is_escape_pressed() {
            if state.input.is_escape_pressed() {
                state.safety.record_takeover(
                    "Hardware ESC key pressed during reflex wait".to_string(),
                );
            }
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
                    if let Some(app) = &req.trigger.app {
                        let needle = app.to_lowercase();
                        let (_, wins) = get_cached_windows(state);
                        wins.iter().any(|w| {
                            !state.safety.is_window_blocked(w)
                                && (w.title.to_lowercase().contains(&needle)
                                    || w.process_name.to_lowercase().contains(&needle))
                        })
                    } else {
                        false
                    }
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
        let _ = tokio::time::timeout(Duration::from_millis(15), state.frame_notify.notified()).await;
    }

    let wait_ms = t_trigger.duration_since(t0).as_secs_f32() * 1000.0;
    if !triggered {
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
            allow_destructive: req.allow_destructive,
            settle_after: false,
            settle_quiet_ms: 60,
            return_observation: false,
        },
        role,
    )
    .await?;
    let reaction_ms = t_trigger.elapsed().as_secs_f32() * 1000.0;

    state.events.push(
        VisualEventKind::ReflexFired,
        trigger_seq,
        None,
        0.0,
        Some(format!("reaction_ms={reaction_ms:.2}")),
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

async fn handle_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let since_id = q.since_id.unwrap_or(0);
    let limit = q.limit.unwrap_or(40).clamp(1, 256);
    let events = state.events.since(since_id, limit);
    Ok(Json(json!({
        "ok": true,
        "latest_id": state.events.latest_id(),
        "events": events
    })))
}

async fn handle_act(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ActBatchRequest>,
) -> Response {
    let role = match check_auth(&state, &headers, Role::Operator) {
        Ok(r) => r,
        Err(s) => return (s, Json(json!({ "ok": false, "error": "Unauthorized or forbidden" }))).into_response(),
    };
    if let Err(resp) = check_rate_limit(&state, "/act", 30.0, 60.0) {
        return resp;
    }
    match act_internal(&state, req, role).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

struct BatchActiveGuard<'a>(&'a SafetyGuard);
impl<'a> Drop for BatchActiveGuard<'a> {
    fn drop(&mut self) {
        self.0.set_batch_active(false);
    }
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

fn validate_batch_steps(
    state: &AppState,
    req: &ActBatchRequest,
    role: Role,
) -> Result<(), String> {
    if req.steps.len() > 64 {
        return Err("Maximum 64 steps per ReflexBus batch".to_string());
    }
    let bounds = state.input.virtual_screen_bounds();
    let mut held_keys: Vec<String> = Vec::new();

    for (idx, step) in req.steps.iter().enumerate() {
        match step {
            ActionStep::Move { x, y, smooth_ms } => {
                validate_coord(*x, *y, bounds)?;
                if *smooth_ms > 5_000 {
                    return Err(format!("steps[{idx}].smooth_ms exceeds 5000 ms limit"));
                }
            }
            ActionStep::Hover { x, y, duration_ms } => {
                validate_coord(*x, *y, bounds)?;
                if *duration_ms > 5_000 {
                    return Err(format!("steps[{idx}].duration_ms exceeds 5000 ms limit"));
                }
            }
            ActionStep::Click { x, y }
            | ActionStep::RClick { x, y }
            | ActionStep::DblClick { x, y }
            | ActionStep::TripleClick { x, y }
            | ActionStep::MouseDown { x, y, .. }
            | ActionStep::MouseUp { x, y, .. } => {
                validate_coord(*x, *y, bounds)?;
            }
            ActionStep::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                duration_ms,
            } => {
                validate_coord(*from_x, *from_y, bounds)?;
                validate_coord(*to_x, *to_y, bounds)?;
                if *duration_ms > 5_000 {
                    return Err(format!("steps[{idx}].duration_ms exceeds 5000 ms limit"));
                }
            }
            ActionStep::Scroll { x, y, delta } => {
                validate_coord(*x, *y, bounds)?;
                if !(-120..=120).contains(delta) {
                    return Err(format!("steps[{idx}].delta must be in [-120, 120]"));
                }
            }
            ActionStep::Type { text, .. } => {
                if text.len() > 4_096 {
                    return Err(format!("steps[{idx}].text exceeds 4096 byte limit"));
                }
            }
            ActionStep::Paste { text, .. } => {
                if text.len() > 65_536 {
                    return Err(format!("steps[{idx}].text exceeds 65536 byte limit"));
                }
            }
            ActionStep::Sleep { ms } => {
                if *ms > 15_000 {
                    return Err(format!("steps[{idx}].ms exceeds 15000 ms limit"));
                }
            }
            ActionStep::Press { combo } => {
                if !req.allow_destructive
                    && (SafetyGuard::is_destructive_combo(combo)
                        || SafetyGuard::is_destructive_with_held(&held_keys, combo))
                {
                    return Err(format!(
                        "Blocked destructive combo '{combo}' (set allow_destructive=true to override)"
                    ));
                }
            }
            ActionStep::KeyDown { key } => {
                if !req.allow_destructive && SafetyGuard::is_destructive_with_held(&held_keys, key)
                {
                    return Err(format!(
                        "Blocked multi-step destructive sequence ending in key_down '{key}'"
                    ));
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
            ActionStep::CloseWindow { app } => {
                if !req.allow_destructive {
                    return Err(format!(
                        "Blocked close_window '{app}' (set allow_destructive=true to override)"
                    ));
                }
            }
            ActionStep::Launch { command, .. } => {
                state
                    .launch_policy
                    .check_launch(command, role, req.allow_destructive)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub async fn act_internal(
    state: &AppState,
    req: ActBatchRequest,
    role: Role,
) -> Result<ActBatchResponse, String> {
    validate_batch_steps(state, &req, role)?;

    // Serialize all ReflexBus batches so concurrent callers never interleave SendInput or cursor state.
    let _serial = state.act_mutex.lock().await;
    state.safety.set_batch_active(true);
    let _active_guard = BatchActiveGuard(&state.safety);

    let t_batch = Instant::now();
    let mut results = Vec::with_capacity(req.steps.len());

    for (idx, step) in req.steps.iter().enumerate() {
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

        let exec_res = execute_single_step(state, step).await;
        let step_ms = t_step.elapsed().as_secs_f32() * 1000.0;

        if state.safety.is_stopped() {
            state.input.release_all_held();
            let reason = state
                .safety
                .state()
                .last_takeover_reason
                .unwrap_or_else(|| "Emergency stop activated".to_string());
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
            let _ = tokio::time::timeout(Duration::from_millis(60), state.frame_notify.notified()).await;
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
                    .record_takeover("Hardware ESC key pressed — emergency stop activated".into());
            }
            state.input.release_all_held();
            return Err("Interrupted by emergency stop".to_string());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(rem.min(Duration::from_millis(15))).await;
    }
    Ok(())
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
) -> Response {
    if let Err(s) = check_auth(&state, &headers, Role::Operator) {
        return (s, Json(json!({ "ok": false, "error": "Unauthorized or forbidden" }))).into_response();
    }
    if let Err(resp) = check_rate_limit(&state, "/clip", 2.0, 4.0) {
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
            return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response();
        }
    };

    let Ok(_permit) = state.clip_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "ok": false, "error": "Maximum concurrent clip encodes reached" })),
        )
            .into_response();
    };

    let seconds = req.seconds.clamp(0.1, 10.0);
    let frames = state.ring.window_seconds(seconds);
    let fps = req.fps;

    let res = tokio::task::spawn_blocking(move || encode_ring_clip(&frames, fps, target_path)).await;
    match res {
        Ok(Ok(clip)) => Json(clip).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("clip task join error: {e}") })),
        )
            .into_response(),
    }
}

async fn handle_windows(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Observer)?;
    let (displays, windows) = get_cached_windows(&state);
    let redacted = state.safety.redact_windows(&windows);
    Ok(Json(json!({ "ok": true, "displays": displays, "windows": redacted })))
}

async fn handle_elements(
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
    Ok(Json(json!({ "ok": true, "redacted": false, "elements": elements })))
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
    check_auth(&state, &headers, Role::Operator).map_err(|s| (s, "Unauthorized or forbidden".into()))?;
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
) -> Response {
    let role = match check_auth(&state, &headers, Role::Observer) {
        Ok(r) => r,
        Err(s) => return (s, Json(json!({ "ok": false, "error": "Unauthorized or forbidden" }))).into_response(),
    };
    if let Err(resp) = check_rate_limit(&state, "/safety", 20.0, 30.0) {
        return resp;
    }
    match req.action.as_str() {
        "status" => {}
        "pause" => {
            if !role.satisfies(Role::Operator) {
                return (StatusCode::FORBIDDEN, Json(json!({ "ok": false, "error": "Operator role required" }))).into_response();
            }
            state.safety.set_manual_pause(true);
            state.input.release_all_held();
        }
        "resume" => {
            if let Err(msg) = state.safety.resume_with_role(role) {
                return (StatusCode::FORBIDDEN, Json(json!({ "ok": false, "error": msg }))).into_response();
            }
            state.input.drain_escape_latch();
        }
        "add_blocklist" => {
            if !role.satisfies(Role::Operator) {
                return (StatusCode::FORBIDDEN, Json(json!({ "ok": false, "error": "Operator role required" }))).into_response();
            }
            if let Some(list) = req.blocklist {
                state.safety.add_blocklist(list);
            }
        }
        "set_blocklist" => {
            let list = req.blocklist.unwrap_or_default();
            if let Err(msg) = state.safety.set_blocklist_with_role(list, role) {
                return (StatusCode::FORBIDDEN, Json(json!({ "ok": false, "error": msg }))).into_response();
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
    Json(json!({ "ok": true, "safety": state.safety.state() })).into_response()
}

async fn handle_stop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> Result<Json<Value>, StatusCode> {
    check_auth(&state, &headers, Role::Admin)?;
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

/// Zero-re-encode MJPEG stream serving pre-encoded ingress-redacted frames.
async fn handle_mjpeg(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> Result<Response, StatusCode> {
    check_stream_auth(&state, &headers, q.ticket.as_deref(), Role::Observer)?;
    let fps = q.fps.unwrap_or(30).clamp(2, 60);
    let interval = Duration::from_millis((1000 / fps) as u64);

    let sub_counter = state.ws_stream_subscribers.clone();
    sub_counter.fetch_add(1, Ordering::AcqRel);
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
        .header("Content-Type", "multipart/x-mixed-replace; boundary=machdiveframe")
        .header("Cache-Control", "no-store")
        .body(Body::from_stream(stream))
        .unwrap())
}

async fn handle_ws_live(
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
                    None => (
                        slot.seq,
                        state.ring.frame_age_ms(slot.timestamp_us),
                        0.0,
                    ),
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

async fn handle_http_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Json<JsonRpcResponse>, StatusCode> {
    let role = check_auth(&state, &headers, Role::Observer)?;
    Ok(Json(dispatch_mcp_request(&state, req, role).await))
}

pub async fn dispatch_mcp_request(
    state: &AppState,
    req: JsonRpcRequest,
    role: Role,
) -> JsonRpcResponse {
    match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(req.id, mcp_initialize_result()),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(req.id, json!({})),
        "tools/list" => JsonRpcResponse::ok(req.id, mcp_tools_list()),
        "tools/call" => {
            let name = req.params["name"].as_str().unwrap_or("");
            let args = req.params["arguments"].clone();
            match execute_mcp_tool(state, name, args, role).await {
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

async fn execute_mcp_tool(
    state: &AppState,
    name: &str,
    args: Value,
    role: Role,
) -> Result<Value, String> {
    match name {
        "machdive_status" => {
            let st = build_status(state, role);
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
                "encode_ms": resp.encode_ms,
                "processing_ms": resp.processing_ms,
                "cache_hit": resp.cache_hit,
                "frame_seq": resp.frame_seq,
                "latest_seq": resp.latest_seq,
                "frame_age_ms": resp.frame_age_ms,
                "stale": resp.stale,
                "recent_events": resp.recent_events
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
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_act".to_string());
            }
            let req: ActBatchRequest =
                serde_json::from_value(args).map_err(|e| format!("invalid act args: {e}"))?;
            let resp = act_internal(state, req, role).await?;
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
        "machdive_reflex" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_reflex".to_string());
            }
            let req: ReflexRequest =
                serde_json::from_value(args).map_err(|e| format!("invalid reflex args: {e}"))?;
            let resp = reflex_internal(state, req, role).await?;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
        }
        "machdive_events" => {
            let since_id = args["since_id"].as_u64().unwrap_or(0);
            let limit = args["limit"].as_u64().unwrap_or(40).clamp(1, 256) as usize;
            let events = state.events.since(since_id, limit);
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({
                    "latest_id": state.events.latest_id(),
                    "events": events
                })).unwrap_or_default() }]
            }))
        }
        "machdive_clip" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_clip".to_string());
            }
            let req: ClipRequest = serde_json::from_value(args).unwrap_or(ClipRequest {
                seconds: 2.0,
                out_path: None,
                fps: 30,
            });
            let tmp_root = std::env::temp_dir();
            let target_path = validate_clip_path(
                req.out_path.as_deref(),
                &state.managed_clips_dir,
                Some(&tmp_root),
                state.allow_arbitrary_clip_paths,
            )?;
            let Ok(_permit) = state.clip_semaphore.clone().try_acquire_owned() else {
                return Err("Maximum concurrent clip encodes reached".to_string());
            };
            let frames = state.ring.window_seconds(req.seconds.clamp(0.1, 10.0));
            let fps = req.fps;
            let resp = tokio::task::spawn_blocking(move || encode_ring_clip(&frames, fps, target_path))
                .await
                .map_err(|e| format!("clip task join error: {e}"))??;
            Ok(json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&resp).unwrap_or_default() }]
            }))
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
                "content": [{ "type": "text", "text": serde_json::to_string(&json!({
                    "displays": displays,
                    "windows": windows,
                    "elements": elements
                })).unwrap_or_default() }]
            }))
        }
        "machdive_hud" => {
            if !role.satisfies(Role::Operator) {
                return Err("Forbidden: operator role required for machdive_hud".to_string());
            }
            let action = args["action"].as_str().unwrap_or("status");
            match action {
                "on" => state.hud.set_enabled(true),
                "off" => state.hud.set_enabled(false),
                "clear" => state.hud.clear(),
                "annotate" => {
                    let rect: Rect = serde_json::from_value(args["rect"].clone())
                        .unwrap_or_else(|_| Rect::new(100, 100, 200, 80));
                    let label: String = args["label"].as_str().unwrap_or("").chars().take(128).collect();
                    let color = args["color"].as_str().unwrap_or("#00E5FF").to_string();
                    let ttl = args["ttl_ms"].as_u64().unwrap_or(2500).clamp(100, 30_000);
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
                    if !role.satisfies(Role::Operator) {
                        return Err("Forbidden: operator role required for pause".to_string());
                    }
                    state.safety.set_manual_pause(true);
                    state.input.release_all_held();
                }
                "resume" => {
                    state.safety.resume_with_role(role)?;
                    state.input.drain_escape_latch();
                }
                "add_blocklist" => {
                    if !role.satisfies(Role::Operator) {
                        return Err("Forbidden: operator role required for add_blocklist".to_string());
                    }
                    if let Ok(list) = serde_json::from_value::<Vec<String>>(args["blocklist"].clone()) {
                        state.safety.add_blocklist(list);
                    }
                }
                "set_blocklist" => {
                    let list = serde_json::from_value::<Vec<String>>(args["blocklist"].clone())
                        .unwrap_or_default();
                    state.safety.set_blocklist_with_role(list, role)?;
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
