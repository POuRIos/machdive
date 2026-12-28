pub mod actions;
pub mod handlers;
pub mod ipc;
pub mod mcp_dispatch;
pub mod pipeline;
pub mod reflex;
pub mod session;
pub mod voice;

pub use actions::act_internal;
pub use handlers::{build_status, observe_internal, watch_internal};
pub use mcp_dispatch::dispatch_mcp_request;
pub use pipeline::spawn_background_threads;
pub use reflex::reflex_internal;
pub use session::{managed_clips_dir, read_session_file, session_file_path};

use crate::platform::{
    create_a11y_backend, create_capture_backend_with_options, create_hud_backend,
    create_input_backend, A11yBackend, CaptureOptions, HudBackend, InputBackend,
};
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use machdive_core::audit::AuditLog;
use machdive_core::events::EventTimeline;
use machdive_core::protocol::{DisplayInfo, Rect, WindowInfo};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::{PrivacyMode, SafetyGuard};
use machdive_core::security::{ApprovalStore, LaunchPolicy, SessionTokenStore, TokenBucketLimiter};
use machdive_core::voice::ConversationStore;
use parking_lot::RwLock;
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify, Semaphore};

pub const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
pub const STALE_FRAME_MS: u64 = 250;
pub const MAX_PRIVACY_MASK_AGE_MS: u64 = 250;
/// Item 11a: Bounded loopback TCP send buffer to shrink the window of frames already handed to the OS
/// kernel socket buffer when a privacy policy transition fires.
pub const STREAM_SOCKET_SNDBUF_BYTES: u32 = 32 * 1024;
/// Item 11a: Maximum number of queued chunks allowed per privacy-gated stream writer.
#[allow(dead_code)]
pub const MAX_QUEUED_STREAM_CHUNKS: usize = 1;

#[derive(Deserialize, Default)]
pub struct StreamQuery {
    pub ticket: Option<String>,
    pub fps: Option<u32>,
    pub frames: Option<u32>,
    pub mode: Option<String>,
    pub app: Option<String>,
    pub since_id: Option<u64>,
    pub limit: Option<usize>,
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
    pub policy_epoch: u64,
}

impl CachedImage {
    /// Securely zeroizes uniquely-owned encoded image and base64 buffers on eviction/purge.
    pub fn zeroize_if_unique(self) {
        if let Ok(mut raw) = Arc::try_unwrap(self.bytes) {
            machdive_core::security::zeroize_bytes(&mut raw);
        }
        if let Ok(s) = Arc::try_unwrap(self.base64) {
            let mut raw = s.into_bytes();
            machdive_core::security::zeroize_bytes(&mut raw);
        }
    }
}

#[derive(Default)]
pub struct PreEncodedCache {
    pub foveal: Option<CachedImage>,
    pub delta_patch: Option<CachedImage>,
    pub stream: Option<CachedImage>,
}

impl PreEncodedCache {
    /// Drops all cached encoded frames and zeroizes uniquely-owned JPEG/base64 buffers.
    pub fn clear_and_zeroize(&mut self) {
        if let Some(img) = self.foveal.take() {
            img.zeroize_if_unique();
        }
        if let Some(img) = self.delta_patch.take() {
            img.zeroize_if_unique();
        }
        if let Some(img) = self.stream.take() {
            img.zeroize_if_unique();
        }
    }
}

#[derive(Clone)]
pub struct DaemonConfig {
    pub port: u16,
    pub fps: u32,
    pub display_index: usize,
    pub hud_on: bool,
    pub token_ttl_secs: u64,
    pub max_session_secs: u64,
    pub ring_frames: usize,
    pub ring_max_mb: usize,
    pub launch_allowlist: Vec<String>,
    pub privacy_mode: PrivacyMode,
    pub privacy_allowlist: Vec<String>,
    pub audit_log_path: Option<PathBuf>,
    pub strict_audit: bool,
    pub print_admin_token: bool,
    pub clip_retention_secs: u64,
    pub allow_arbitrary_clip_paths: bool,
    pub idle_stop_secs: u64,
    pub hide_wgc_border: bool,
    pub approval_pubkey: Option<String>,
    pub require_physical_approval: bool,
    pub no_physical_approval: bool,
    pub audit_signing_key_path: Option<PathBuf>,
    pub audit_prev_signing_key_path: Option<PathBuf>,
    pub audit_ephemeral_key: bool,
    pub allow_no_ipc: bool,
    pub allow_untargeted_input: bool,
    pub allow_terminal_input: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            port: 17420,
            fps: 60,
            display_index: 0,
            hud_on: false,
            token_ttl_secs: 28_800,
            max_session_secs: 7 * 86_400,
            ring_frames: 60,
            ring_max_mb: 512,
            launch_allowlist: Vec::new(),
            privacy_mode: PrivacyMode::Blocklist,
            privacy_allowlist: Vec::new(),
            audit_log_path: None,
            strict_audit: false,
            print_admin_token: false,
            clip_retention_secs: 3_600,
            allow_arbitrary_clip_paths: false,
            idle_stop_secs: 0,
            hide_wgc_border: true,
            approval_pubkey: None,
            require_physical_approval: false,
            no_physical_approval: false,
            audit_signing_key_path: None,
            audit_prev_signing_key_path: None,
            audit_ephemeral_key: false,
            allow_no_ipc: false,
            allow_untargeted_input: false,
            allow_terminal_input: false,
        }
    }
}

#[cfg(test)]
pub type RotatePostCommitHook = Arc<RwLock<Option<Arc<dyn Fn() + Send + Sync>>>>;

pub struct AppState {
    pub started_at: Instant,
    pub port: u16,
    pub tokens: Arc<SessionTokenStore>,
    pub approvals: Arc<ApprovalStore>,
    pub idempotency: Arc<machdive_core::idempotency::IdempotencyStore>,
    pub idempotency_waiters:
        Arc<parking_lot::Mutex<std::collections::HashMap<String, Arc<Notify>>>>,
    pub audit: Arc<AuditLog>,
    pub strict_audit: bool,
    pub strict_tx_mutex: Arc<AsyncMutex<()>>,
    /// Total-order serializer for session rotate, refresh, revoke, and conditional rollback (H2).
    pub session_transition_mutex: Arc<AsyncMutex<()>>,
    #[cfg(test)]
    pub rotate_post_commit_hook: RotatePostCommitHook,
    pub conversation: Arc<ConversationStore>,
    pub voice_tx: broadcast::Sender<serde_json::Value>,
    pub ws_voice_subscribers: Arc<AtomicUsize>,
    pub limiter: Arc<TokenBucketLimiter>,
    pub launch_policy: Arc<LaunchPolicy>,
    pub target_fps: u32,
    pub capture_opts: CaptureOptions,
    pub idle_stop_secs: u64,
    pub ring: Arc<VideoRingBuffer>,
    pub input: Arc<Box<dyn InputBackend>>,
    pub a11y: Arc<Box<dyn A11yBackend>>,
    pub hud: Arc<Box<dyn HudBackend>>,
    pub safety: Arc<SafetyGuard>,
    pub events: Arc<EventTimeline>,
    pub window_cache: Arc<RwLock<CachedWindows>>,
    pub window_refresh_lock: Arc<parking_lot::Mutex<()>>,
    pub frame_cache: Arc<RwLock<PreEncodedCache>>,
    pub frame_notify: Arc<Notify>,
    pub observe_wake: Arc<(parking_lot::Mutex<()>, parking_lot::Condvar)>,
    pub stream_wake: Arc<(parking_lot::Mutex<()>, parking_lot::Condvar)>,
    pub stream_notify: Arc<Notify>,
    pub ws_stream_subscribers: Arc<AtomicUsize>,
    pub ws_delta_subscribers: Arc<AtomicUsize>,
    pub active_ws_live_clients: Arc<AtomicUsize>,
    pub active_mjpeg_clients: Arc<AtomicUsize>,
    pub epoch_transition_lock: Arc<parking_lot::Mutex<()>>,
    pub last_observe_ms: Arc<AtomicU64>,
    pub capture_healthy: Arc<AtomicBool>,
    pub capture_errors: Arc<AtomicU64>,
    pub privacy_healthy: Arc<AtomicBool>,
    pub privacy_errors: Arc<AtomicU64>,
    pub privacy_suppressed_frames: Arc<AtomicU64>,
    pub privacy_last_error: Arc<RwLock<Option<String>>>,
    pub privacy_mask_updated_ms: Arc<AtomicU64>,
    pub privacy_transition_lock: Arc<parking_lot::Mutex<()>>,
    pub privacy_publishing_paused: Arc<AtomicBool>,
    pub capture_active: Arc<AtomicBool>,
    pub capture_wanted: Arc<AtomicBool>,
    pub capture_state: Arc<RwLock<String>>,
    pub capture_backend_name: Arc<RwLock<String>>,
    pub wgc_border_hidden: Arc<AtomicBool>,
    pub last_capture_error: Arc<RwLock<Option<String>>>,
    pub last_capture_activity_ms: Arc<AtomicU64>,
    pub last_wake_ms: Arc<RwLock<f32>>,
    pub active_capture_leases: Arc<AtomicUsize>,
    pub capture_wake: Arc<(parking_lot::Mutex<()>, parking_lot::Condvar)>,
    pub act_mutex: Arc<AsyncMutex<()>>,
    pub clip_semaphore: Arc<Semaphore>,
    pub managed_clips_dir: PathBuf,
    pub allow_arbitrary_clip_paths: bool,
    pub clip_retention_secs: u64,
    pub shutdown: Arc<AtomicBool>,
    pub shutdown_notify: Arc<Notify>,
    pub backend_name: String,
    pub session_path: PathBuf,
    pub session_fault_mode: Arc<RwLock<session::SessionFaultMode>>,
    pub session_persistence_degraded: Arc<AtomicBool>,
    pub ipc_path: RwLock<Option<String>>,
}

/// RAII lease keeping lazy/on-demand capture alive while a tool call or reflex is running.
pub struct CaptureLease {
    state: Arc<AppState>,
}

impl Drop for CaptureLease {
    fn drop(&mut self) {
        self.state
            .last_capture_activity_ms
            .store(session::now_epoch_ms(), Ordering::Release);
        self.state
            .active_capture_leases
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// Wakes the lazy capture thread (if idle) and holds an RAII lease until the caller finishes.
pub async fn ensure_capture_active(
    state: &Arc<AppState>,
    timeout_ms: u64,
) -> Result<CaptureLease, String> {
    state.active_capture_leases.fetch_add(1, Ordering::AcqRel);
    state
        .last_capture_activity_ms
        .store(session::now_epoch_ms(), Ordering::Release);
    state.capture_wanted.store(true, Ordering::Release);
    {
        let _lk = state.capture_wake.0.lock();
        state.capture_wake.1.notify_all();
    }
    let lease = CaptureLease {
        state: state.clone(),
    };

    if state.capture_active.load(Ordering::Acquire) && !state.ring.is_empty() {
        return Ok(lease);
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(200, 15_000));
    loop {
        let notified = state.frame_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if state.capture_active.load(Ordering::Acquire) && !state.ring.is_empty() {
            return Ok(lease);
        }
        if state.capture_state.read().as_str() == "error" {
            let err = state
                .last_capture_error
                .read()
                .clone()
                .unwrap_or_else(|| "Capture backend failed to start".to_string());
            return Err(err);
        }
        if state.shutdown.load(Ordering::Relaxed) {
            return Err("Daemon shutting down".to_string());
        }
        if Instant::now() >= deadline {
            return Err("Timed out waiting for on-demand capture session to start".to_string());
        }
        let _ = tokio::time::timeout(Duration::from_millis(25), notified).await;
    }
}

pub async fn run_daemon(cfg: DaemonConfig) -> Result<(), String> {
    let fps = cfg.fps.clamp(5, 60);
    let capture_opts = CaptureOptions {
        display_index: cfg.display_index,
        hide_wgc_border: cfg.hide_wgc_border,
    };
    let ring = Arc::new(VideoRingBuffer::new_with_memory_budget(
        cfg.ring_frames,
        cfg.ring_max_mb,
    ));
    let (mut initial_capturer, backend_name, initial_border_hidden) = if cfg.idle_stop_secs == 0 {
        let cap = create_capture_backend_with_options(capture_opts)?;
        let bn = cap.backend_name().to_string();
        let bh = cap.wgc_border_hidden();
        (Some(cap), bn, bh)
    } else {
        (None, "idle (lazy)".to_string(), false)
    };

    let input: Arc<Box<dyn InputBackend>> = Arc::new(create_input_backend());
    let a11y: Arc<Box<dyn A11yBackend>> = Arc::new(create_a11y_backend());
    let hud: Arc<Box<dyn HudBackend>> = Arc::new(create_hud_backend(cfg.hud_on));
    let safety = Arc::new(SafetyGuard::new_with_config(
        cfg.launch_allowlist.clone(),
        cfg.privacy_mode,
        cfg.privacy_allowlist.clone(),
    ));
    safety.set_hardware_hooks_status(
        input.hardware_hooks_active(),
        input.hardware_hooks_degraded(),
        input.hardware_hooks_error(),
    );
    safety.set_workstation_lock_state(input.desktop_lock_state_str(), input.is_desktop_locked());
    safety.set_allow_untargeted_input(cfg.allow_untargeted_input);
    safety.set_allow_terminal_input(cfg.allow_terminal_input);

    let launch_policy = Arc::new(LaunchPolicy::new(cfg.launch_allowlist));
    let audit = if cfg.strict_audit {
        let path = cfg
            .audit_log_path
            .clone()
            .ok_or_else(|| "--strict-audit requires --audit-log <path>".to_string())?;
        let key_cfg = match (cfg.audit_signing_key_path.as_ref(), cfg.audit_ephemeral_key) {
            (Some(kp_path), _) => {
                let key = machdive_core::crypto::Ed25519Keypair::from_seed_file(kp_path)?;
                let previous_key = match cfg.audit_prev_signing_key_path.as_ref() {
                    Some(prev_path) => {
                        Some(machdive_core::crypto::Ed25519Keypair::from_seed_file(
                            prev_path,
                        )?)
                    }
                    None => None,
                };
                machdive_core::audit::AuditSigningKeyConfig::Persistent { key, previous_key }
            }
            (None, true) => machdive_core::audit::AuditSigningKeyConfig::Ephemeral(
                machdive_core::crypto::Ed25519Keypair::generate(),
            ),
            (None, false) => {
                return Err(
                    "--strict-audit requires either --audit-signing-key <seed-key-file> or --audit-ephemeral-key"
                        .to_string(),
                );
            }
        };
        Arc::new(AuditLog::new_strict_with_config(512, path, key_cfg)?)
    } else {
        Arc::new(AuditLog::new(512, cfg.audit_log_path.clone()))
    };
    let init_sink = audit.sink_status();
    safety.set_audit_sink_health(init_sink.degraded, init_sink.write_errors);
    if cfg.allow_untargeted_input {
        audit.record(
            machdive_core::audit::AuditCategory::Safety,
            "system",
            "allow_untargeted_input_enabled",
            "Daemon started with --allow-untargeted-input (dev override)",
        );
    }
    if cfg.allow_terminal_input {
        audit.record(
            machdive_core::audit::AuditCategory::Safety,
            "system",
            "allow_terminal_input_enabled",
            "Daemon started with --allow-terminal-input (dev override)",
        );
    }
    let idempotency_path =
        session::machdive_home_dir().join(format!("idempotency-{}.jsonl", cfg.port));
    let idempotency = Arc::new(
        machdive_core::idempotency::IdempotencyStore::with_persistence(
            machdive_core::idempotency::MAX_IDEMPOTENCY_ENTRIES,
            machdive_core::idempotency::DEFAULT_IDEMPOTENCY_TTL_MS,
            idempotency_path,
        ),
    );
    for (rec_role, rec_key, rec_wal_id, rec_phase) in audit.recovered_idempotency_keys() {
        let lc_state = match rec_phase {
            machdive_core::audit::AuditTxPhase::Intent => {
                machdive_core::idempotency::ActionTxLifecycle::OutcomeUnknown
            }
            machdive_core::audit::AuditTxPhase::Committed => {
                machdive_core::idempotency::ActionTxLifecycle::Committed
            }
            machdive_core::audit::AuditTxPhase::Failed => {
                machdive_core::idempotency::ActionTxLifecycle::Failed
            }
            machdive_core::audit::AuditTxPhase::Reconciled => {
                machdive_core::idempotency::ActionTxLifecycle::ResultDelivered
            }
        };
        idempotency.seed_recovered_key(&rec_role, &rec_key, &rec_wal_id, lc_state);
    }
    let approvals = Arc::new(ApprovalStore::new());
    if let Some(ref pubkey_spec) = cfg.approval_pubkey {
        let verifier = machdive_core::crypto::Ed25519Verifier::from_hex_or_file(pubkey_spec)?;
        approvals.set_approval_verifier(Some(verifier));
    }
    if cfg.no_physical_approval {
        approvals.set_physical_approval_policy(
            machdive_core::security::PhysicalApprovalPolicy::DisabledDev,
        );
        audit.record(
            machdive_core::audit::AuditCategory::Approval,
            "system",
            "physical_approval_disabled_dev",
            "Daemon started with --no-physical-approval (dev opt-out)",
        );
    } else if cfg.require_physical_approval {
        approvals
            .set_physical_approval_policy(machdive_core::security::PhysicalApprovalPolicy::Always);
    } else {
        approvals.set_physical_approval_policy(
            machdive_core::security::PhysicalApprovalPolicy::DefaultSensitive,
        );
    }
    let window_cache = Arc::new(RwLock::new(CachedWindows::default()));
    let (voice_tx, _) = broadcast::channel(64);

    let clips_dir = session::managed_clips_dir();
    let _ = std::fs::create_dir_all(&clips_dir);
    pipeline::cleanup_expired_clips(&clips_dir, cfg.clip_retention_secs);

    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let obs_token = session::new_random_token();
    let op_token = session::new_random_token();
    let adm_token = session::resolve_admin_token();
    let refresh_token = session::new_random_token();
    let ttl_secs = cfg.token_ttl_secs.max(5);
    let max_session_secs = cfg.max_session_secs.max(ttl_secs);

    if cfg.print_admin_token {
        eprintln!("MACHDIVE_ADMIN_TOKEN={}", *adm_token);
    }

    let token_store = Arc::new(SessionTokenStore::new(
        session_id.clone(),
        obs_token.clone(),
        op_token.clone(),
        (*adm_token).clone(),
        refresh_token.clone(),
        ttl_secs,
        max_session_secs,
    ));

    let bind_addr: std::net::SocketAddr = ([127, 0, 0, 1], cfg.port).into();
    let sock = tokio::net::TcpSocket::new_v4()
        .map_err(|e| format!("create tcp socket failed: {e}"))?;
    let _ = sock.set_reuseaddr(true);
    if let Err(e) = sock.set_send_buffer_size(STREAM_SOCKET_SNDBUF_BYTES) {
        eprintln!("[machdive] warning: set_send_buffer_size({STREAM_SOCKET_SNDBUF_BYTES}) failed: {e}");
    }
    sock.bind(bind_addr)
        .map_err(|e| format!("bind 127.0.0.1:{} failed: {e}", cfg.port))?;
    let listener = sock
        .listen(128)
        .map_err(|e| format!("listen 127.0.0.1:{} failed: {e}", cfg.port))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let now_s = session::now_epoch_secs();
    let expires_at = session::format_utc_rfc3339(now_s.saturating_add(ttl_secs));
    let max_expires_at = session::format_utc_rfc3339(now_s.saturating_add(max_session_secs));
    let session_info = session::SessionInfo {
        pid: std::process::id(),
        daemon_pid: std::process::id(),
        daemon_start_time: session::current_process_start_time(),
        daemon_exe: session::current_daemon_exe(),
        port: actual_port,
        session_id,
        token: op_token.clone(),
        tokens: session::SessionTokens {
            observer: obs_token,
            operator: op_token,
        },
        refresh_token,
        started_at: session::format_utc_rfc3339(now_s),
        expires_at,
        max_session_expires_at: max_expires_at,
        ttl_seconds: ttl_secs,
        privacy_mode: cfg.privacy_mode.as_str().to_string(),
        backend: backend_name.clone(),
        ipc_path: None,
    };
    let s_path = session::session_file_path();

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let has_initial_cap = initial_capturer.is_some();

    let state = Arc::new(AppState {
        started_at: Instant::now(),
        port: actual_port,
        tokens: token_store,
        approvals,
        idempotency,
        idempotency_waiters: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        audit,
        strict_audit: cfg.strict_audit,
        strict_tx_mutex: Arc::new(AsyncMutex::new(())),
        session_transition_mutex: Arc::new(AsyncMutex::new(())),
        #[cfg(test)]
        rotate_post_commit_hook: Arc::new(RwLock::new(None)),
        conversation: Arc::new(ConversationStore::new()),
        voice_tx,
        ws_voice_subscribers: Arc::new(AtomicUsize::new(0)),
        limiter: Arc::new(TokenBucketLimiter::new()),
        launch_policy,
        target_fps: fps,
        capture_opts,
        idle_stop_secs: cfg.idle_stop_secs,
        ring,
        input,
        a11y,
        hud,
        safety,
        events: Arc::new(EventTimeline::new(256)),
        window_cache,
        window_refresh_lock: Arc::new(parking_lot::Mutex::new(())),
        frame_cache: Arc::new(RwLock::new(PreEncodedCache::default())),
        frame_notify: Arc::new(Notify::new()),
        observe_wake: Arc::new((parking_lot::Mutex::new(()), parking_lot::Condvar::new())),
        stream_wake: Arc::new((parking_lot::Mutex::new(()), parking_lot::Condvar::new())),
        stream_notify: Arc::new(Notify::new()),
        ws_stream_subscribers: Arc::new(AtomicUsize::new(0)),
        ws_delta_subscribers: Arc::new(AtomicUsize::new(0)),
        active_ws_live_clients: Arc::new(AtomicUsize::new(0)),
        active_mjpeg_clients: Arc::new(AtomicUsize::new(0)),
        epoch_transition_lock: Arc::new(parking_lot::Mutex::new(())),
        last_observe_ms: Arc::new(AtomicU64::new(session::now_epoch_ms())),
        capture_healthy: Arc::new(AtomicBool::new(true)),
        capture_errors: Arc::new(AtomicU64::new(0)),
        privacy_healthy: Arc::new(AtomicBool::new(true)),
        privacy_errors: Arc::new(AtomicU64::new(0)),
        privacy_suppressed_frames: Arc::new(AtomicU64::new(0)),
        privacy_last_error: Arc::new(RwLock::new(None)),
        privacy_mask_updated_ms: Arc::new(AtomicU64::new(session::now_epoch_ms())),
        privacy_transition_lock: Arc::new(parking_lot::Mutex::new(())),
        privacy_publishing_paused: Arc::new(AtomicBool::new(false)),
        capture_active: Arc::new(AtomicBool::new(has_initial_cap)),
        capture_wanted: Arc::new(AtomicBool::new(has_initial_cap)),
        capture_state: Arc::new(RwLock::new(
            if has_initial_cap { "active" } else { "idle" }.to_string(),
        )),
        capture_backend_name: Arc::new(RwLock::new(backend_name.clone())),
        wgc_border_hidden: Arc::new(AtomicBool::new(initial_border_hidden)),
        last_capture_error: Arc::new(RwLock::new(None)),
        last_capture_activity_ms: Arc::new(AtomicU64::new(0)),
        last_wake_ms: Arc::new(RwLock::new(0.0)),
        active_capture_leases: Arc::new(AtomicUsize::new(0)),
        capture_wake: Arc::new((parking_lot::Mutex::new(()), parking_lot::Condvar::new())),
        act_mutex: Arc::new(AsyncMutex::new(())),
        clip_semaphore: Arc::new(Semaphore::new(2)),
        managed_clips_dir: clips_dir,
        allow_arbitrary_clip_paths: cfg.allow_arbitrary_clip_paths,
        clip_retention_secs: cfg.clip_retention_secs,
        shutdown: shutdown.clone(),
        shutdown_notify: shutdown_notify.clone(),
        backend_name,
        session_path: s_path.clone(),
        session_fault_mode: Arc::new(RwLock::new(session::SessionFaultMode::None)),
        session_persistence_degraded: Arc::new(AtomicBool::new(false)),
        ipc_path: RwLock::new(None),
    });

    // Prime window cache fail-closed and capture first ingress-redacted frame synchronously when eager.
    if let Err(err) = pipeline::refresh_window_cache_checked(&state) {
        pipeline::invalidate_frames_fail_closed(&state, err);
    } else if let Some(cap) = initial_capturer.as_mut() {
        pipeline::prime_first_frame(&state, cap);
    }

    pipeline::spawn_background_threads(state.clone(), initial_capturer)?;

    let app = Router::new()
        .route("/", get(handlers::handle_cockpit))
        .route("/health", get(handlers::handle_health))
        .route("/session/whoami", get(handlers::handle_session_whoami))
        .route("/auth/ws-ticket", post(handlers::handle_ws_ticket))
        .route("/session/refresh", post(handlers::handle_session_refresh))
        .route("/session/rotate", post(handlers::handle_session_rotate))
        .route("/session/revoke", post(handlers::handle_session_revoke))
        .route("/status", get(handlers::handle_status))
        .route("/audit", get(handlers::handle_audit))
        .route("/audit/reconcile", post(handlers::handle_audit_reconcile))
        .route("/tx/status", get(handlers::handle_tx_status))
        .route("/approval/request", post(handlers::handle_approval_request))
        .route("/approval/pending", get(handlers::handle_approval_pending))
        .route("/approval/decide", post(handlers::handle_approval_decide))
        .route("/approval/status", get(handlers::handle_approval_status))
        .route("/observe", post(handlers::handle_observe))
        .route("/watch", post(handlers::handle_watch))
        .route("/act", post(handlers::handle_act))
        .route("/reflex", post(handlers::handle_reflex))
        .route("/events", get(handlers::handle_events))
        .route("/clip", post(handlers::handle_clip))
        .route("/windows", get(handlers::handle_windows))
        .route("/elements", get(handlers::handle_elements))
        .route("/hud", post(handlers::handle_hud))
        .route("/safety", post(handlers::handle_safety))
        .route("/stop", post(handlers::handle_stop))
        .route("/stream/mjpeg", get(handlers::handle_mjpeg))
        .route("/ws/live", get(handlers::handle_ws_live))
        .route("/ws/voice", get(handlers::handle_ws_voice))
        .route("/interact", post(handlers::handle_interact))
        .route("/conversation", get(handlers::handle_conversation))
        .route("/voice/status", get(handlers::handle_voice_status))
        .route("/voice/config", post(handlers::handle_voice_config))
        .route("/voice/health", post(handlers::handle_voice_health))
        .route("/voice/turn", post(handlers::handle_voice_turn))
        .route("/voice/tool-call", post(handlers::handle_voice_tool_call))
        .route(
            "/voice/provider/ephemeral",
            post(handlers::handle_voice_provider_ephemeral),
        )
        .route("/mcp", post(handlers::handle_http_mcp))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            handlers::host_origin_guard,
        ))
        .with_state(state.clone());

    let ipc_path =
        match ipc::spawn_local_ipc_server(actual_port, app.clone(), shutdown_notify.clone()) {
            Ok(path) => {
                state.safety.set_ipc_status(true, None);
                Some(path)
            }
            Err(err) => {
                eprintln!("WARNING: local IPC endpoint creation failed: {err}");
                state.audit.record(
                    machdive_core::audit::AuditCategory::Session,
                    "system",
                    "ipc_bind_failed",
                    &err,
                );
                state.safety.set_ipc_status(false, Some(err.clone()));
                if !cfg.allow_no_ipc {
                    shutdown.store(true, Ordering::Relaxed);
                    shutdown_notify.notify_waiters();
                    return Err(format!(
                    "Refusing to start without local IPC (pass --allow-no-ipc to override): {err}"
                ));
                }
                None
            }
        };
    *state.ipc_path.write() = ipc_path.clone();
    let mut final_session_info = session_info;
    final_session_info.ipc_path = ipc_path;
    session::write_session_file_secure(&final_session_info)?;

    let shutdown_wait = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_notify.notified() => {}
        }
        shutdown.store(true, Ordering::Relaxed);
        {
            let _lk = state.capture_wake.0.lock();
            state.capture_wake.1.notify_all();
        }
        state.observe_wake.1.notify_all();
        state.stream_wake.1.notify_all();
        state.tokens.revoke_all();
        state.input.release_all_held();
        let _ = std::fs::remove_file(&s_path);
        // Re-notify after setting `shutdown` so background IPC accept loops exit immediately.
        shutdown_notify.notify_waiters();
    };

    axum::serve(listener, app)
        .tcp_nodelay(true)
        .with_graceful_shutdown(shutdown_wait)
        .await
        .map_err(|e| format!("axum serve error: {e}"))?;

    Ok(())
}
