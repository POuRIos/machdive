use crate::events::VisualEvent;
use serde::{Deserialize, Serialize};

/// Axis-aligned rectangle in physical screen coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn new(x: i32, y: i32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    pub fn center(&self) -> (i32, i32) {
        (self.x + (self.w as i32) / 2, self.y + (self.h as i32) / 2)
    }

    pub fn area(&self) -> u64 {
        (self.w as u64) * (self.h as u64)
    }

    pub fn translate(&self, dx: i32, dy: i32) -> Self {
        Self {
            x: self.x.saturating_add(dx),
            y: self.y.saturating_add(dy),
            w: self.w,
            h: self.h,
        }
    }

    /// Converts a virtual-desktop rectangle into frame-local coordinates relative to `(origin_x, origin_y)`.
    pub fn to_frame_local(&self, origin_x: i32, origin_y: i32) -> Self {
        Self {
            x: (i64::from(self.x) - i64::from(origin_x))
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
            y: (i64::from(self.y) - i64::from(origin_y))
                .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
            w: self.w,
            h: self.h,
        }
    }

    pub fn clamp_to(&self, bounds_w: u32, bounds_h: u32) -> Self {
        let bw = i64::from(bounds_w);
        let bh = i64::from(bounds_h);
        let x0 = i64::from(self.x).clamp(0, bw);
        let y0 = i64::from(self.y).clamp(0, bh);
        let x1 = (i64::from(self.x) + i64::from(self.w)).clamp(x0, bw);
        let y1 = (i64::from(self.y) + i64::from(self.h)).clamp(y0, bh);
        Self {
            x: x0 as i32,
            y: y0 as i32,
            w: (x1 - x0) as u32,
            h: (y1 - y0) as u32,
        }
    }
}

/// Display monitor metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub index: usize,
    pub name: String,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub origin_x: i32,
    #[serde(default)]
    pub origin_y: i32,
    pub scale_factor: f32,
    pub is_primary: bool,
}

/// Top-level visible desktop window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowInfo {
    pub id: u64,
    pub title: String,
    pub process_name: String,
    pub pid: u32,
    pub bounds: Rect,
    pub is_foreground: bool,
    pub is_minimized: bool,
}

/// Interactive UI element discovered via native accessibility tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiElement {
    pub id: usize,
    pub role: String,
    pub name: String,
    pub bounds: Rect,
    pub center: (i32, i32),
    pub is_focused: bool,
    pub is_enabled: bool,
}

/// High-level motion state derived from the live video ring buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionState {
    Idle,
    Animating,
    Settled,
    PopupDetected,
}

/// Per-frame telemetry emitted by the 16x16 tile motion engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MotionMetrics {
    pub seq: u64,
    pub timestamp_us: u64,
    pub changed_ratio: f32,
    pub dirty_tiles: usize,
    pub total_tiles: usize,
    pub dirty_bbox: Option<Rect>,
    pub motion_state: MotionState,
    pub quiet_ms: u64,
    pub fps: f32,
    pub capture_ms: f32,
    pub diff_ms: f32,
    pub backend: String,
}

/// Requested observation format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ObserveMode {
    #[default]
    Foveal,
    DeltaPatch,
    Filmstrip,
    Full,
    Annotated,
    TelemetryOnly,
}

/// Request payload for `POST /observe` and `machdive_observe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObserveRequest {
    #[serde(default)]
    pub mode: ObserveMode,
    #[serde(default = "default_scale")]
    pub scale: f32,
    #[serde(default = "default_quality")]
    pub quality: u8,
    #[serde(default)]
    pub format: ImageFormat,
    #[serde(default)]
    pub include_elements: bool,
    #[serde(default)]
    pub app_filter: Option<String>,
    #[serde(default = "default_filmstrip_frames")]
    pub filmstrip_frames: usize,
    #[serde(default = "default_filmstrip_seconds")]
    pub filmstrip_seconds: f32,
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default = "default_grid")]
    pub draw_grid: bool,
    /// Optional screen-coordinate Region of Interest (ROI) for ultra-fast 1:1 chart/orderbook scanning.
    #[serde(default)]
    pub region: Option<Rect>,
}

impl Default for ObserveRequest {
    fn default() -> Self {
        Self {
            mode: ObserveMode::Foveal,
            scale: default_scale(),
            quality: default_quality(),
            format: ImageFormat::Jpeg,
            include_elements: false,
            app_filter: None,
            filmstrip_frames: default_filmstrip_frames(),
            filmstrip_seconds: default_filmstrip_seconds(),
            since_seq: None,
            draw_grid: true,
            region: None,
        }
    }
}

fn default_scale() -> f32 {
    0.55
}
fn default_quality() -> u8 {
    78
}
fn default_filmstrip_frames() -> usize {
    4
}
fn default_filmstrip_seconds() -> f32 {
    1.5
}
fn default_grid() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    #[default]
    Jpeg,
    Png,
}

/// Response returned by `POST /observe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObserveResponse {
    pub ok: bool,
    pub mode: ObserveMode,
    pub screen_width: u32,
    pub screen_height: u32,
    pub image_width: u32,
    pub image_height: u32,
    pub mime_type: String,
    pub image_base64: Option<String>,
    pub payload_bytes: usize,
    pub foveal_crop_rect: Option<Rect>,
    pub cursor: (i32, i32),
    pub motion: MotionMetrics,
    pub active_window: Option<WindowInfo>,
    pub elements: Vec<UiElement>,
    pub redacted_windows: usize,
    pub encode_ms: f32,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default)]
    pub frame_seq: u64,
    #[serde(default)]
    pub latest_seq: u64,
    #[serde(default)]
    pub frame_age_ms: u64,
    #[serde(default)]
    pub processing_ms: f32,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub policy_epoch: u64,
    #[serde(default = "default_true")]
    pub frame_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_missing_reason: Option<String>,
    #[serde(default)]
    pub recent_events: Vec<VisualEvent>,
    #[serde(default)]
    pub capture_origin: (i32, i32),
}

/// Request for `POST /watch` (event-driven live video wait).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchRequest {
    #[serde(default = "default_watch_event")]
    pub event: WatchEvent,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_quiet_ms")]
    pub quiet_ms: u64,
    #[serde(default = "default_min_changed_ratio")]
    pub min_changed_ratio: f32,
    #[serde(default)]
    pub region: Option<Rect>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WatchEvent {
    #[default]
    Settle,
    Motion,
    RegionChange,
}

fn default_watch_event() -> WatchEvent {
    WatchEvent::Settle
}
fn default_timeout_ms() -> u64 {
    3000
}
fn default_quiet_ms() -> u64 {
    90
}
fn default_min_changed_ratio() -> f32 {
    0.002
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchResponse {
    pub ok: bool,
    pub matched: bool,
    pub elapsed_ms: u64,
    pub frames_observed: u64,
    pub motion: MotionMetrics,
}

/// Atomic action step inside a `ReflexBus` batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ActionStep {
    Focus {
        app: String,
    },
    Launch {
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Minimize {
        app: String,
    },
    Maximize {
        app: String,
    },
    Restore {
        app: String,
    },
    CloseWindow {
        app: String,
    },
    Move {
        x: i32,
        y: i32,
        #[serde(default)]
        smooth_ms: u64,
    },
    Hover {
        x: i32,
        y: i32,
        #[serde(default = "default_hover_ms")]
        duration_ms: u64,
    },
    Click {
        x: i32,
        y: i32,
    },
    RClick {
        x: i32,
        y: i32,
    },
    DblClick {
        x: i32,
        y: i32,
    },
    TripleClick {
        x: i32,
        y: i32,
    },
    MouseDown {
        x: i32,
        y: i32,
        #[serde(default = "default_button")]
        button: String,
    },
    MouseUp {
        x: i32,
        y: i32,
        #[serde(default = "default_button")]
        button: String,
    },
    Drag {
        from_x: i32,
        from_y: i32,
        to_x: i32,
        to_y: i32,
        #[serde(default = "default_drag_ms")]
        duration_ms: u64,
    },
    Scroll {
        x: i32,
        y: i32,
        delta: i32,
    },
    Type {
        text: String,
        #[serde(default)]
        enter: bool,
        #[serde(default)]
        target_app: Option<String>,
        #[serde(default)]
        target_process: Option<String>,
    },
    Paste {
        text: String,
        #[serde(default)]
        enter: bool,
        #[serde(default = "default_true")]
        restore_clipboard: bool,
        #[serde(default)]
        target_app: Option<String>,
        #[serde(default)]
        target_process: Option<String>,
    },
    Press {
        combo: String,
        #[serde(default)]
        target_app: Option<String>,
        #[serde(default)]
        target_process: Option<String>,
    },
    KeyDown {
        key: String,
        #[serde(default)]
        target_app: Option<String>,
        #[serde(default)]
        target_process: Option<String>,
    },
    KeyUp {
        key: String,
        #[serde(default)]
        target_app: Option<String>,
        #[serde(default)]
        target_process: Option<String>,
    },
    WaitMotion {
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    WaitSettle {
        #[serde(default = "default_quiet_ms")]
        quiet_ms: u64,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    WaitRegionChange {
        region: Rect,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    Sleep {
        ms: u64,
    },
    HudAnnotate {
        rect: Rect,
        label: String,
        #[serde(default = "default_hud_color")]
        color: String,
        #[serde(default = "default_hud_ttl")]
        ttl_ms: u64,
    },
    HudClear,
}

fn default_hover_ms() -> u64 {
    120
}
fn default_drag_ms() -> u64 {
    180
}
fn default_button() -> String {
    "left".to_string()
}
fn default_true() -> bool {
    true
}
fn default_hud_color() -> String {
    "#00E5FF".to_string()
}
fn default_hud_ttl() -> u64 {
    2500
}

fn default_false() -> bool {
    false
}
/// Request payload for `POST /act`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActBatchRequest {
    pub steps: Vec<ActionStep>,
    #[serde(default)]
    pub verify_change: bool,
    /// Honored ONLY for `Role::Admin` out-of-band callers; ignored/rejected for `Operator`.
    #[serde(default)]
    pub allow_destructive: bool,
    /// Single-use human-approved token bound to the exact SHA-256 fingerprint of `steps`.
    #[serde(default)]
    pub approval_token: Option<String>,
    #[serde(default = "default_false")]
    pub settle_after: bool,
    #[serde(default = "default_quiet_ms")]
    pub settle_quiet_ms: u64,
    #[serde(default)]
    pub return_observation: bool,
    /// Optional caller/provider idempotency key preventing duplicate execution on retries.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Optional batch-level exact executable name applied to all keyboard steps in this batch (H4).
    #[serde(default)]
    pub target_process: Option<String>,
    /// Optional batch-level narrowing window title check (titles are untrusted; never replaces `target_process`).
    #[serde(default)]
    pub target_app: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepResult {
    pub index: usize,
    pub op: String,
    pub ok: bool,
    pub duration_ms: f32,
    pub visual_changed: Option<bool>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActBatchResponse {
    pub ok: bool,
    pub executed_steps: usize,
    pub total_duration_ms: f32,
    pub paused_by_human: bool,
    pub blocked_reason: Option<String>,
    pub results: Vec<StepResult>,
    pub observation: Option<ObserveResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_tx_id: Option<String>,
    #[serde(default)]
    pub idempotent_replay: bool,
    #[serde(default)]
    pub action_executed: bool,
}

/// Request payload for `POST /clip` (H.264 MP4 micro-clip from ring buffer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipRequest {
    #[serde(default = "default_clip_seconds")]
    pub seconds: f32,
    #[serde(default)]
    pub out_path: Option<String>,
    #[serde(default = "default_clip_fps")]
    pub fps: u32,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

fn default_clip_seconds() -> f32 {
    2.0
}
fn default_clip_fps() -> u32 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipResponse {
    pub ok: bool,
    pub path: String,
    pub frames: usize,
    pub duration_seconds: f32,
    pub bytes: u64,
    pub encoder: String,
    pub encode_ms: f32,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub source_width: u32,
    #[serde(default)]
    pub source_height: u32,
    #[serde(default)]
    pub redacted_frames: usize,
}

/// HUD overlay annotation item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HudAnnotation {
    pub rect: Rect,
    pub label: String,
    pub color: String,
    pub ttl_ms: u64,
}

/// Safety & privacy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyState {
    pub paused_by_human: bool,
    pub manual_pause: bool,
    pub human_deadzone_px: i32,
    pub privacy_blocklist: Vec<String>,
    #[serde(default)]
    pub privacy_mode: String,
    #[serde(default)]
    pub privacy_allowlist: Vec<String>,
    pub last_takeover_reason: Option<String>,
    #[serde(default)]
    pub emergency_stop_active: bool,
    #[serde(default)]
    pub launch_allowlist: Vec<String>,
    #[serde(default)]
    pub hardware_hooks_active: bool,
    #[serde(default)]
    pub hardware_hooks_degraded: bool,
    #[serde(default)]
    pub hardware_hooks_error: Option<String>,
    #[serde(default)]
    pub workstation_locked: bool,
    #[serde(default)]
    pub workstation_lock_state: String,
    #[serde(default)]
    pub audit_degraded: bool,
    #[serde(default)]
    pub audit_write_errors: u64,
    #[serde(default)]
    pub security_posture: String,
    #[serde(default)]
    pub pending_approvals: usize,
    #[serde(default)]
    pub hook_heartbeat_age_ms: Option<u64>,
    #[serde(default)]
    pub require_physical_approval: bool,
    #[serde(default)]
    pub approval_pubkey_configured: bool,
    #[serde(default = "default_true")]
    pub ipc_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc_error: Option<String>,
    #[serde(default)]
    pub allow_untargeted_input: bool,
    #[serde(default)]
    pub allow_terminal_input: bool,
    #[serde(default)]
    pub physical_approval_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_hooks_last_probe_ok_ms: Option<u64>,
}

/// Overall daemon status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub ok: bool,
    pub version: String,
    pub pid: u32,
    pub port: u16,
    pub uptime_seconds: f64,
    pub capture_backend: String,
    pub screen_width: u32,
    pub screen_height: u32,
    pub ring_capacity: usize,
    pub ring_len: usize,
    #[serde(default)]
    pub ring_memory_mb: f32,
    pub target_fps: u32,
    pub actual_fps: f32,
    pub last_capture_ms: f32,
    pub last_diff_ms: f32,
    #[serde(default)]
    pub capture_healthy: bool,
    #[serde(default)]
    pub capture_errors: u64,
    #[serde(default)]
    pub token_expires_in_secs: u64,
    #[serde(default)]
    pub auth_role: String,
    #[serde(default)]
    pub capture_active: bool,
    #[serde(default)]
    pub capture_state: String,
    #[serde(default)]
    pub idle_stop_secs: u64,
    #[serde(default)]
    pub idle_seconds: f64,
    #[serde(default)]
    pub last_wake_ms: f32,
    #[serde(default)]
    pub wgc_border_hidden: bool,
    #[serde(default)]
    pub audit_events_count: usize,
    #[serde(default)]
    pub audit_degraded: bool,
    #[serde(default)]
    pub audit_write_errors: u64,
    #[serde(default)]
    pub strict_audit: bool,
    #[serde(default)]
    pub audit_wal_active: bool,
    #[serde(default)]
    pub unresolved_audit_transactions: Vec<crate::audit::UnresolvedAuditTx>,
    #[serde(default)]
    pub privacy_healthy: bool,
    #[serde(default)]
    pub privacy_errors: u64,
    #[serde(default)]
    pub privacy_suppressed_frames: u64,
    #[serde(default)]
    pub privacy_mask_age_ms: u64,
    #[serde(default)]
    pub privacy_last_error: Option<String>,
    #[serde(default)]
    pub capture_origin: (i32, i32),
    #[serde(default)]
    pub audit_signing_pubkey: Option<String>,
    #[serde(default)]
    pub session_persistence_degraded: bool,
    pub hud_enabled: bool,
    pub safety: SafetyState,
}

/// Visual trigger kind evaluated directly inside the 60 FPS GPU capture loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReflexTriggerKind {
    #[default]
    Motion,
    Settle,
    RegionChange,
    Popup,
    WindowAppear,
}

/// Condition that fires a local closed-loop visual reflex without an LLM round-trip.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflexTrigger {
    #[serde(default)]
    pub kind: ReflexTriggerKind,
    #[serde(default = "default_min_changed_ratio")]
    pub min_changed_ratio: f32,
    #[serde(default = "default_quiet_ms")]
    pub quiet_ms: u64,
    #[serde(default)]
    pub region: Option<Rect>,
    #[serde(default)]
    pub app: Option<String>,
    /// Optional exact case-insensitive process name filter for `window_appear` (safer than title substring).
    #[serde(default)]
    pub process_name: Option<String>,
}

fn default_one() -> u32 {
    1
}

/// Request payload for `POST /reflex` and `machdive_reflex`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflexRequest {
    pub trigger: ReflexTrigger,
    pub then_steps: Vec<ActionStep>,
    #[serde(default = "default_reflex_timeout_ms")]
    pub timeout_ms: u64,
    /// Accepted for backward deserialization only; `true` is unconditionally rejected for reflexes.
    #[serde(default)]
    pub allow_destructive: bool,
    /// Maximum trigger fires (enforced single-shot, capped at 1).
    #[serde(default = "default_one")]
    pub max_fires: u32,
    #[serde(default)]
    pub return_observation: bool,
    /// Optional caller/provider idempotency key preventing duplicate execution on retries.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Optional batch-level exact executable name applied to all keyboard steps in this batch (H4).
    #[serde(default)]
    pub target_process: Option<String>,
    /// Optional batch-level narrowing window title check (titles are untrusted; never replaces `target_process`).
    #[serde(default)]
    pub target_app: Option<String>,
}

fn default_reflex_timeout_ms() -> u64 {
    5000
}

/// Result of a closed-loop visual reflex execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflexResponse {
    pub ok: bool,
    pub triggered: bool,
    pub wait_ms: f32,
    pub reaction_ms: f32,
    pub total_ms: f32,
    pub event_seq: u64,
    pub trigger_kind: ReflexTriggerKind,
    pub batch: Option<ActBatchResponse>,
    pub observation: Option<ObserveResponse>,
}
