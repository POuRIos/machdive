mod daemon;
mod platform;
mod video_clip;

use crate::daemon::actions::ActValidationError;
use crate::daemon::{
    act_internal, build_status, dispatch_mcp_request, managed_clips_dir, observe_internal,
    pipeline, read_session_file, reflex_internal, run_daemon, session_file_path,
    spawn_background_threads, watch_internal, AppState, CachedWindows, DaemonConfig,
    PreEncodedCache,
};
use crate::platform::{
    create_a11y_backend, create_capture_backend, create_capture_backend_with_options,
    create_hud_backend, create_input_backend, init_platform, CaptureOptions, CaptureOutcome,
};
use crate::video_clip::{encode_ring_clip, ffmpeg_available};
use base64::Engine;
use machdive_core::audit::AuditLog;
use machdive_core::events::EventTimeline;
use machdive_core::mcp::JsonRpcRequest;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, ImageFormat, ObserveMode, ObserveRequest, ReflexRequest,
    WatchEvent, WatchRequest,
};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::{PrivacyMode, SafetyGuard};
use machdive_core::security::{
    validate_clip_path, ApprovalStore, LaunchPolicy, Role, SessionTokenStore, TokenBucketLimiter,
};
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};

const MAX_STDIO_LINE_BYTES: usize = 65_536;

#[tokio::main]
async fn main() {
    init_platform();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let res = match cmd {
        "version" | "--version" | "-V" => {
            println!("machdive {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "doctor" => cmd_doctor(rest),
        "bench" => cmd_bench(rest),
        "daemon" => cmd_daemon(rest).await,
        "mcp" => cmd_mcp(rest).await,
        "status" => cmd_status_client(),
        "observe" => cmd_observe_client(rest),
        "watch" => cmd_watch_client(rest).await,
        "reflex" => cmd_reflex_client(rest).await,
        "events" => cmd_events_client(rest),
        "audit" => cmd_audit_client(rest),
        "approve" => cmd_approve_client(rest),
        "keygen" => cmd_keygen(rest),
        "sign-file" => cmd_sign_file(rest),
        "verify-sig" => cmd_verify_sig(rest),
        "verify-audit" => cmd_verify_audit(rest),
        "clip" => cmd_clip_client(rest),
        "act" => cmd_act_client(rest).await,
        "windows" => cmd_windows_client(),
        "elements" => cmd_elements_client(rest),
        "stop" => cmd_stop_client(),
        other => Err(format!(
            "Unknown subcommand '{other}'. Run `machdive --help`."
        )),
    };

    if let Err(e) = res {
        eprintln!("{}", json!({ "ok": false, "error": e }));
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "MachDive {} — Hardened HyperLive desktop vision & ReflexBus engine

USAGE:
  machdive <COMMAND> [OPTIONS]

COMMANDS:
  daemon   Start persistent WGC/DXGI FoveaStream + ReflexBus HTTP/WS/MJPEG/MCP daemon
           Options: --port 17420 --fps 60 --display 0 --hud off
                    --idle-stop-secs 0 --wgc-border hide|show
                    --token-ttl-secs 28800 --max-session-secs 604800
                    --ring-frames 60 --ring-max-mb 512
                    --privacy-mode blocklist|allowlist --privacy-allowlist \"app1,app2\"
                    --launch-allowlist \"C:\\full\\path.exe\" --audit-log <path> --strict-audit
                    --print-admin-token --clip-retention-secs 3600
                    --allow-arbitrary-clip-paths --allow-no-ipc
                    --allow-untargeted-input --allow-terminal-input
                    --approval-pubkey <hex-or-file> --require-physical-approval --no-physical-approval
                    --audit-signing-key <seed-key-file>
  mcp      Run stdio MCP JSON-RPC 2.0 server (12 tools, lazy capture + auto-idle stop)
           Options: --fps 60 --role operator --idle-stop-secs 20 --wgc-border hide|show
                    --privacy-mode blocklist|allowlist --privacy-allowlist \"app1,app2\"
                    --audit-log <path> --strict-audit
  doctor   Verify GPU capture backend, hardware hooks, desktop lock state, DPI, FFmpeg
           Options: --wgc-border hide|show
  bench    Run native Rust 60-frame capture + ingress redaction + 16x16 tile diff benchmark
  status   Query running daemon status
  observe  Capture live observation (foveal | delta_patch | filmstrip | full | annotated | telemetry_only)
  watch    Wait on live video stream for settle or motion
  reflex   Arm a single-shot closed-loop visual trigger -> safe action inside daemon
  events   Read live optical event timeline
  audit    Read structured security & control audit log
  approve  Decide a pending human approval request (requires MACHDIVE_ADMIN_TOKEN; optional --signing-key)
  keygen   Generate an Ed25519 signing keypair (optional --out <prefix>)
  sign-file    Sign a file's SHA-256 digest with an Ed25519 key (--key <path> [--out <sig>])
  verify-sig   Verify a file's Ed25519 signature (--sig <path-or-hex> --pubkey <hex-or-file>)
  verify-audit Verify SHA-256 hash chain and Ed25519 signatures on a strict WAL file
  clip     Encode fast H.264 MP4 micro-clip from RAM video ring buffer
  act      Execute ReflexBus JSON action batch from file or stdin
  windows  List displays and visible windows (blocked windows redacted)
  elements List interactive UIA elements
  stop     Shut down running daemon (requires MACHDIVE_ADMIN_TOKEN env var)",
        env!("CARGO_PKG_VERSION")
    );
}

fn get_arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Structured outcome distinguishing pre-send unreachable/identity failures from
/// post-send ambiguity so mutating CLI commands NEVER re-execute locally (H3 3c).
#[derive(Debug)]
enum DaemonHttpResult {
    Ok(Value),
    HttpError { status: u16, body: String },
    Unreachable,
    IdentityMismatch(String),
    AmbiguousAfterSend(String),
}

/// Sends a fast localhost HTTP/1.1 request with TCP_NODELAY to the warm daemon if running.
/// Admin operations strictly require the out-of-band `MACHDIVE_ADMIN_TOKEN` env var (never read from disk).
fn send_daemon_http_result(
    method: &str,
    path: &str,
    body_json: Option<&str>,
    prefer_admin: bool,
) -> DaemonHttpResult {
    let Some(session) = read_session_file() else {
        return DaemonHttpResult::Unreachable;
    };
    send_daemon_http_with_session(&session, method, path, body_json, prefer_admin)
}

fn send_daemon_http(
    method: &str,
    path: &str,
    body_json: Option<&str>,
    prefer_admin: bool,
) -> Option<Value> {
    match send_daemon_http_result(method, path, body_json, prefer_admin) {
        DaemonHttpResult::Ok(v) => Some(v),
        DaemonHttpResult::IdentityMismatch(msg) => {
            eprintln!("machdive: refusing daemon connection: {msg}");
            None
        }
        _ => None,
    }
}

/// H3 (3c): Reconciles an ambiguous mutating CLI call by querying `GET /tx/status` instead of
/// ever falling back to local execution.
fn reconcile_ambiguous_cli_tx(idem_key: &str, reason: &str) -> Result<Value, String> {
    let tx_path = format!("/tx/status?idempotency_key={idem_key}");
    if let DaemonHttpResult::Ok(st) = send_daemon_http_result("GET", &tx_path, None, false) {
        let tx = &st["transaction"];
        let state = tx["state"].as_str().unwrap_or("");
        if matches!(state, "committed" | "result_delivered") && tx["result"].is_object() {
            return Ok(tx["result"].clone());
        }
        return Err(format!(
            "outcome_unknown: {reason} (tx_id={} state={state}); refusing unsafe local fallback",
            tx["tx_id"].as_str().unwrap_or("none")
        ));
    }
    Err(format!(
        "outcome_unknown: {reason}; /tx/status unreachable, refusing unsafe local fallback"
    ))
}

fn parse_hide_wgc_border(args: &[String]) -> bool {
    !matches!(
        get_arg(args, "--wgc-border").map(|s| s.trim().to_ascii_lowercase()),
        Some(ref v) if v == "show" || v == "on" || v == "true"
    )
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
    let hide_wgc_border = parse_hide_wgc_border(args);
    let mut cap = create_capture_backend_with_options(CaptureOptions {
        display_index: 0,
        hide_wgc_border,
    })?;
    let backend = cap.backend_name().to_string();
    let border_hidden = cap.wgc_border_hidden();
    let (w, h) = cap.dimensions();
    let t0 = Instant::now();
    let frame_ok = matches!(cap.capture_frame(250), Ok(CaptureOutcome::Frame { .. }));
    let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
    let a11y = create_a11y_backend();
    let input = create_input_backend();
    let displays = a11y.list_displays();
    let windows = a11y.list_windows();
    let session = read_session_file();

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "capture_backend": backend,
            "wgc_border_hidden": border_hidden,
            "hardware_hooks_active": input.hardware_hooks_active(),
            "hardware_hooks_degraded": input.hardware_hooks_degraded(),
            "hardware_hooks_error": input.hardware_hooks_error(),
            "workstation_locked": input.is_desktop_locked(),
            "workstation_lock_state": input.desktop_lock_state_str(),
            "security_posture": if input.hardware_hooks_degraded() || input.desktop_lock_state_str() == "unknown" { "degraded" } else { "hardened" },
            "dimensions": [w, h],
            "capture_origin": cap.origin(),
            "test_frame_captured": frame_ok,
            "test_frame_ms": cap_ms,
            "ffmpeg_available": ffmpeg_available(),
            "displays": displays.len(),
            "visible_windows": windows.len(),
            "daemon_session": session.map(|s| json!({ "pid": s.pid, "port": s.port, "backend": s.backend, "privacy_mode": s.privacy_mode, "expires_at": s.expires_at }))
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let frames_target: usize = get_arg(args, "--frames")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60)
        .clamp(10, 300);

    let mut cap = create_capture_backend(0)?;
    let ring = VideoRingBuffer::new_with_memory_budget(60, 512);
    let pool = ring.pool();
    let safety = SafetyGuard::new();
    let a11y = create_a11y_backend();
    let windows = a11y.list_windows();

    let mut cap_times = Vec::with_capacity(frames_target);
    let mut diff_times = Vec::with_capacity(frames_target);
    let mut proc_times = Vec::with_capacity(frames_target);

    let _ = cap.capture_frame(200);
    let t_total = Instant::now();
    let mut captured = 0usize;
    let mut unchanged = 0usize;

    for _ in 0..frames_target {
        let (dw, dh) = cap.dimensions();
        let reuse = if dw > 0 && dh > 0 {
            Some(pool.acquire((dw as usize) * (dh as usize) * 4))
        } else {
            None
        };
        let t0 = Instant::now();
        match cap.capture_frame_into(16, reuse)? {
            CaptureOutcome::Frame {
                width,
                height,
                origin_x,
                origin_y,
                mut bgra,
                backend,
            } => {
                let c_ms = t0.elapsed().as_secs_f32() * 1000.0;
                let t_red = Instant::now();
                let masks = safety.privacy_masks_for_windows(&windows);
                let rc = masks.len();
                if !masks.is_empty() {
                    machdive_core::compositor::apply_privacy_masks_in_frame(
                        &mut bgra, width, height, origin_x, origin_y, &masks,
                    );
                }
                let redact_ms = t_red.elapsed().as_secs_f32() * 1000.0;
                let slot = ring.push_redacted_frame_at(
                    bgra, width, height, origin_x, origin_y, c_ms, redact_ms, rc, backend,
                );
                cap_times.push(c_ms);
                diff_times.push(slot.diff_ms);
                proc_times.push(slot.processing_ms);
                captured += 1;
            }
            CaptureOutcome::Unchanged => {
                unchanged += 1;
                cap_times.push(t0.elapsed().as_secs_f32() * 1000.0);
            }
        }
    }

    let total_ms = t_total.elapsed().as_secs_f32() * 1000.0;
    let avg = |v: &[f32]| {
        if v.is_empty() {
            0.0
        } else {
            v.iter().sum::<f32>() / v.len() as f32
        }
    };
    let mut foveal_bytes = 0usize;
    let mut foveal_ms = 0.0f32;
    let mut delta_bytes = 0usize;
    let mut delta_ms = 0.0f32;
    if let Some((slot, _)) = ring.latest() {
        let tf = Instant::now();
        let obs = machdive_core::compositor::render_observation(
            &slot,
            &[],
            ObserveMode::Foveal,
            0.55,
            78,
            ImageFormat::Jpeg,
            (960, 540),
            &[],
            true,
            &[],
        )?;
        foveal_ms = tf.elapsed().as_secs_f32() * 1000.0;
        foveal_bytes = obs.bytes.len();

        let td = Instant::now();
        let dp = machdive_core::compositor::render_observation(
            &slot,
            &[],
            ObserveMode::DeltaPatch,
            1.0,
            78,
            ImageFormat::Jpeg,
            (960, 540),
            &[],
            false,
            &[],
        )?;
        delta_ms = td.elapsed().as_secs_f32() * 1000.0;
        delta_bytes = dp.bytes.len();
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "backend": cap.backend_name(),
            "iterations": frames_target,
            "frames_captured": captured,
            "unchanged_skips": unchanged,
            "total_ms": total_ms,
            "avg_capture_ms": avg(&cap_times),
            "avg_tile_diff_ms": avg(&diff_times),
            "avg_processing_ms": avg(&proc_times),
            "ring_memory_mb": ring.memory_bytes() as f32 / (1024.0 * 1024.0),
            "foveal_encode_ms": foveal_ms,
            "foveal_payload_bytes": foveal_bytes,
            "delta_patch_encode_ms": delta_ms,
            "delta_patch_bytes": delta_bytes
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn parse_privacy_mode(args: &[String]) -> PrivacyMode {
    get_arg(args, "--privacy-mode")
        .and_then(PrivacyMode::parse)
        .unwrap_or(PrivacyMode::Blocklist)
}

fn parse_csv_arg(args: &[String], flag: &str) -> Vec<String> {
    get_arg(args, flag)
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

async fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let port: u16 = get_arg(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(17420);
    let fps: u32 = get_arg(args, "--fps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let display: usize = get_arg(args, "--display")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let hud_on = get_arg(args, "--hud").unwrap_or("off") == "on";
    let token_ttl_secs: u64 = get_arg(args, "--token-ttl-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(28_800);
    let max_session_secs: u64 = get_arg(args, "--max-session-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(7 * 86_400);
    let ring_frames: usize = get_arg(args, "--ring-frames")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let ring_max_mb: usize = get_arg(args, "--ring-max-mb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(512);
    let launch_allowlist = parse_csv_arg(args, "--launch-allowlist");
    let privacy_mode = parse_privacy_mode(args);
    let privacy_allowlist = parse_csv_arg(args, "--privacy-allowlist");
    let audit_log_path = get_arg(args, "--audit-log").map(std::path::PathBuf::from);
    let strict_audit = has_flag(args, "--strict-audit");
    if strict_audit && audit_log_path.is_none() {
        return Err("--strict-audit requires --audit-log <path>".to_string());
    }
    let print_admin_token = has_flag(args, "--print-admin-token");
    let clip_retention_secs: u64 = get_arg(args, "--clip-retention-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3_600);
    let allow_arbitrary_clip_paths = has_flag(args, "--allow-arbitrary-clip-paths");
    let idle_stop_secs: u64 = get_arg(args, "--idle-stop-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let hide_wgc_border = parse_hide_wgc_border(args);
    let approval_pubkey = get_arg(args, "--approval-pubkey")
        .map(ToOwned::to_owned)
        .or_else(|| {
            std::env::var("MACHDIVE_APPROVAL_PUBKEY")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let require_physical_approval = has_flag(args, "--require-physical-approval")
        || matches!(
            std::env::var("MACHDIVE_REQUIRE_PHYSICAL_APPROVAL").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        );
    let no_physical_approval = has_flag(args, "--no-physical-approval");
    let allow_no_ipc = has_flag(args, "--allow-no-ipc");
    let allow_untargeted_input = has_flag(args, "--allow-untargeted-input");
    let allow_terminal_input = has_flag(args, "--allow-terminal-input");
    let audit_signing_key_path = get_arg(args, "--audit-signing-key").map(std::path::PathBuf::from);
    let audit_prev_signing_key_path =
        get_arg(args, "--audit-prev-signing-key").map(std::path::PathBuf::from);
    let audit_ephemeral_key = has_flag(args, "--audit-ephemeral-key");

    run_daemon(DaemonConfig {
        port,
        fps,
        display_index: display,
        hud_on,
        token_ttl_secs,
        max_session_secs,
        ring_frames,
        ring_max_mb,
        launch_allowlist,
        privacy_mode,
        privacy_allowlist,
        audit_log_path,
        strict_audit,
        print_admin_token,
        clip_retention_secs,
        allow_arbitrary_clip_paths,
        idle_stop_secs,
        hide_wgc_border,
        approval_pubkey,
        require_physical_approval,
        no_physical_approval,
        audit_signing_key_path,
        audit_prev_signing_key_path,
        audit_ephemeral_key,
        allow_no_ipc,
        allow_untargeted_input,
        allow_terminal_input,
    })
    .await
}

#[allow(clippy::too_many_arguments)]
fn make_embedded_state(
    ring: Arc<VideoRingBuffer>,
    backend_name: String,
    fps: u32,
    capture_opts: CaptureOptions,
    idle_stop_secs: u64,
    initial_active: bool,
    initial_border_hidden: bool,
    privacy_mode: PrivacyMode,
    privacy_allowlist: Vec<String>,
    audit_log_path: Option<std::path::PathBuf>,
    strict_audit: bool,
) -> Result<AppState, String> {
    let clips_dir = managed_clips_dir();
    let _ = std::fs::create_dir_all(&clips_dir);
    let input = Arc::new(create_input_backend());
    let safety = Arc::new(SafetyGuard::new_with_config(
        Vec::new(),
        privacy_mode,
        privacy_allowlist,
    ));
    let audit = if strict_audit {
        let path = audit_log_path
            .clone()
            .ok_or_else(|| "--strict-audit requires --audit-log <path>".to_string())?;
        let cli_args: Vec<String> = std::env::args().collect();
        let audit_signing_key_path =
            get_arg(&cli_args, "--audit-signing-key").map(std::path::PathBuf::from);
        let audit_prev_signing_key_path =
            get_arg(&cli_args, "--audit-prev-signing-key").map(std::path::PathBuf::from);
        let audit_ephemeral_key = has_flag(&cli_args, "--audit-ephemeral-key");
        let key_cfg = match (audit_signing_key_path, audit_ephemeral_key) {
            (Some(kpath), _) => {
                let key = machdive_core::crypto::Ed25519Keypair::from_seed_file(&kpath)?;
                let previous_key = match audit_prev_signing_key_path {
                    Some(ppath) => Some(machdive_core::crypto::Ed25519Keypair::from_seed_file(
                        &ppath,
                    )?),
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
        Arc::new(AuditLog::new(512, audit_log_path))
    };
    let init_sink = audit.sink_status();
    safety.set_audit_sink_health(init_sink.degraded, init_sink.write_errors);
    let (voice_tx, _) = tokio::sync::broadcast::channel(64);
    safety.set_hardware_hooks_status(
        input.hardware_hooks_active(),
        input.hardware_hooks_degraded(),
        input.hardware_hooks_error(),
    );
    safety.set_workstation_lock_state(input.desktop_lock_state_str(), input.is_desktop_locked());
    Ok(AppState {
        started_at: Instant::now(),
        port: 0,
        tokens: Arc::new(SessionTokenStore::new(
            "embedded".into(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            3600,
            86_400,
        )),
        approvals: Arc::new(ApprovalStore::new()),
        idempotency: Arc::new(machdive_core::idempotency::IdempotencyStore::default()),
        idempotency_waiters: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        audit,
        strict_audit,
        strict_tx_mutex: Arc::new(AsyncMutex::new(())),
        session_transition_mutex: Arc::new(AsyncMutex::new(())),
        #[cfg(test)]
        rotate_post_commit_hook: Arc::new(RwLock::new(None)),
        conversation: Arc::new(machdive_core::voice::ConversationStore::new()),
        voice_tx,
        ws_voice_subscribers: Arc::new(AtomicUsize::new(0)),
        limiter: Arc::new(TokenBucketLimiter::new()),
        launch_policy: Arc::new(LaunchPolicy::new(Vec::new())),
        target_fps: fps,
        capture_opts,
        idle_stop_secs,
        ring,
        input,
        a11y: Arc::new(create_a11y_backend()),
        hud: Arc::new(create_hud_backend(false)),
        safety,
        events: Arc::new(EventTimeline::new(256)),
        window_cache: Arc::new(RwLock::new(CachedWindows::default())),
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
        last_observe_ms: Arc::new(AtomicU64::new(0)),
        capture_healthy: Arc::new(AtomicBool::new(true)),
        capture_errors: Arc::new(AtomicU64::new(0)),
        privacy_healthy: Arc::new(AtomicBool::new(true)),
        privacy_errors: Arc::new(AtomicU64::new(0)),
        privacy_suppressed_frames: Arc::new(AtomicU64::new(0)),
        privacy_last_error: Arc::new(RwLock::new(None)),
        privacy_mask_updated_ms: Arc::new(AtomicU64::new(crate::daemon::session::now_epoch_ms())),
        privacy_transition_lock: Arc::new(parking_lot::Mutex::new(())),
        privacy_publishing_paused: Arc::new(AtomicBool::new(false)),
        capture_active: Arc::new(AtomicBool::new(initial_active)),
        capture_wanted: Arc::new(AtomicBool::new(initial_active)),
        capture_state: Arc::new(RwLock::new(
            if initial_active { "active" } else { "idle" }.to_string(),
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
        allow_arbitrary_clip_paths: false,
        clip_retention_secs: 3600,
        shutdown: Arc::new(AtomicBool::new(false)),
        shutdown_notify: Arc::new(Notify::new()),
        backend_name,
        session_path: session_file_path(),
        session_fault_mode: Arc::new(RwLock::new(crate::daemon::session::SessionFaultMode::None)),
        session_persistence_degraded: Arc::new(AtomicBool::new(false)),
        ipc_path: RwLock::new(None),
    })
}

async fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let fps: u32 = get_arg(args, "--fps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60)
        .clamp(5, 60);
    let role = get_arg(args, "--role")
        .and_then(Role::parse)
        .unwrap_or(Role::Operator);
    let idle_stop_secs: u64 = get_arg(args, "--idle-stop-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    let hide_wgc_border = parse_hide_wgc_border(args);
    let privacy_mode = parse_privacy_mode(args);
    let privacy_allowlist = parse_csv_arg(args, "--privacy-allowlist");
    let audit_log_path = get_arg(args, "--audit-log").map(std::path::PathBuf::from);
    let strict_audit = has_flag(args, "--strict-audit");
    if strict_audit && audit_log_path.is_none() {
        return Err("--strict-audit requires --audit-log <path>".to_string());
    }
    let capture_opts = CaptureOptions {
        display_index: 0,
        hide_wgc_border,
    };

    let ring = Arc::new(VideoRingBuffer::new_with_memory_budget(60, 512));

    let (initial_capturer, backend_name, initial_border_hidden) = if idle_stop_secs == 0 {
        let cap = create_capture_backend_with_options(capture_opts)?;
        let bn = cap.backend_name().to_string();
        let bh = cap.wgc_border_hidden();
        (Some(cap), bn, bh)
    } else {
        (None, "idle (lazy)".to_string(), false)
    };

    let state = Arc::new(make_embedded_state(
        ring.clone(),
        backend_name,
        fps,
        capture_opts,
        idle_stop_secs,
        initial_capturer.is_some(),
        initial_border_hidden,
        privacy_mode,
        privacy_allowlist,
        audit_log_path,
        strict_audit,
    )?);

    let mut initial_capturer = initial_capturer;
    if let Err(err) = pipeline::refresh_window_cache_checked(&state) {
        pipeline::invalidate_frames_fail_closed(&state, err);
    } else if let Some(cap) = initial_capturer.as_mut() {
        pipeline::prime_first_frame(&state, cap);
    }

    spawn_background_threads(state.clone(), initial_capturer)?;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.len() > MAX_STDIO_LINE_BYTES {
            let err_resp = machdive_core::mcp::JsonRpcResponse::err(
                None,
                -32600,
                "Request line exceeds 64 KB limit",
            );
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&err_resp).unwrap_or_default()
            );
            let _ = stdout.flush();
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = machdive_core::mcp::JsonRpcResponse::err(
                    None,
                    -32700,
                    format!("Parse error: {e}"),
                );
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&err_resp).unwrap_or_default()
                );
                let _ = stdout.flush();
                continue;
            }
        };
        let is_notification = req.id.is_none();
        let resp = dispatch_mcp_request(&state, req, role).await;
        if !is_notification {
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&resp).unwrap_or_default()
            );
            let _ = stdout.flush();
        }
    }

    state.shutdown.store(true, Ordering::Relaxed);
    {
        let _lk = state.capture_wake.0.lock();
        state.capture_wake.1.notify_all();
    }
    state.input.release_all_held();
    Ok(())
}

fn make_oneshot_state() -> Result<AppState, String> {
    let ring = Arc::new(VideoRingBuffer::new_with_memory_budget(16, 128));
    let capture_opts = CaptureOptions::default();
    let mut cap = create_capture_backend_with_options(capture_opts)?;
    let backend_name = cap.backend_name().to_string();
    let border_hidden = cap.wgc_border_hidden();
    let st = make_embedded_state(
        ring,
        backend_name,
        60,
        capture_opts,
        0,
        true,
        border_hidden,
        PrivacyMode::Blocklist,
        Vec::new(),
        None,
        false,
    )?;
    if let Err(err) = pipeline::refresh_window_cache_checked(&st) {
        pipeline::invalidate_frames_fail_closed(&st, err);
    } else {
        pipeline::prime_first_frame(&st, &mut cap);
    }
    Ok(st)
}

fn cmd_status_client() -> Result<(), String> {
    if let Some(v) = send_daemon_http("GET", "/status", None, false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    println!(
        "{}",
        serde_json::to_string_pretty(&build_status(&st, Role::Operator)).unwrap_or_default()
    );
    Ok(())
}

fn cmd_observe_client(args: &[String]) -> Result<(), String> {
    let mode_str = get_arg(args, "--mode").unwrap_or("foveal");
    let out_path = get_arg(args, "--out").map(|s| s.to_string());
    let scale: f32 = get_arg(args, "--scale")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.55);

    if let Some(mut v) = send_daemon_http(
        "POST",
        "/observe",
        Some(&json!({ "mode": mode_str, "scale": scale }).to_string()),
        false,
    ) {
        if let (Some(path), Some(b64)) = (out_path, v.get("image_base64").and_then(|x| x.as_str()))
        {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| e.to_string())?;
            std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
        }
        if let Some(obj) = v.as_object_mut() {
            obj.remove("image_base64");
        }
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }

    let mode = match mode_str {
        "delta_patch" => ObserveMode::DeltaPatch,
        "filmstrip" => ObserveMode::Filmstrip,
        "full" => ObserveMode::Full,
        "annotated" => ObserveMode::Annotated,
        "telemetry" | "telemetry_only" => ObserveMode::TelemetryOnly,
        _ => ObserveMode::Foveal,
    };
    let st = make_oneshot_state()?;
    let resp = observe_internal(
        &st,
        ObserveRequest {
            mode,
            scale,
            ..Default::default()
        },
    )?;
    if let (Some(path), Some(b64)) = (out_path, &resp.image_base64) {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| e.to_string())?;
        std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": resp.ok,
            "mode": resp.mode,
            "screen": [resp.screen_width, resp.screen_height],
            "image": [resp.image_width, resp.image_height],
            "payload_bytes": resp.payload_bytes,
            "foveal_crop_rect": resp.foveal_crop_rect,
            "motion": resp.motion,
            "encode_ms": resp.encode_ms,
            "processing_ms": resp.processing_ms,
            "cache_hit": resp.cache_hit,
            "frame_age_ms": resp.frame_age_ms
        }))
        .unwrap_or_default()
    );
    Ok(())
}

async fn cmd_watch_client(args: &[String]) -> Result<(), String> {
    let ev_str = get_arg(args, "--type").unwrap_or("settle");
    let timeout_ms: u64 = get_arg(args, "--timeout-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500);
    let quiet_ms: u64 = get_arg(args, "--quiet-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(80);
    let payload = json!({ "event": ev_str, "timeout_ms": timeout_ms, "quiet_ms": quiet_ms });
    if let Some(v) = send_daemon_http("POST", "/watch", Some(&payload.to_string()), false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    let ev = match ev_str {
        "motion" => WatchEvent::Motion,
        _ => WatchEvent::Settle,
    };
    let resp = watch_internal(
        &st,
        WatchRequest {
            event: ev,
            timeout_ms,
            quiet_ms,
            min_changed_ratio: 0.002,
            region: None,
        },
    )
    .await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_default()
    );
    Ok(())
}

async fn cmd_reflex_client(args: &[String]) -> Result<(), String> {
    let json_arg = get_arg(args, "--json").ok_or("Provide --json <file-or-json>")?;
    let raw = if json_arg == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        s
    } else if std::path::Path::new(json_arg).exists() {
        std::fs::read_to_string(json_arg).map_err(|e| e.to_string())?
    } else {
        json_arg.to_string()
    };
    let mut req: ReflexRequest = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let idem_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    req.idempotency_key = Some(idem_key.clone());
    let body = serde_json::to_string(&req).unwrap_or_default();
    match send_daemon_http_result("POST", "/reflex", Some(&body), false) {
        DaemonHttpResult::Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return Ok(());
        }
        DaemonHttpResult::HttpError { status, body } => {
            return Err(format!("Daemon rejected /reflex (HTTP {status}): {body}"));
        }
        DaemonHttpResult::IdentityMismatch(e) => {
            return Err(e);
        }
        DaemonHttpResult::AmbiguousAfterSend(e) => {
            let v = reconcile_ambiguous_cli_tx(&idem_key, &e)?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return Ok(());
        }
        DaemonHttpResult::Unreachable => {}
    }
    let st = make_oneshot_state()?;
    let resp = reflex_internal(&st, req, Role::Operator).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_default()
    );
    Ok(())
}

fn cmd_events_client(args: &[String]) -> Result<(), String> {
    let since_id: u64 = get_arg(args, "--since-id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let path = format!("/events?since_id={since_id}");
    if let Some(v) = send_daemon_http("GET", &path, None, false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    println!("{}", json!({ "ok": true, "latest_id": 0, "events": [] }));
    Ok(())
}

fn cmd_audit_client(args: &[String]) -> Result<(), String> {
    let since_id: u64 = get_arg(args, "--since-id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let limit: usize = get_arg(args, "--limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50);
    let path = format!("/audit?since_id={since_id}&limit={limit}");
    if let Some(v) = send_daemon_http("GET", &path, None, false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    println!("{}", json!({ "ok": true, "latest_id": 0, "entries": [] }));
    Ok(())
}

fn cmd_approve_client(args: &[String]) -> Result<(), String> {
    if has_flag(args, "--list") {
        let v = send_daemon_http("GET", "/approval/pending", None, true).ok_or(
            "Failed to list pending approvals (ensure daemon is running and MACHDIVE_ADMIN_TOKEN is set)",
        )?;
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let req_id = args
        .first()
        .ok_or("Usage: machdive approve <request_id> [--deny] [--signing-key <path>] | --list")?;
    let approve = !has_flag(args, "--deny");
    let signing_key_path = get_arg(args, "--signing-key").map(std::path::PathBuf::from);
    let mut pending_steps_hash: Option<String> = None;

    // Display full structured preview and SHA-256 hash before applying the decision.
    if let Some(pending) = send_daemon_http("GET", "/approval/pending", None, true) {
        if let Some(item) = pending["pending"].as_array().and_then(|arr| {
            arr.iter()
                .find(|x| x["request_id"].as_str() == Some(req_id))
        }) {
            pending_steps_hash = item["steps_hash"].as_str().map(ToOwned::to_owned);
            eprintln!("=== APPROVAL PREVIEW ({req_id}) ===");
            if let Some(reason) = item["reason"].as_str() {
                if !reason.is_empty() {
                    eprintln!("Reason:  {reason}");
                }
            }
            eprintln!(
                "SHA-256: {}",
                item["steps_hash"].as_str().unwrap_or("<unknown>")
            );
            if let Some(steps) = item["steps_preview"].as_array() {
                for st in steps {
                    let flag = if st["sensitive"].as_bool().unwrap_or(false) {
                        " [SENSITIVE]"
                    } else {
                        ""
                    };
                    eprintln!(
                        "  #{}{} {}",
                        st["index"].as_u64().unwrap_or(0),
                        flag,
                        st["summary"].as_str().unwrap_or("")
                    );
                    if !st["details"].is_null() {
                        if let Some(full_text) = st["details"]["text"].as_str() {
                            let len = st["details"]["text_len"].as_u64().unwrap_or(0);
                            let sha = st["details"]["text_sha256"].as_str().unwrap_or("");
                            eprintln!("     text_len={len} text_sha256={sha}");
                            eprintln!("     text: {full_text}");
                        } else {
                            eprintln!("     details: {}", st["details"]);
                        }
                    }
                    if approve && st["details"]["truncated"].as_bool() == Some(true) {
                        return Err(
                            "Refusing to approve action batch with a truncated preview".to_string()
                        );
                    }
                }
            }
        }
    }

    let signature_hex = if approve {
        if let Some(ref kp_path) = signing_key_path {
            let sess = read_session_file().ok_or("No active session.json found for signing")?;
            let steps_hash = pending_steps_hash
                .ok_or("Could not fetch steps_hash for pending approval request")?;
            let kp = machdive_core::crypto::Ed25519Keypair::from_seed_file(kp_path)?;
            let msg = machdive_core::crypto::approval_signing_message(
                &sess.session_id,
                req_id,
                &steps_hash,
            );
            Some(kp.sign_hex(&msg))
        } else {
            None
        }
    } else {
        None
    };
    let mut payload = json!({
        "request_id": req_id,
        "approve": approve,
        "idempotency_key": uuid::Uuid::new_v4().to_string(),
    });
    if let Some(sig) = signature_hex {
        payload["signature_hex"] = json!(sig);
    }
    let body = payload.to_string();
    let v = send_daemon_http("POST", "/approval/decide", Some(&body), true).ok_or(
        "Failed to decide approval (ensure daemon is running and MACHDIVE_ADMIN_TOKEN is set)",
    )?;
    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let kp = machdive_core::crypto::Ed25519Keypair::generate();
    let pub_hex = kp.public_key_hex();
    if let Some(prefix) = get_arg(args, "--out") {
        let force = has_flag(args, "--force");
        let key_path = std::path::PathBuf::from(format!("{prefix}.key"));
        let pub_path = std::path::PathBuf::from(format!("{prefix}.pub"));
        if force {
            kp.write_seed_file_secure_force(&key_path)?;
        } else {
            kp.write_seed_file_secure(&key_path)?;
        }
        std::fs::write(&pub_path, format!("{pub_hex}\n"))
            .map_err(|e| format!("Failed to write public key {}: {e}", pub_path.display()))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "algorithm": "ed25519",
                "public_key_hex": pub_hex,
                "key_file": key_path.to_string_lossy(),
                "pubkey_file": pub_path.to_string_lossy(),
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "algorithm": "ed25519",
                "public_key_hex": pub_hex,
                "note": "Pass --out <prefix> to persist <prefix>.key (owner-only ACL) and <prefix>.pub",
            }))
            .unwrap_or_default()
        );
    }
    Ok(())
}

fn cmd_sign_file(args: &[String]) -> Result<(), String> {
    let target = args
        .first()
        .ok_or("Usage: machdive sign-file <path> --key <key_file> [--out <sig_path>]")?;
    let key_path = get_arg(args, "--key").ok_or("Missing required --key <key_file>")?;
    let kp = machdive_core::crypto::Ed25519Keypair::from_seed_file(std::path::Path::new(key_path))?;
    let sig_hex = machdive_core::crypto::sign_file_hex(&kp, std::path::Path::new(target))?;
    if let Some(out) = get_arg(args, "--out") {
        std::fs::write(out, format!("{sig_hex}\n"))
            .map_err(|e| format!("Failed to write signature file {out}: {e}"))?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "algorithm": "sha256+ed25519",
            "file": target,
            "public_key_hex": kp.public_key_hex(),
            "signature_hex": sig_hex,
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_verify_sig(args: &[String]) -> Result<(), String> {
    let target = args.first().ok_or(
        "Usage: machdive verify-sig <path> --sig <sig_file-or-hex> --pubkey <hex-or-file>",
    )?;
    let sig_spec = get_arg(args, "--sig").ok_or("Missing required --sig <sig_file-or-hex>")?;
    let pub_spec = get_arg(args, "--pubkey").ok_or("Missing required --pubkey <hex-or-file>")?;
    let sig_hex = if std::path::Path::new(sig_spec).is_file() {
        std::fs::read_to_string(sig_spec)
            .map_err(|e| format!("Failed to read signature file {sig_spec}: {e}"))?
    } else {
        sig_spec.to_string()
    };
    let verifier = machdive_core::crypto::Ed25519Verifier::from_hex_or_file(pub_spec)?;
    machdive_core::crypto::verify_file_hex(&verifier, std::path::Path::new(target), &sig_hex)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "verified": true,
            "algorithm": "sha256+ed25519",
            "file": target,
            "public_key_hex": verifier.public_key_hex(),
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_verify_audit(args: &[String]) -> Result<(), String> {
    let wal_path = args
        .first()
        .ok_or("Usage: machdive verify-audit <wal_path> [--pubkey <hex-or-file>]")?;
    let pub_spec = get_arg(args, "--pubkey");
    let count = AuditLog::verify_wal_chain(std::path::Path::new(wal_path), pub_spec)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "verified": true,
            "records_verified": count,
            "signature_checked": pub_spec.is_some(),
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_clip_client(args: &[String]) -> Result<(), String> {
    let seconds: f32 = get_arg(args, "--seconds")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2.0);
    let out_path = get_arg(args, "--out").map(|s| s.to_string());
    let idem_key = uuid::Uuid::new_v4().to_string();
    let payload = json!({
        "seconds": seconds,
        "fps": 30,
        "out_path": out_path,
        "idempotency_key": idem_key,
    });
    match send_daemon_http_result("POST", "/clip", Some(&payload.to_string()), false) {
        DaemonHttpResult::Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return Ok(());
        }
        DaemonHttpResult::HttpError { status, body } => {
            return Err(format!("Daemon rejected /clip (HTTP {status}): {body}"));
        }
        DaemonHttpResult::IdentityMismatch(e) => return Err(e),
        DaemonHttpResult::AmbiguousAfterSend(e) => {
            let v = reconcile_ambiguous_cli_tx(&idem_key, &e)?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return Ok(());
        }
        DaemonHttpResult::Unreachable => {}
    }
    let st = make_oneshot_state()?;
    let tmp = std::env::temp_dir();
    let target = validate_clip_path(
        out_path.as_deref(),
        &st.managed_clips_dir,
        Some(&tmp),
        false,
    )?;
    let cur_epoch = pipeline::privacy_stream_epoch(&st)
        .map_err(|r| format!("Clip suppressed: privacy check failed ({r})"))?;
    let frames = st.ring.window_seconds_for_epoch(seconds, cur_epoch);
    let resp = encode_ring_clip(&frames, 30, target)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_default()
    );
    Ok(())
}

async fn cmd_act_client(args: &[String]) -> Result<(), String> {
    let json_arg = get_arg(args, "--json").ok_or("Provide --json <file-or-json>")?;
    let raw = if json_arg == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        s
    } else if std::path::Path::new(json_arg).exists() {
        std::fs::read_to_string(json_arg).map_err(|e| e.to_string())?
    } else {
        json_arg.to_string()
    };

    let mut req: ActBatchRequest = if raw.trim_start().starts_with('[') {
        let steps: Vec<ActionStep> = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        ActBatchRequest {
            steps,
            verify_change: false,
            allow_destructive: false,
            approval_token: None,
            settle_after: false,
            settle_quiet_ms: 80,
            return_observation: false,
            idempotency_key: Some(uuid::Uuid::new_v4().to_string()),
            target_process: None,
            target_app: None,
        }
    } else {
        serde_json::from_str(&raw).map_err(|e| e.to_string())?
    };
    let idem_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    req.idempotency_key = Some(idem_key.clone());

    match send_daemon_http_result(
        "POST",
        "/act",
        Some(&serde_json::to_string(&req).unwrap_or_default()),
        false,
    ) {
        DaemonHttpResult::Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return Ok(());
        }
        DaemonHttpResult::HttpError { status, body } => {
            return Err(format!("Daemon rejected /act (HTTP {status}): {body}"));
        }
        DaemonHttpResult::IdentityMismatch(e) => return Err(e),
        DaemonHttpResult::AmbiguousAfterSend(e) => {
            let v = reconcile_ambiguous_cli_tx(&idem_key, &e)?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            return Ok(());
        }
        DaemonHttpResult::Unreachable => {}
    }
    let st = make_oneshot_state()?;
    let resp = act_internal(&st, req, Role::Operator)
        .await
        .map_err(ActValidationError::into_message)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).unwrap_or_default()
    );
    Ok(())
}

fn cmd_windows_client() -> Result<(), String> {
    if let Some(v) = send_daemon_http("GET", "/windows", None, false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let a11y = create_a11y_backend();
    let safety = SafetyGuard::new();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "displays": a11y.list_displays(),
            "windows": safety.redact_windows(&a11y.list_windows())
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_elements_client(args: &[String]) -> Result<(), String> {
    let app = get_arg(args, "--app");
    let path = match app {
        Some(a) => format!("/elements?app={a}"),
        None => "/elements".to_string(),
    };
    if let Some(v) = send_daemon_http("GET", &path, None, false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let a11y = create_a11y_backend();
    let safety = SafetyGuard::new();
    let wins = a11y.list_windows();
    if safety.should_block_elements(&wins, app) {
        println!(
            "{}",
            json!({ "ok": true, "redacted": true, "elements": [] })
        );
        return Ok(());
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "redacted": false,
            "elements": a11y.list_elements(app, 60)
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_stop_client() -> Result<(), String> {
    if let Some(v) = send_daemon_http("POST", "/stop", Some("{}"), true) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    if std::env::var("MACHDIVE_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .is_none()
    {
        return Err(
            "MACHDIVE_ADMIN_TOKEN env var is required to stop a running daemon (admin token is never stored in session.json)"
                .to_string(),
        );
    }
    if let Some(s) = read_session_file() {
        let _ = std::fs::remove_file(session_file_path());
        println!("{}", json!({ "ok": true, "removed_session_pid": s.pid }));
    } else {
        println!(
            "{}",
            json!({ "ok": true, "message": "no active session file" })
        );
    }
    Ok(())
}

fn send_daemon_http_with_session(
    session: &crate::daemon::session::SessionInfo,
    method: &str,
    path: &str,
    body_json: Option<&str>,
    prefer_admin: bool,
) -> DaemonHttpResult {
    let env_admin = std::env::var("MACHDIVE_ADMIN_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let tok: String = if prefer_admin {
        let Some(adm) = env_admin else {
            return DaemonHttpResult::IdentityMismatch(
                "MACHDIVE_ADMIN_TOKEN env var is required for admin CLI commands".to_string(),
            );
        };
        adm
    } else if !session.tokens.operator.is_empty() {
        session.tokens.operator.clone()
    } else {
        session.token.clone()
    };
    let addr = format!("127.0.0.1:{}", session.port);
    // H1: Verify unauthenticated /session/whoami matches session.json BEFORE sending bearer tokens.
    if session.session_id.is_empty() || session.daemon_pid == 0 {
        return DaemonHttpResult::IdentityMismatch(
            "tcp_server_identity_mismatch: session.json missing session_id or daemon_pid"
                .to_string(),
        );
    }
    {
        let mut probe = match TcpStream::connect(&addr) {
            Ok(s) => s,
            Err(_) => return DaemonHttpResult::Unreachable,
        };
        let _ = probe.set_nodelay(true);
        let _ = probe.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = probe.set_write_timeout(Some(Duration::from_secs(3)));
        let whoami_req = format!(
            "GET /session/whoami HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            session.port
        );
        if let Err(e) = probe.write_all(whoami_req.as_bytes()) {
            return DaemonHttpResult::IdentityMismatch(format!(
                "tcp_server_identity_mismatch: whoami write failed: {e}"
            ));
        }
        let mut whoami_resp = Vec::with_capacity(2048);
        if let Err(e) = probe.read_to_end(&mut whoami_resp) {
            return DaemonHttpResult::IdentityMismatch(format!(
                "tcp_server_identity_mismatch: whoami read failed: {e}"
            ));
        }
        let Some(wpos) = whoami_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return DaemonHttpResult::IdentityMismatch(
                "tcp_server_identity_mismatch: malformed whoami HTTP response".to_string(),
            );
        };
        let Ok(wjson) = serde_json::from_slice::<Value>(&whoami_resp[wpos + 4..]) else {
            return DaemonHttpResult::IdentityMismatch(
                "tcp_server_identity_mismatch: invalid whoami JSON".to_string(),
            );
        };
        let got_sid = wjson
            .get("session_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let got_pid = wjson
            .get("daemon_pid")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let got_start = wjson
            .get("daemon_start_time")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if got_sid != session.session_id {
            return DaemonHttpResult::IdentityMismatch(
                "tcp_server_identity_mismatch: whoami session_id does not match session.json"
                    .to_string(),
            );
        }
        if got_pid != session.daemon_pid {
            return DaemonHttpResult::IdentityMismatch(format!(
                "tcp_server_identity_mismatch: whoami daemon_pid {got_pid} != expected {}",
                session.daemon_pid
            ));
        }
        if session.daemon_start_time > 0 && got_start != session.daemon_start_time {
            return DaemonHttpResult::IdentityMismatch(format!(
                "tcp_server_identity_mismatch: whoami daemon_start_time {got_start} != expected {}",
                session.daemon_start_time
            ));
        }
        if session.daemon_start_time > 0 {
            if let Some(live_start) =
                crate::daemon::session::query_process_start_time(session.daemon_pid)
            {
                if live_start != session.daemon_start_time {
                    return DaemonHttpResult::IdentityMismatch(format!(
                        "tcp_server_identity_mismatch: live OS start_time {live_start} != session.json daemon_start_time {}",
                        session.daemon_start_time
                    ));
                }
            } else {
                return DaemonHttpResult::IdentityMismatch(
                    "tcp_server_identity_mismatch: unable to verify live daemon process start time"
                        .to_string(),
                );
            }
        }
    }
    let mut stream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(_) => return DaemonHttpResult::Unreachable,
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let body = body_json.unwrap_or("");
    let req = if body_json.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            session.port,
            body.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n",
            session.port
        )
    };
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return DaemonHttpResult::AmbiguousAfterSend(format!("request write error: {e}"));
    }

    let mut resp = Vec::with_capacity(64 * 1024);
    if let Err(e) = stream.read_to_end(&mut resp) {
        return DaemonHttpResult::AmbiguousAfterSend(format!("response read error: {e}"));
    }
    let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return DaemonHttpResult::AmbiguousAfterSend("truncated HTTP response".to_string());
    };
    let Ok(header_str) = std::str::from_utf8(&resp[..pos]) else {
        return DaemonHttpResult::AmbiguousAfterSend("non-UTF8 HTTP response headers".to_string());
    };
    let first_line = header_str.lines().next().unwrap_or("");
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    let body_bytes = &resp[pos + 4..];
    if status >= 400 {
        return DaemonHttpResult::HttpError {
            status,
            body: String::from_utf8_lossy(body_bytes).to_string(),
        };
    }
    match serde_json::from_slice(body_bytes) {
        Ok(val) => DaemonHttpResult::Ok(val),
        Err(e) => DaemonHttpResult::AmbiguousAfterSend(format!("invalid JSON response: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn h3_3c_cli_http_returns_http_error_and_ambiguous_never_unreachable_after_send() {
        // Test 1: HTTP 503 on /act returns HttpError (not Unreachable)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            // Connection 1: /session/whoami
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = r#"{"session_id":"sid-h3","daemon_pid":4242}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
            // Connection 2: /act -> 503
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let body = r#"{"ok":false,"error":"busy"}"#;
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        let session = crate::daemon::session::SessionInfo {
            pid: 4242,
            daemon_pid: 4242,
            port,
            session_id: "sid-h3".into(),
            token: "tok-op".into(),
            ..Default::default()
        };
        let res = send_daemon_http_with_session(&session, "POST", "/act", Some("{}"), false);
        handle.join().unwrap();
        assert!(
            matches!(res, DaemonHttpResult::HttpError { status: 503, .. }),
            "expected HttpError(503), got {res:?}"
        );

        // Test 2: connection drop after sending /act returns AmbiguousAfterSend (not Unreachable)
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let handle2 = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener2.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = r#"{"session_id":"sid-h3","daemon_pid":4242}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
            if let Ok((mut s, _)) = listener2.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                // Drop connection without sending HTTP response
            }
        });
        let session2 = crate::daemon::session::SessionInfo {
            pid: 4242,
            daemon_pid: 4242,
            port: port2,
            session_id: "sid-h3".into(),
            token: "tok-op".into(),
            ..Default::default()
        };
        let res2 = send_daemon_http_with_session(&session2, "POST", "/act", Some("{}"), false);
        handle2.join().unwrap();
        assert!(
            matches!(res2, DaemonHttpResult::AmbiguousAfterSend(_)),
            "expected AmbiguousAfterSend, got {res2:?}"
        );
    }

    #[test]
    fn h1_cli_refuses_to_send_bearer_token_on_whoami_mismatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let auth_requests = Arc::new(AtomicUsize::new(0));
        let auth_clone = auth_requests.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _ = listener.set_nonblocking(false);
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let txt = String::from_utf8_lossy(&buf[..n]);
            if txt.to_ascii_lowercase().contains("authorization:") {
                auth_clone.fetch_add(1, Ordering::SeqCst);
            }
            let body = r#"{"session_id":"wrong-sid","daemon_pid":9999,"daemon_start_time":123}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        });

        let my_start = crate::daemon::session::current_process_start_time();
        let session = crate::daemon::session::SessionInfo {
            pid: std::process::id(),
            daemon_pid: std::process::id(),
            daemon_start_time: my_start,
            port,
            session_id: "expected-sid".into(),
            token: "secret-bearer-token".into(),
            ..Default::default()
        };
        let res = send_daemon_http_with_session(&session, "GET", "/status", None, false);
        handle.join().unwrap();
        assert!(
            matches!(res, DaemonHttpResult::IdentityMismatch(_)),
            "expected IdentityMismatch, got {res:?}"
        );
        assert_eq!(auth_requests.load(Ordering::SeqCst), 0);

        // Also reject rewritten session.json with wrong daemon_start_time even when whoami matches.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let auth2 = Arc::new(AtomicUsize::new(0));
        let auth2_clone = auth2.clone();
        let handle2 = std::thread::spawn(move || {
            let (mut s, _) = listener2.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let txt = String::from_utf8_lossy(&buf[..n]);
            if txt.to_ascii_lowercase().contains("authorization:") {
                auth2_clone.fetch_add(1, Ordering::SeqCst);
            }
            let body = format!(
                r#"{{"session_id":"expected-sid","daemon_pid":{},"daemon_start_time":1}}"#,
                std::process::id()
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        });
        let session2 = crate::daemon::session::SessionInfo {
            pid: std::process::id(),
            daemon_pid: std::process::id(),
            daemon_start_time: 1,
            port: port2,
            session_id: "expected-sid".into(),
            token: "secret-bearer-token".into(),
            ..Default::default()
        };
        let res2 = send_daemon_http_with_session(&session2, "GET", "/status", None, false);
        handle2.join().unwrap();
        if my_start > 1 {
            assert!(
                matches!(res2, DaemonHttpResult::IdentityMismatch(_)),
                "expected IdentityMismatch for spoofed start_time, got {res2:?}"
            );
            assert_eq!(auth2.load(Ordering::SeqCst), 0);
        }
    }
}
