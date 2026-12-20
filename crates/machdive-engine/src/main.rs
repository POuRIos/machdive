mod daemon;
mod platform;
mod video_clip;

use crate::daemon::{
    act_internal, build_status, dispatch_mcp_request, managed_clips_dir, observe_internal,
    read_session_file, reflex_internal, run_daemon, session_file_path, spawn_background_threads,
    watch_internal, AppState, CachedWindows, DaemonConfig, PreEncodedCache,
};
use crate::platform::{
    create_a11y_backend, create_capture_backend, create_hud_backend, create_input_backend,
    init_platform, CaptureOutcome,
};
use crate::video_clip::{encode_ring_clip, ffmpeg_available};
use base64::Engine;
use machdive_core::compositor::apply_privacy_masks;
use machdive_core::events::EventTimeline;
use machdive_core::mcp::JsonRpcRequest;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, ImageFormat, ObserveMode, ObserveRequest, ReflexRequest,
    WatchEvent, WatchRequest,
};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::SafetyGuard;
use machdive_core::security::{
    validate_clip_path, LaunchPolicy, Role, SessionTokenStore, TokenBucketLimiter,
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
        "doctor" => cmd_doctor(),
        "bench" => cmd_bench(rest),
        "daemon" => cmd_daemon(rest).await,
        "mcp" => cmd_mcp(rest).await,
        "status" => cmd_status_client(),
        "observe" => cmd_observe_client(rest),
        "watch" => cmd_watch_client(rest).await,
        "reflex" => cmd_reflex_client(rest).await,
        "events" => cmd_events_client(rest),
        "clip" => cmd_clip_client(rest),
        "act" => cmd_act_client(rest).await,
        "windows" => cmd_windows_client(),
        "elements" => cmd_elements_client(rest),
        "stop" => cmd_stop_client(),
        other => Err(format!("Unknown subcommand '{other}'. Run `machdive --help`.")),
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
                    --token-ttl-secs 28800 --ring-frames 60 --ring-max-mb 512
                    --launch-allowlist \"app1,app2\" --clip-retention-secs 3600
                    --allow-arbitrary-clip-paths
  mcp      Run stdio MCP JSON-RPC 2.0 server (10 tools, ingress-redacted live pipeline)
           Options: --fps 60 --role operator
  doctor   Verify GPU capture backend (WGC/DXGI/GDI), DPI, FFmpeg, and display
  bench    Run native Rust 60-frame capture + ingress redaction + 16x16 tile diff benchmark
  status   Query running daemon status
  observe  Capture live observation (foveal | delta_patch | filmstrip | full | annotated | telemetry_only)
  watch    Wait on live video stream for settle or motion
  reflex   Arm a closed-loop visual trigger -> immediate action inside daemon
  events   Read live optical event timeline
  clip     Encode fast H.264 MP4 micro-clip from RAM video ring buffer
  act      Execute ReflexBus JSON action batch from file or stdin
  windows  List displays and visible windows (blocklisted windows redacted)
  elements List interactive UIA elements
  stop     Shut down running daemon (uses admin token)",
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

/// Sends a fast localhost HTTP/1.1 request with TCP_NODELAY to the warm daemon if running.
fn send_daemon_http(method: &str, path: &str, body_json: Option<&str>, prefer_admin: bool) -> Option<Value> {
    let session = read_session_file()?;
    let tok = if prefer_admin && !session.tokens.admin.is_empty() {
        &session.tokens.admin
    } else if !session.tokens.operator.is_empty() {
        &session.tokens.operator
    } else {
        &session.token
    };
    let addr = format!("127.0.0.1:{}", session.port);
    let mut stream = TcpStream::connect(&addr).ok()?;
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
    stream.write_all(req.as_bytes()).ok()?;

    let mut resp = Vec::with_capacity(64 * 1024);
    stream.read_to_end(&mut resp).ok()?;
    let pos = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header_str = std::str::from_utf8(&resp[..pos]).ok()?;
    if !header_str.starts_with("HTTP/1.1 200") && !header_str.starts_with("HTTP/1.0 200") {
        return None;
    }
    serde_json::from_slice(&resp[pos + 4..]).ok()
}

fn cmd_doctor() -> Result<(), String> {
    let mut cap = create_capture_backend(0)?;
    let backend = cap.backend_name().to_string();
    let (w, h) = cap.dimensions();
    let t0 = Instant::now();
    let frame_ok = matches!(cap.capture_frame(250), Ok(CaptureOutcome::Frame { .. }));
    let cap_ms = t0.elapsed().as_secs_f32() * 1000.0;
    let a11y = create_a11y_backend();
    let displays = a11y.list_displays();
    let windows = a11y.list_windows();
    let session = read_session_file();

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "capture_backend": backend,
            "dimensions": [w, h],
            "test_frame_captured": frame_ok,
            "test_frame_ms": cap_ms,
            "ffmpeg_available": ffmpeg_available(),
            "displays": displays.len(),
            "visible_windows": windows.len(),
            "daemon_session": session.map(|s| json!({ "pid": s.pid, "port": s.port, "backend": s.backend, "expires_at": s.expires_at }))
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
                mut bgra,
                backend,
            } => {
                let c_ms = t0.elapsed().as_secs_f32() * 1000.0;
                let t_red = Instant::now();
                let masks = safety.privacy_masks_for_windows(&windows);
                let rc = masks.len();
                if !masks.is_empty() {
                    apply_privacy_masks(&mut bgra, width, height, &masks);
                }
                let redact_ms = t_red.elapsed().as_secs_f32() * 1000.0;
                let slot = ring.push_redacted_frame(bgra, width, height, c_ms, redact_ms, rc, backend);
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
    let avg = |v: &[f32]| if v.is_empty() { 0.0 } else { v.iter().sum::<f32>() / v.len() as f32 };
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

async fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let port: u16 = get_arg(args, "--port").and_then(|s| s.parse().ok()).unwrap_or(17420);
    let fps: u32 = get_arg(args, "--fps").and_then(|s| s.parse().ok()).unwrap_or(60);
    let display: usize = get_arg(args, "--display").and_then(|s| s.parse().ok()).unwrap_or(0);
    let hud_on = get_arg(args, "--hud").unwrap_or("off") == "on";
    let token_ttl_secs: u64 = get_arg(args, "--token-ttl-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(28_800);
    let ring_frames: usize = get_arg(args, "--ring-frames")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let ring_max_mb: usize = get_arg(args, "--ring-max-mb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(512);
    let launch_allowlist: Vec<String> = get_arg(args, "--launch-allowlist")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let clip_retention_secs: u64 = get_arg(args, "--clip-retention-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3_600);
    let allow_arbitrary_clip_paths = has_flag(args, "--allow-arbitrary-clip-paths");

    run_daemon(DaemonConfig {
        port,
        fps,
        display_index: display,
        hud_on,
        token_ttl_secs,
        ring_frames,
        ring_max_mb,
        launch_allowlist,
        clip_retention_secs,
        allow_arbitrary_clip_paths,
    })
    .await
}

fn make_embedded_state(
    ring: Arc<VideoRingBuffer>,
    backend_name: String,
    fps: u32,
) -> AppState {
    let clips_dir = managed_clips_dir();
    let _ = std::fs::create_dir_all(&clips_dir);
    AppState {
        started_at: Instant::now(),
        port: 0,
        tokens: Arc::new(SessionTokenStore::new(
            "embedded".into(),
            String::new(),
            String::new(),
            String::new(),
            3600,
        )),
        limiter: Arc::new(TokenBucketLimiter::new()),
        launch_policy: Arc::new(LaunchPolicy::new(Vec::new())),
        target_fps: fps,
        ring,
        input: Arc::new(create_input_backend()),
        a11y: Arc::new(create_a11y_backend()),
        hud: Arc::new(create_hud_backend(false)),
        safety: Arc::new(SafetyGuard::new()),
        events: Arc::new(EventTimeline::new(256)),
        window_cache: Arc::new(RwLock::new(CachedWindows::default())),
        frame_cache: Arc::new(RwLock::new(PreEncodedCache::default())),
        frame_notify: Arc::new(Notify::new()),
        stream_notify: Arc::new(Notify::new()),
        ws_stream_subscribers: Arc::new(AtomicUsize::new(0)),
        ws_delta_subscribers: Arc::new(AtomicUsize::new(0)),
        last_observe_ms: Arc::new(AtomicU64::new(0)),
        capture_healthy: Arc::new(AtomicBool::new(true)),
        capture_errors: Arc::new(AtomicU64::new(0)),
        act_mutex: Arc::new(AsyncMutex::new(())),
        clip_semaphore: Arc::new(Semaphore::new(2)),
        managed_clips_dir: clips_dir,
        allow_arbitrary_clip_paths: false,
        clip_retention_secs: 3600,
        shutdown: Arc::new(AtomicBool::new(false)),
        shutdown_notify: Arc::new(Notify::new()),
        backend_name,
        session_path: session_file_path(),
    }
}

async fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let fps: u32 = get_arg(args, "--fps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60)
        .clamp(5, 60);
    let role = get_arg(args, "--role")
        .and_then(Role::parse)
        .unwrap_or(Role::Operator);

    let ring = Arc::new(VideoRingBuffer::new_with_memory_budget(60, 512));
    let mut capturer = create_capture_backend(0)?;
    let backend_name = capturer.backend_name().to_string();

    let state = Arc::new(make_embedded_state(ring.clone(), backend_name, fps));

    // Prime window cache + first ingress-redacted frame before starting background threads.
    {
        let displays = state.a11y.list_displays();
        let windows = state.a11y.list_windows();
        let fg = state.a11y.foreground_hwnd_id();
        let mut wc = state.window_cache.write();
        wc.displays = displays;
        wc.windows = windows;
        wc.fg_hwnd = fg;
        wc.updated_at = Some(Instant::now());
    }
    if let Ok(CaptureOutcome::Frame {
        width,
        height,
        mut bgra,
        backend,
    }) = capturer.capture_frame(200)
    {
        let masks = state
            .safety
            .privacy_masks_for_windows(&state.window_cache.read().windows);
        let rc = masks.len();
        if !masks.is_empty() {
            apply_privacy_masks(&mut bgra, width, height, &masks);
        }
        ring.push_redacted_frame(bgra, width, height, 1.0, 0.0, rc, backend);
    }

    spawn_background_threads(state.clone(), capturer)?;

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
            let _ = writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap_or_default());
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
                let _ = writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap_or_default());
                let _ = stdout.flush();
                continue;
            }
        };
        let is_notification = req.id.is_none();
        let resp = dispatch_mcp_request(&state, req, role).await;
        if !is_notification {
            let _ = writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap_or_default());
            let _ = stdout.flush();
        }
    }

    state.shutdown.store(true, Ordering::Relaxed);
    state.input.release_all_held();
    Ok(())
}

fn make_oneshot_state() -> Result<AppState, String> {
    let ring = Arc::new(VideoRingBuffer::new_with_memory_budget(16, 128));
    let mut cap = create_capture_backend(0)?;
    let backend_name = cap.backend_name().to_string();
    let st = make_embedded_state(ring, backend_name, 60);
    let windows = st.a11y.list_windows();
    {
        let mut wc = st.window_cache.write();
        wc.displays = st.a11y.list_displays();
        wc.windows = windows.clone();
        wc.fg_hwnd = st.a11y.foreground_hwnd_id();
        wc.updated_at = Some(Instant::now());
    }
    let t0 = Instant::now();
    if let Ok(CaptureOutcome::Frame {
        width,
        height,
        mut bgra,
        backend,
    }) = cap.capture_frame(250)
    {
        let masks = st.safety.privacy_masks_for_windows(&windows);
        let rc = masks.len();
        if !masks.is_empty() {
            apply_privacy_masks(&mut bgra, width, height, &masks);
        }
        st.ring.push_redacted_frame(
            bgra,
            width,
            height,
            t0.elapsed().as_secs_f32() * 1000.0,
            0.0,
            rc,
            backend,
        );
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
    let scale: f32 = get_arg(args, "--scale").and_then(|s| s.parse().ok()).unwrap_or(0.55);

    if let Some(mut v) = send_daemon_http(
        "POST",
        "/observe",
        Some(&json!({ "mode": mode_str, "scale": scale }).to_string()),
        false,
    ) {
        if let (Some(path), Some(b64)) = (out_path, v.get("image_base64").and_then(|x| x.as_str())) {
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
    let timeout_ms: u64 = get_arg(args, "--timeout-ms").and_then(|s| s.parse().ok()).unwrap_or(1500);
    let quiet_ms: u64 = get_arg(args, "--quiet-ms").and_then(|s| s.parse().ok()).unwrap_or(80);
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
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

async fn cmd_reflex_client(args: &[String]) -> Result<(), String> {
    let json_arg = get_arg(args, "--json").ok_or("Provide --json <file-or-json>")?;
    let raw = if json_arg == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
        s
    } else if std::path::Path::new(json_arg).exists() {
        std::fs::read_to_string(json_arg).map_err(|e| e.to_string())?
    } else {
        json_arg.to_string()
    };
    if let Some(v) = send_daemon_http("POST", "/reflex", Some(&raw), false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let req: ReflexRequest = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let st = make_oneshot_state()?;
    let resp = reflex_internal(&st, req, Role::Operator).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

fn cmd_events_client(args: &[String]) -> Result<(), String> {
    let since_id: u64 = get_arg(args, "--since-id").and_then(|s| s.parse().ok()).unwrap_or(0);
    let path = format!("/events?since_id={since_id}");
    if let Some(v) = send_daemon_http("GET", &path, None, false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    println!("{}", json!({ "ok": true, "latest_id": 0, "events": [] }));
    Ok(())
}

fn cmd_clip_client(args: &[String]) -> Result<(), String> {
    let seconds: f32 = get_arg(args, "--seconds").and_then(|s| s.parse().ok()).unwrap_or(2.0);
    let out_path = get_arg(args, "--out").map(|s| s.to_string());
    let payload = json!({ "seconds": seconds, "fps": 30, "out_path": out_path });
    if let Some(v) = send_daemon_http("POST", "/clip", Some(&payload.to_string()), false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    let tmp = std::env::temp_dir();
    let target = validate_clip_path(out_path.as_deref(), &st.managed_clips_dir, Some(&tmp), false)?;
    let frames = st.ring.window_seconds(seconds);
    let resp = encode_ring_clip(&frames, 30, target)?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

async fn cmd_act_client(args: &[String]) -> Result<(), String> {
    let json_arg = get_arg(args, "--json").ok_or("Provide --json <file-or-json>")?;
    let raw = if json_arg == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
        s
    } else if std::path::Path::new(json_arg).exists() {
        std::fs::read_to_string(json_arg).map_err(|e| e.to_string())?
    } else {
        json_arg.to_string()
    };

    let req: ActBatchRequest = if raw.trim_start().starts_with('[') {
        let steps: Vec<ActionStep> = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        ActBatchRequest {
            steps,
            verify_change: false,
            allow_destructive: false,
            settle_after: false,
            settle_quiet_ms: 80,
            return_observation: false,
        }
    } else {
        serde_json::from_str(&raw).map_err(|e| e.to_string())?
    };

    if let Some(v) = send_daemon_http("POST", "/act", Some(&serde_json::to_string(&req).unwrap_or_default()), false) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    let resp = act_internal(&st, req, Role::Operator).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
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
        println!("{}", json!({ "ok": true, "redacted": true, "elements": [] }));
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
    if let Some(s) = read_session_file() {
        let _ = std::fs::remove_file(session_file_path());
        println!("{}", json!({ "ok": true, "removed_session_pid": s.pid }));
    } else {
        println!("{}", json!({ "ok": true, "message": "no active session file" }));
    }
    Ok(())
}
