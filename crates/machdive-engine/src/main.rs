mod daemon;
mod platform;
mod video_clip;

use crate::daemon::{
    act_internal, build_status, dispatch_mcp_request, observe_internal, read_session_file,
    reflex_internal, run_daemon, session_file_path, watch_internal, AppState, CachedWindows,
    PreEncodedCache,
};
use crate::platform::{
    create_a11y_backend, create_capture_backend, create_hud_backend, create_input_backend,
    init_platform, CaptureOutcome,
};
use crate::video_clip::{encode_ring_clip, ffmpeg_available};
use base64::Engine;
use machdive_core::events::EventTimeline;
use machdive_core::mcp::JsonRpcRequest;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, ImageFormat, ObserveMode, ObserveRequest, ReflexRequest,
    WatchEvent, WatchRequest,
};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::SafetyGuard;
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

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
        "MachDive {} — HyperLive 60 FPS desktop vision & ReflexBus engine

USAGE:
  machdive <COMMAND> [OPTIONS]

COMMANDS:
  daemon   Start persistent WGC/DXGI FoveaStream + ReflexBus HTTP/WS/MJPEG/MCP daemon
  mcp      Run stdio MCP JSON-RPC 2.0 server (10 tools, embeds live capture engine)
  doctor   Verify GPU capture backend (WGC/DXGI/GDI), DPI, FFmpeg, and display
  bench    Run native Rust 60-frame capture + 16x16 tile diff + foveal/delta benchmark
  status   Query running daemon status
  observe  Capture live observation (foveal | delta_patch | filmstrip | full | annotated | telemetry_only)
  watch    Wait on live video stream for settle or motion
  reflex   Arm a closed-loop visual trigger -> immediate action inside daemon
  events   Read live optical event timeline
  clip     Encode fast H.264 MP4 micro-clip from RAM video ring buffer
  act      Execute ReflexBus JSON action batch from file or stdin
  windows  List displays and visible windows
  elements List interactive UIA elements
  stop     Shut down running daemon",
        env!("CARGO_PKG_VERSION")
    );
}

fn get_arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

/// Sends a fast localhost HTTP/1.1 request with TCP_NODELAY to the warm daemon if running.
fn send_daemon_http(method: &str, path: &str, body_json: Option<&str>) -> Option<Value> {
    let session = read_session_file()?;
    let addr = format!("127.0.0.1:{}", session.port);
    let mut stream = TcpStream::connect(&addr).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let body = body_json.unwrap_or("");
    let req = if body_json.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            session.port, session.token, body.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            session.port, session.token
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
            "daemon_session": session.map(|s| json!({ "pid": s.pid, "port": s.port, "backend": s.backend }))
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
    let ring = VideoRingBuffer::new(180);
    let mut cap_times = Vec::with_capacity(frames_target);
    let mut diff_times = Vec::with_capacity(frames_target);

    // Warmup
    let _ = cap.capture_frame(200);
    let t_total = Instant::now();
    let mut captured = 0usize;
    let mut unchanged = 0usize;

    for _ in 0..frames_target {
        let t0 = Instant::now();
        match cap.capture_frame(16)? {
            CaptureOutcome::Frame {
                width,
                height,
                bgra,
                backend,
            } => {
                let c_ms = t0.elapsed().as_secs_f32() * 1000.0;
                let slot = ring.push_frame(bgra, width, height, c_ms, backend);
                cap_times.push(c_ms);
                diff_times.push(slot.diff_ms);
                captured += 1;
            }
            CaptureOutcome::Unchanged => {
                unchanged += 1;
                cap_times.push(t0.elapsed().as_secs_f32() * 1000.0);
            }
        }
    }

    let total_ms = t_total.elapsed().as_secs_f32() * 1000.0;
    let avg_cap = if cap_times.is_empty() {
        0.0
    } else {
        cap_times.iter().sum::<f32>() / cap_times.len() as f32
    };
    let avg_diff = if diff_times.is_empty() {
        0.0
    } else {
        diff_times.iter().sum::<f32>() / diff_times.len() as f32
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
            "avg_capture_ms": avg_cap,
            "avg_tile_diff_ms": avg_diff,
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
    run_daemon(port, fps, display, hud_on).await
}

async fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let fps: u32 = get_arg(args, "--fps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let ring = Arc::new(VideoRingBuffer::new(180));
    let mut capturer = create_capture_backend(0)?;
    let backend_name = capturer.backend_name().to_string();

    if let Ok(CaptureOutcome::Frame {
        width,
        height,
        bgra,
        backend,
    }) = capturer.capture_frame(200)
    {
        ring.push_frame(bgra, width, height, 1.0, backend);
    }

    let events = Arc::new(EventTimeline::new(256));
    let window_cache = Arc::new(RwLock::new(CachedWindows::default()));
    let frame_cache = Arc::new(RwLock::new(PreEncodedCache::default()));
    let frame_notify = Arc::new(Notify::new());
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_cap = shutdown.clone();
    let ring_cap = ring.clone();
    let notify_cap = frame_notify.clone();
    let interval = Duration::from_micros((1_000_000 / fps.clamp(5, 60)) as u64);

    std::thread::spawn(move || {
        while !shutdown_cap.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            match capturer.capture_frame(16) {
                Ok(CaptureOutcome::Frame {
                    width,
                    height,
                    bgra,
                    backend,
                }) => {
                    ring_cap.push_frame(bgra, width, height, t0.elapsed().as_secs_f32() * 1000.0, backend);
                    notify_cap.notify_waiters();
                }
                Ok(CaptureOutcome::Unchanged) => {
                    ring_cap.mark_unchanged();
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
            let e = t0.elapsed();
            if e < interval {
                std::thread::sleep(interval - e);
            }
        }
    });

    let state = Arc::new(AppState {
        started_at: Instant::now(),
        port: 0,
        token: String::new(),
        target_fps: fps,
        ring,
        input: Arc::new(create_input_backend()),
        a11y: Arc::new(create_a11y_backend()),
        hud: Arc::new(create_hud_backend(false)),
        safety: Arc::new(SafetyGuard::new()),
        events,
        window_cache,
        frame_cache,
        frame_notify,
        shutdown: shutdown.clone(),
        shutdown_notify: Arc::new(Notify::new()),
        backend_name,
    });

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = machdive_core::mcp::JsonRpcResponse::err(None, -32700, format!("Parse error: {e}"));
                let _ = writeln!(stdout, "{}", serde_json::to_string(&err_resp).unwrap_or_default());
                let _ = stdout.flush();
                continue;
            }
        };
        let is_notification = req.id.is_none();
        let resp = dispatch_mcp_request(&state, req).await;
        if !is_notification {
            let _ = writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap_or_default());
            let _ = stdout.flush();
        }
    }

    shutdown.store(true, Ordering::Relaxed);
    state.input.release_all_held();
    Ok(())
}

fn make_oneshot_state() -> Result<AppState, String> {
    let ring = Arc::new(VideoRingBuffer::new(16));
    let mut cap = create_capture_backend(0)?;
    let backend_name = cap.backend_name().to_string();
    let t0 = Instant::now();
    if let Ok(CaptureOutcome::Frame {
        width,
        height,
        bgra,
        backend,
    }) = cap.capture_frame(250)
    {
        ring.push_frame(bgra, width, height, t0.elapsed().as_secs_f32() * 1000.0, backend);
    }
    Ok(AppState {
        started_at: Instant::now(),
        port: 0,
        token: String::new(),
        target_fps: 60,
        ring,
        input: Arc::new(create_input_backend()),
        a11y: Arc::new(create_a11y_backend()),
        hud: Arc::new(create_hud_backend(false)),
        safety: Arc::new(SafetyGuard::new()),
        events: Arc::new(EventTimeline::new(64)),
        window_cache: Arc::new(RwLock::new(CachedWindows::default())),
        frame_cache: Arc::new(RwLock::new(PreEncodedCache::default())),
        frame_notify: Arc::new(Notify::new()),
        shutdown: Arc::new(AtomicBool::new(false)),
        shutdown_notify: Arc::new(Notify::new()),
        backend_name,
    })
}

fn cmd_status_client() -> Result<(), String> {
    if let Some(v) = send_daemon_http("GET", "/status", None) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    println!("{}", serde_json::to_string_pretty(&build_status(&st)).unwrap_or_default());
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
            "cache_hit": resp.cache_hit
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
    if let Some(v) = send_daemon_http("POST", "/watch", Some(&payload.to_string())) {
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
    if let Some(v) = send_daemon_http("POST", "/reflex", Some(&raw)) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let req: ReflexRequest = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let st = make_oneshot_state()?;
    let resp = reflex_internal(&st, req).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

fn cmd_events_client(args: &[String]) -> Result<(), String> {
    let since_id: u64 = get_arg(args, "--since-id").and_then(|s| s.parse().ok()).unwrap_or(0);
    let path = format!("/events?since_id={since_id}");
    if let Some(v) = send_daemon_http("GET", &path, None) {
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
    if let Some(v) = send_daemon_http("POST", "/clip", Some(&payload.to_string())) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    let frames = st.ring.window_seconds(seconds);
    let resp = encode_ring_clip(&frames, 30, out_path)?;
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

    if let Some(v) = send_daemon_http("POST", "/act", Some(&serde_json::to_string(&req).unwrap_or_default())) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let st = make_oneshot_state()?;
    let resp = act_internal(&st, req).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

fn cmd_windows_client() -> Result<(), String> {
    if let Some(v) = send_daemon_http("GET", "/windows", None) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let a11y = create_a11y_backend();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "displays": a11y.list_displays(),
            "windows": a11y.list_windows()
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
    if let Some(v) = send_daemon_http("GET", &path, None) {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return Ok(());
    }
    let a11y = create_a11y_backend();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "elements": a11y.list_elements(app, 60)
        }))
        .unwrap_or_default()
    );
    Ok(())
}

fn cmd_stop_client() -> Result<(), String> {
    if let Some(v) = send_daemon_http("POST", "/stop", Some("{}")) {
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
