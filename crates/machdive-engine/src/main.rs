mod daemon;
mod platform;
mod video_clip;

use crate::daemon::{
    act_internal, build_status, dispatch_mcp_request, observe_internal, read_session_file,
    run_daemon, watch_internal, AppState,
};
use crate::platform::{
    create_a11y_backend, create_capture_backend, create_hud_backend, create_input_backend,
    init_platform, CaptureOutcome,
};
use crate::video_clip::{encode_ring_clip, ffmpeg_available};
use machdive_core::mcp::JsonRpcRequest;
use machdive_core::protocol::{
    ActBatchRequest, ActionStep, ImageFormat, ObserveMode, ObserveRequest, WatchEvent,
    WatchRequest,
};
use machdive_core::ring_buffer::VideoRingBuffer;
use machdive_core::safety::SafetyGuard;
use base64::Engine;
use serde_json::json;
use std::io::{BufRead, Write};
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
        "MachDive {} — Live-video desktop vision & ReflexBus engine

USAGE:
  machdive <COMMAND> [OPTIONS]

COMMANDS:
  daemon   Start persistent FoveaStream + ReflexBus HTTP/WS/MJPEG/MCP daemon
  mcp      Run stdio MCP JSON-RPC 2.0 server (embeds live capture engine)
  doctor   Verify GPU capture backend (DXGI/GDI), DPI, FFmpeg, and display
  bench    Run native Rust capture + 16x16 tile diff + foveal encode benchmark
  status   Query running daemon status
  observe  Capture live observation (foveal | filmstrip | full | annotated | telemetry_only)
  watch    Wait on live video stream for settle or motion
  clip     Encode H.264 MP4 micro-clip from RAM video ring buffer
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

fn cmd_doctor() -> Result<(), String> {
    let mut cap = create_capture_backend(0)?;
    let backend = cap.backend_name().to_string();
    let (w, h) = cap.dimensions();
    let t0 = Instant::now();
    let frame_ok = matches!(cap.capture_frame(200), Ok(CaptureOutcome::Frame { .. }));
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
            "daemon_session": session.map(|s| json!({ "pid": s.pid, "port": s.port }))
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
    let _ = cap.capture_frame(100);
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
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "ok": true,
            "backend": cap.backend_name(),
            "iterations": frames_target,
            "frames_captured": captured,
            "dxgi_unchanged_skips": unchanged,
            "total_ms": total_ms,
            "avg_capture_ms": avg_cap,
            "avg_tile_diff_ms": avg_diff,
            "foveal_encode_ms": foveal_ms,
            "foveal_payload_bytes": foveal_bytes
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
        .unwrap_or(30);
    let display: usize = get_arg(args, "--display")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let hud_on = get_arg(args, "--hud").unwrap_or("off") == "on";
    run_daemon(port, fps, display, hud_on).await
}

async fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let fps: u32 = get_arg(args, "--fps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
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

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_cap = shutdown.clone();
    let ring_cap = ring.clone();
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
                }
                Ok(CaptureOutcome::Unchanged) => {
                    ring_cap.mark_unchanged();
                }
                Err(_) => std::thread::sleep(Duration::from_millis(30)),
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

    shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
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
    }) = cap.capture_frame(200)
    {
        ring.push_frame(bgra, width, height, t0.elapsed().as_secs_f32() * 1000.0, backend);
    }
    Ok(AppState {
        started_at: Instant::now(),
        port: 0,
        token: String::new(),
        target_fps: 30,
        ring,
        input: Arc::new(create_input_backend()),
        a11y: Arc::new(create_a11y_backend()),
        hud: Arc::new(create_hud_backend(false)),
        safety: Arc::new(SafetyGuard::new()),
        shutdown: Arc::new(AtomicBool::new(false)),
        shutdown_notify: Arc::new(Notify::new()),
        backend_name,
    })
}

fn cmd_status_client() -> Result<(), String> {
    if let Some(s) = read_session_file() {
        println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
    } else {
        let st = make_oneshot_state()?;
        println!("{}", serde_json::to_string_pretty(&build_status(&st)).unwrap_or_default());
    }
    Ok(())
}

fn cmd_observe_client(args: &[String]) -> Result<(), String> {
    let mode = match get_arg(args, "--mode").unwrap_or("foveal") {
        "filmstrip" => ObserveMode::Filmstrip,
        "full" => ObserveMode::Full,
        "annotated" => ObserveMode::Annotated,
        "telemetry" | "telemetry_only" => ObserveMode::TelemetryOnly,
        _ => ObserveMode::Foveal,
    };
    let out_path = get_arg(args, "--out").map(|s| s.to_string());
    let scale: f32 = get_arg(args, "--scale").and_then(|s| s.parse().ok()).unwrap_or(0.55);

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
            "encode_ms": resp.encode_ms
        }))
        .unwrap_or_default()
    );
    Ok(())
}

async fn cmd_watch_client(args: &[String]) -> Result<(), String> {
    let st = make_oneshot_state()?;
    let ev = match get_arg(args, "--type").unwrap_or("settle") {
        "motion" => WatchEvent::Motion,
        _ => WatchEvent::Settle,
    };
    let timeout_ms: u64 = get_arg(args, "--timeout-ms").and_then(|s| s.parse().ok()).unwrap_or(1500);
    let quiet_ms: u64 = get_arg(args, "--quiet-ms").and_then(|s| s.parse().ok()).unwrap_or(80);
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

fn cmd_clip_client(args: &[String]) -> Result<(), String> {
    let st = make_oneshot_state()?;
    let frames = st.ring.window_seconds(2.0);
    let out_path = get_arg(args, "--out").map(|s| s.to_string());
    let resp = encode_ring_clip(&frames, 30, out_path)?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

async fn cmd_act_client(args: &[String]) -> Result<(), String> {
    let st = make_oneshot_state()?;
    let json_arg = get_arg(args, "--json").ok_or("Provide --json <file-or-json>")?;
    let raw = if json_arg == "-" {
        use std::io::Read;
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

    let resp = act_internal(&st, req).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
    Ok(())
}

fn cmd_windows_client() -> Result<(), String> {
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
    let a11y = create_a11y_backend();
    let app = get_arg(args, "--app");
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
    if let Some(s) = read_session_file() {
        let _ = std::fs::remove_file(crate::daemon::session_file_path());
        println!("{}", json!({ "ok": true, "removed_session_pid": s.pid }));
    } else {
        println!("{}", json!({ "ok": true, "message": "no active session file" }));
    }
    Ok(())
}
