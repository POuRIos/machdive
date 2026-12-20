use machdive_core::compositor::downscale_bgra_half;
use machdive_core::protocol::ClipResponse;
use machdive_core::ring_buffer::FrameSlot;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

/// Checks whether `ffmpeg` is available on PATH.
pub fn ffmpeg_available() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Encodes a live H.264 MP4 micro-clip straight from RAM ring-buffer frames via FFmpeg stdin pipe
/// with zero intermediate PNG files written to disk.
pub fn encode_ring_clip(
    frames: &[FrameSlot],
    fps: u32,
    out_path: Option<String>,
) -> Result<ClipResponse, String> {
    if frames.is_empty() {
        return Err("Video ring buffer has no frames yet".to_string());
    }
    let t0 = Instant::now();
    let src_w = frames[0].width;
    let src_h = frames[0].height;
    let should_half = src_w > 1280;
    let (width, height) = if should_half {
        ((src_w / 2).max(2) & !1, (src_h / 2).max(2) & !1)
    } else {
        (src_w, src_h)
    };
    let fps = fps.clamp(5, 60);

    let target_path: PathBuf = match out_path {
        Some(p) => PathBuf::from(p),
        None => std::env::temp_dir().join(format!(
            "machdive_clip_{}.mp4",
            chrono::Utc::now().timestamp_millis()
        )),
    };
    if let Some(parent) = target_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // Try hardware encoders first, then ultra-fast zero-latency libx264
    let candidates = [
        ("h264_nvenc", vec!["-preset", "p1", "-tune", "ll"]),
        ("h264_qsv", vec!["-preset", "veryfast"]),
        ("libx264", vec!["-preset", "ultrafast", "-tune", "zerolatency", "-crf", "24"]),
    ];

    let mut last_err = String::new();
    for (encoder, extra_args) in candidates {
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-y",
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "bgra",
            "-video_size",
            &format!("{width}x{height}"),
            "-framerate",
            &fps.to_string(),
            "-i",
            "-",
            "-c:v",
            encoder,
            "-pix_fmt",
            "yuv420p",
        ]);
        cmd.args(&extra_args);
        cmd.args(["-movflags", "+faststart"]);
        cmd.arg(&target_path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                last_err = format!("failed to spawn ffmpeg: {e}");
                continue;
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            for frame in frames {
                if frame.width == src_w && frame.height == src_h {
                    if should_half {
                        let (half, _, _) = downscale_bgra_half(&frame.bgra, src_w, src_h);
                        if stdin.write_all(&half).is_err() {
                            break;
                        }
                    } else if stdin.write_all(&frame.bgra).is_err() {
                        break;
                    }
                }
            }
        }

        let output = match child.wait_with_output() {
            Ok(o) => o,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };

        if output.status.success() {
            let bytes = std::fs::metadata(&target_path)
                .map(|m| m.len())
                .unwrap_or(0);
            let duration_seconds = frames.len() as f32 / fps as f32;
            return Ok(ClipResponse {
                ok: true,
                path: target_path.to_string_lossy().to_string(),
                frames: frames.len(),
                duration_seconds,
                bytes,
                encoder: encoder.to_string(),
                encode_ms: t0.elapsed().as_secs_f32() * 1000.0,
            });
        } else {
            last_err = String::from_utf8_lossy(&output.stderr).to_string();
        }
    }

    Err(format!("All FFmpeg H.264 encoders failed: {last_err}"))
}
