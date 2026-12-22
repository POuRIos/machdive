use machdive_core::protocol::ClipResponse;
use machdive_core::ring_buffer::FrameSlot;
use machdive_core::security::is_reparse_or_symlink;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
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

fn downscale_bgra_half_into(
    bgra: &[u8],
    src_w: u32,
    _src_h: u32,
    out: &mut [u8],
    dst_w: u32,
    dst_h: u32,
) {
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;
    for dy in 0..dst_h as usize {
        let srow = (dy * 2) * src_stride;
        let drow = dy * dst_stride;
        for dx in 0..dst_w as usize {
            let si = srow + (dx * 2) * 4;
            let di = drow + dx * 4;
            out[di] = bgra[si];
            out[di + 1] = bgra[si + 1];
            out[di + 2] = bgra[si + 2];
            out[di + 3] = bgra[si + 3];
        }
    }
}

/// Encodes a live H.264 MP4 micro-clip straight from already ingress-redacted RAM ring-buffer
/// frames via FFmpeg stdin pipe with zero intermediate PNG files written to disk.
pub fn encode_ring_clip(
    frames: &[FrameSlot],
    fps: u32,
    target_path: PathBuf,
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
    let redacted_frames = frames.iter().filter(|f| f.redacted_windows > 0).count();

    if is_reparse_or_symlink(&target_path) {
        return Err("Refusing to write clip to a symlink or reparse point".to_string());
    }

    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| format!("create clip dir failed: {e}"))?;
    let staging_path = parent.join(format!(
        ".machdive_clip_tmp_{}.mp4",
        uuid::Uuid::new_v4().simple()
    ));
    let staging_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging_path)
        .map_err(|e| format!("create clip staging file failed: {e}"))?;
    drop(staging_file);

    let mut scratch = if should_half {
        vec![0u8; (width as usize) * (height as usize) * 4]
    } else {
        Vec::new()
    };

    // Try hardware encoders first, then ultra-fast zero-latency libx264
    let candidates = [
        ("h264_nvenc", vec!["-preset", "p1", "-tune", "ll"]),
        ("h264_qsv", vec!["-preset", "veryfast"]),
        (
            "libx264",
            vec!["-preset", "ultrafast", "-tune", "zerolatency", "-crf", "24"],
        ),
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
        cmd.arg(&staging_path);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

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
                        downscale_bgra_half_into(
                            &frame.bgra,
                            src_w,
                            src_h,
                            &mut scratch,
                            width,
                            height,
                        );
                        if stdin.write_all(&scratch).is_err() {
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
            if is_reparse_or_symlink(&target_path) {
                let _ = std::fs::remove_file(&staging_path);
                return Err("Refusing to replace a symlink or reparse point".to_string());
            }
            if let Err(e) = std::fs::rename(&staging_path, &target_path) {
                let _ = std::fs::remove_file(&target_path);
                if let Err(e2) = std::fs::rename(&staging_path, &target_path) {
                    let _ = std::fs::remove_file(&staging_path);
                    return Err(format!("Failed to finalize clip output ({e}; {e2})"));
                }
            }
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
                width,
                height,
                source_width: src_w,
                source_height: src_h,
                redacted_frames,
            });
        } else {
            last_err = String::from_utf8_lossy(&output.stderr).to_string();
        }
    }

    let _ = std::fs::remove_file(&staging_path);
    Err(format!("All FFmpeg H.264 encoders failed: {last_err}"))
}
