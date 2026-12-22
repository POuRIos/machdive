//! Experimental non-60-FPS Linux backend.
//!
//! Captures directly to RAM via stdout pipes (`grim -t png -` or `import -window root png:-`).
//! Only when falling back to `scrot` does it create a unique `0600` file inside `~/.machdive/tmp`
//! which is overwritten with zeros and unlinked immediately upon drop.

use crate::platform::{A11yBackend, CaptureBackend, CaptureOutcome, InputBackend};
use machdive_core::protocol::{DisplayInfo, UiElement, WindowInfo};
use machdive_core::security::zeroize_bytes;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

struct SecureTempGuard(PathBuf);

impl Drop for SecureTempGuard {
    fn drop(&mut self) {
        if let Ok(mut f) = OpenOptions::new().write(true).open(&self.0) {
            let len = f
                .metadata()
                .map(|m| m.len().min(64 * 1024 * 1024) as usize)
                .unwrap_or(0);
            let mut zeros = vec![0u8; len.min(64 * 1024)];
            let mut rem = len;
            while rem > 0 {
                let chunk = rem.min(zeros.len());
                if f.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                rem -= chunk;
            }
            zeroize_bytes(&mut zeros);
        }
        let _ = fs::remove_file(&self.0);
    }
}

fn private_tmp_file() -> Result<SecureTempGuard, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = home.join(".machdive").join("tmp");
    fs::create_dir_all(&dir).map_err(|e| format!("create private tmp dir: {e}"))?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let p = dir.join(format!("cap_{}.png", uuid::Uuid::new_v4().simple()));
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .map_err(|e| format!("create private tmp file: {e}"))?;
    drop(f);
    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    Ok(SecureTempGuard(p))
}

fn decode_png_to_bgra(mut png_bytes: Vec<u8>) -> Result<(u32, u32, Vec<u8>), String> {
    let img = image::load_from_memory(&png_bytes)
        .map_err(|e| format!("decode linux screenshot: {e}"))?
        .to_rgba8();
    zeroize_bytes(&mut png_bytes);
    let w = img.width();
    let h = img.height();
    let mut bgra = Vec::with_capacity((w as usize) * (h as usize) * 4);
    for px in img.pixels() {
        bgra.push(px[2]);
        bgra.push(px[1]);
        bgra.push(px[0]);
        bgra.push(px[3]);
    }
    Ok((w, h, bgra))
}

pub struct LinuxCapturer {
    width: u32,
    height: u32,
}

impl LinuxCapturer {
    pub fn new(_display_index: usize) -> Result<Self, String> {
        Ok(Self {
            width: 1920,
            height: 1080,
        })
    }
}

impl CaptureBackend for LinuxCapturer {
    fn backend_name(&self) -> &'static str {
        "linux_experimental_pipe"
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn capture_frame(&mut self, _timeout_ms: u32) -> Result<CaptureOutcome, String> {
        // Primary: direct RAM pipe via grim (Wayland) or imagemagick import (X11) — zero disk writes.
        let piped_bytes = Command::new("grim")
            .args(["-t", "png", "-"])
            .output()
            .ok()
            .filter(|o| o.status.success() && !o.stdout.is_empty())
            .map(|o| o.stdout)
            .or_else(|| {
                Command::new("import")
                    .args(["-window", "root", "png:-"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success() && !o.stdout.is_empty())
                    .map(|o| o.stdout)
            });

        let raw_png = if let Some(bytes) = piped_bytes {
            bytes
        } else {
            // Fallback: scrot into unique 0600 temp file under ~/.machdive/tmp, wiped on drop.
            let tmp = private_tmp_file()?;
            let path_str = tmp
                .0
                .to_str()
                .ok_or_else(|| "invalid temp path encoding".to_string())?;
            let status = Command::new("scrot")
                .args(["-o", path_str])
                .status()
                .map_err(|_| {
                    "No Linux capture tool found (grim, imagemagick import, or scrot)".to_string()
                })?;
            if !status.success() {
                return Err("scrot capture failed".to_string());
            }
            fs::read(&tmp.0).map_err(|e| format!("read scrot temp capture: {e}"))?
        };

        let (w, h, bgra) = decode_png_to_bgra(raw_png)?;
        self.width = w;
        self.height = h;
        Ok(CaptureOutcome::Frame {
            width: w,
            height: h,
            origin_x: 0,
            origin_y: 0,
            bgra,
            backend: "linux_experimental_pipe",
        })
    }
}

#[derive(Default)]
pub struct LinuxInput;

impl LinuxInput {
    pub fn new() -> Self {
        Self
    }
}

impl InputBackend for LinuxInput {
    fn get_cursor_pos(&self) -> (i32, i32) {
        (0, 0)
    }
    fn is_escape_pressed(&self) -> bool {
        false
    }
    fn move_mouse(&self, x: i32, y: i32) -> Result<(), String> {
        let _ = Command::new("xdotool")
            .args(["mousemove", &x.to_string(), &y.to_string()])
            .status();
        Ok(())
    }
    fn mouse_button(&self, _x: i32, _y: i32, _button: &str, _down: bool) -> Result<(), String> {
        Ok(())
    }
    fn click(&self, x: i32, y: i32, button: &str, _count: u32) -> Result<(), String> {
        let btn = if button == "right" { "3" } else { "1" };
        let _ = Command::new("xdotool")
            .args(["mousemove", &x.to_string(), &y.to_string(), "click", btn])
            .status();
        Ok(())
    }
    fn scroll(&self, _x: i32, _y: i32, delta: i32) -> Result<(), String> {
        let btn = if delta > 0 { "4" } else { "5" };
        let _ = Command::new("xdotool").args(["click", btn]).status();
        Ok(())
    }
    fn type_text(&self, text: &str) -> Result<(), String> {
        let _ = Command::new("xdotool")
            .args(["type", "--delay", "5", text])
            .status();
        Ok(())
    }
    fn press_combo(&self, combo: &str) -> Result<(), String> {
        let _ = Command::new("xdotool").args(["key", combo]).status();
        Ok(())
    }
    fn key_event(&self, _key: &str, _down: bool) -> Result<(), String> {
        Ok(())
    }
    fn get_clipboard_text(&self) -> Result<String, String> {
        let out = Command::new("xclip")
            .args(["-o", "-selection", "clipboard"])
            .output()
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    fn set_clipboard_text(&self, text: &str) -> Result<(), String> {
        let mut child = Command::new("xclip")
            .args(["-selection", "clipboard"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        if let Some(stdin) = child.stdin.as_mut() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let _ = child.wait();
        Ok(())
    }
    fn release_all_held(&self) {}
}

#[derive(Default)]
pub struct LinuxA11y;

impl LinuxA11y {
    pub fn new() -> Self {
        Self
    }
}

impl A11yBackend for LinuxA11y {
    fn list_displays(&self) -> Vec<DisplayInfo> {
        vec![DisplayInfo {
            index: 0,
            name: "Display 0".to_string(),
            width: 1920,
            height: 1080,
            origin_x: 0,
            origin_y: 0,
            scale_factor: 1.0,
            is_primary: true,
        }]
    }
    fn list_windows(&self) -> Vec<WindowInfo> {
        Vec::new()
    }
    fn list_elements(&self, _app_filter: Option<&str>, _max_items: usize) -> Vec<UiElement> {
        Vec::new()
    }
    fn focus_window(&self, app: &str) -> Result<(), String> {
        let _ = Command::new("wmctrl").args(["-a", app]).status();
        Ok(())
    }
    fn minimize_window(&self, _app: &str) -> Result<(), String> {
        Ok(())
    }
    fn maximize_window(&self, _app: &str) -> Result<(), String> {
        Ok(())
    }
    fn restore_window(&self, _app: &str) -> Result<(), String> {
        Ok(())
    }
    fn close_window(&self, _app: &str) -> Result<(), String> {
        Ok(())
    }
    fn launch_app(&self, command: &str, args: &[String]) -> Result<(), String> {
        Command::new(command)
            .args(args)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
