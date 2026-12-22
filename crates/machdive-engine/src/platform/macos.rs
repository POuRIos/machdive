//! Experimental non-60-FPS macOS backend.
//!
//! Uses a unique `0600` temp file inside owner-only `~/.machdive/tmp` (never a predictable
//! `/tmp` path), reads it into RAM, zeroes the file bytes, and unlinks immediately via RAII drop.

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

pub struct MacCapturer {
    width: u32,
    height: u32,
}

impl MacCapturer {
    pub fn new(_display_index: usize) -> Result<Self, String> {
        Ok(Self {
            width: 1920,
            height: 1080,
        })
    }
}

impl CaptureBackend for MacCapturer {
    fn backend_name(&self) -> &'static str {
        "macos_experimental_screencapture"
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn capture_frame(&mut self, _timeout_ms: u32) -> Result<CaptureOutcome, String> {
        let tmp = private_tmp_file()?;
        let path_str = tmp
            .0
            .to_str()
            .ok_or_else(|| "invalid temp path encoding".to_string())?;
        let status = Command::new("screencapture")
            .args(["-x", "-C", path_str])
            .status()
            .map_err(|e| format!("screencapture failed: {e}"))?;
        if !status.success() {
            return Err("screencapture returned non-zero".to_string());
        }
        let mut raw_png = fs::read(&tmp.0).map_err(|e| format!("read mac screenshot: {e}"))?;
        drop(tmp);
        let img = image::load_from_memory(&raw_png)
            .map_err(|e| format!("decode mac screenshot: {e}"))?
            .to_rgba8();
        zeroize_bytes(&mut raw_png);
        self.width = img.width();
        self.height = img.height();
        let mut bgra = Vec::with_capacity((self.width as usize) * (self.height as usize) * 4);
        for px in img.pixels() {
            bgra.push(px[2]);
            bgra.push(px[1]);
            bgra.push(px[0]);
            bgra.push(px[3]);
        }
        Ok(CaptureOutcome::Frame {
            width: self.width,
            height: self.height,
            origin_x: 0,
            origin_y: 0,
            bgra,
            backend: "macos_experimental_screencapture",
        })
    }
}

#[derive(Default)]
pub struct MacInput;

impl MacInput {
    pub fn new() -> Self {
        Self
    }
}

impl InputBackend for MacInput {
    fn get_cursor_pos(&self) -> (i32, i32) {
        (0, 0)
    }
    fn is_escape_pressed(&self) -> bool {
        false
    }
    fn move_mouse(&self, _x: i32, _y: i32) -> Result<(), String> {
        Ok(())
    }
    fn mouse_button(&self, _x: i32, _y: i32, _button: &str, _down: bool) -> Result<(), String> {
        Ok(())
    }
    fn click(&self, x: i32, y: i32, _button: &str, _count: u32) -> Result<(), String> {
        let _ = Command::new("osascript")
            .args([
                "-e",
                &format!("tell application \"System Events\" to click at {{{x}, {y}}}"),
            ])
            .status();
        Ok(())
    }
    fn scroll(&self, _x: i32, _y: i32, _delta: i32) -> Result<(), String> {
        Ok(())
    }
    fn type_text(&self, text: &str) -> Result<(), String> {
        let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = Command::new("osascript")
            .args([
                "-e",
                &format!("tell application \"System Events\" to keystroke \"{escaped}\""),
            ])
            .status();
        Ok(())
    }
    fn press_combo(&self, _combo: &str) -> Result<(), String> {
        Ok(())
    }
    fn key_event(&self, _key: &str, _down: bool) -> Result<(), String> {
        Ok(())
    }
    fn get_clipboard_text(&self) -> Result<String, String> {
        let out = Command::new("pbpaste")
            .output()
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    fn set_clipboard_text(&self, text: &str) -> Result<(), String> {
        let mut child = Command::new("pbcopy")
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
pub struct MacA11y;

impl MacA11y {
    pub fn new() -> Self {
        Self
    }
}

impl A11yBackend for MacA11y {
    fn list_displays(&self) -> Vec<DisplayInfo> {
        vec![DisplayInfo {
            index: 0,
            name: "Main Display".to_string(),
            width: 1920,
            height: 1080,
            origin_x: 0,
            origin_y: 0,
            scale_factor: 2.0,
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
        let _ = Command::new("open").args(["-a", app]).status();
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
