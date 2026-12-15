use crate::platform::{A11yBackend, CaptureBackend, CaptureOutcome, InputBackend};
use machdive_core::protocol::{DisplayInfo, UiElement, WindowInfo};
use std::process::Command;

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
        "macos_screencapture"
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn capture_frame(&mut self, _timeout_ms: u32) -> Result<CaptureOutcome, String> {
        let tmp = std::env::temp_dir().join("machdive_mac_cap.png");
        let status = Command::new("screencapture")
            .args(["-x", "-C", tmp.to_str().unwrap_or("/tmp/machdive_mac_cap.png")])
            .status()
            .map_err(|e| format!("screencapture failed: {e}"))?;
        if !status.success() {
            return Err("screencapture returned non-zero".to_string());
        }
        let img = image::open(&tmp)
            .map_err(|e| format!("decode mac screenshot: {e}"))?
            .to_rgba8();
        self.width = img.width();
        self.height = img.height();
        let mut bgra = Vec::with_capacity((self.width * self.height * 4) as usize);
        for px in img.pixels() {
            bgra.push(px[2]);
            bgra.push(px[1]);
            bgra.push(px[0]);
            bgra.push(px[3]);
        }
        Ok(CaptureOutcome::Frame {
            width: self.width,
            height: self.height,
            bgra,
            backend: "macos_screencapture",
        })
    }
}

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
    fn move_mouse(&self, x: i32, y: i32) -> Result<(), String> {
        let script = format!(
            "tell application \"System Events\" to click at {{{x}, {y}}}"
        );
        let _ = script;
        Ok(())
    }
    fn mouse_button(&self, _x: i32, _y: i32, _button: &str, _down: bool) -> Result<(), String> {
        Ok(())
    }
    fn click(&self, x: i32, y: i32, _button: &str, _count: u32) -> Result<(), String> {
        let _ = Command::new("osascript")
            .args(["-e", &format!("tell application \"System Events\" to click at {{{x}, {y}}}")])
            .status();
        Ok(())
    }
    fn scroll(&self, _x: i32, _y: i32, _delta: i32) -> Result<(), String> {
        Ok(())
    }
    fn type_text(&self, text: &str) -> Result<(), String> {
        let escaped = text.replace('"', "\\\"");
        let _ = Command::new("osascript")
            .args(["-e", &format!("tell application \"System Events\" to keystroke \"{escaped}\"")])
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
        let out = Command::new("pbpaste").output().map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    fn set_clipboard_text(&self, text: &str) -> Result<(), String> {
        use std::io::Write;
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
