use machdive_core::protocol::{DisplayInfo, Rect, UiElement, WindowInfo};

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

/// Captured frame outcome from the GPU/OS display backend.
pub enum CaptureOutcome {
    Frame {
        width: u32,
        height: u32,
        /// Virtual-desktop origin of the captured monitor/frame.
        origin_x: i32,
        origin_y: i32,
        bgra: Vec<u8>,
        backend: &'static str,
    },
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    Unchanged,
}

/// Options controlling display capture initialization and platform privacy indicators.
#[derive(Debug, Clone, Copy)]
pub struct CaptureOptions {
    pub display_index: usize,
    pub hide_wgc_border: bool,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            display_index: 0,
            hide_wgc_border: true,
        }
    }
}

/// Platform-independent display capture interface.
pub trait CaptureBackend: Send {
    fn backend_name(&self) -> &'static str;
    fn dimensions(&self) -> (u32, u32);
    /// Returns the virtual-desktop top-left origin `(origin_x, origin_y)` of the captured display.
    fn origin(&self) -> (i32, i32) {
        (0, 0)
    }
    fn capture_frame(&mut self, timeout_ms: u32) -> Result<CaptureOutcome, String>;

    /// Returns true if the active WGC capture session successfully hid the OS capture border.
    fn wgc_border_hidden(&self) -> bool {
        false
    }

    /// Captures into a reusable BGRA buffer when supported to avoid per-frame allocations.
    fn capture_frame_into(
        &mut self,
        timeout_ms: u32,
        _reuse: Option<Vec<u8>>,
    ) -> Result<CaptureOutcome, String> {
        self.capture_frame(timeout_ms)
    }
}

/// Platform-independent mouse, keyboard, and clipboard injection interface.
pub trait InputBackend: Send + Sync {
    fn get_cursor_pos(&self) -> (i32, i32);
    fn is_escape_pressed(&self) -> bool;
    /// Clears any latched Escape key press state before arming a new watch cycle.
    fn drain_escape_latch(&self) {}
    /// Returns true when low-level OS hooks distinguish physical vs synthetic input.
    fn hardware_hooks_active(&self) -> bool {
        false
    }
    /// Returns true when low-level OS hooks failed or degraded to fallback monitoring.
    fn hardware_hooks_degraded(&self) -> bool {
        false
    }
    /// Last error recorded while installing low-level hardware hooks, if any.
    fn hardware_hooks_error(&self) -> Option<String> {
        None
    }
    /// Attempts a bounded, cooldown-gated retry if hardware hooks are currently degraded.
    fn retry_hardware_hooks(&self) -> bool {
        self.hardware_hooks_active()
    }
    /// Returns true once when a genuine physical human resume hotkey (`Ctrl+Alt+Shift+R`) was pressed.
    fn consume_hardware_resume(&self) -> bool {
        false
    }
    /// Returns timestamp (epoch ms) once when physical `Ctrl+Alt+Shift+Y` approval hotkey was pressed.
    fn consume_hardware_approve(&self) -> Option<u64> {
        None
    }
    /// Returns true once when physical `Ctrl+Alt+Shift+N` deny hotkey was pressed.
    fn consume_hardware_deny(&self) -> bool {
        false
    }
    /// Sends a heartbeat ping to the low-level hook thread message pump.
    fn ping_hardware_hooks(&self) -> bool {
        true
    }
    /// Returns age in ms of the last low-level hook thread heartbeat, if available.
    fn hardware_hook_heartbeat_age_ms(&self) -> Option<u64> {
        None
    }
    /// Marks hardware hooks degraded after a missed liveness heartbeat.
    fn report_hooks_heartbeat_lost(&self, _age_ms: u64) {}
    /// Runs an active low-level hook probe verifying both WH_KEYBOARD_LL and WH_MOUSE_LL
    /// are still installed and delivering injected events (M1).
    fn run_hardware_hook_probe(&self, _timeout_ms: u64) -> Result<u64, String> {
        Ok(0)
    }
    /// Epoch timestamp (ms) of the last successful active hook probe, if supported.
    fn hardware_hooks_last_probe_ok_ms(&self) -> Option<u64> {
        None
    }
    /// Marks hardware hooks degraded after an active probe failure and triggers bounded reinstall.
    fn report_hooks_probe_failed(&self, _reason: String) {}
    /// Returns true if the OS workstation/desktop is locked, on a secure desktop, or unknown (fail-closed).
    fn is_desktop_locked(&self) -> bool {
        false
    }
    /// Returns `"unlocked"`, `"locked"`, or `"unknown"` (fail-closed when not `"unlocked"`).
    fn desktop_lock_state_str(&self) -> &'static str {
        if self.is_desktop_locked() {
            "locked"
        } else {
            "unlocked"
        }
    }
    /// Returns the virtual desktop bounds used for coordinate input validation.
    fn virtual_screen_bounds(&self) -> Rect {
        Rect::new(-16384, -16384, 49152, 49152)
    }
    fn move_mouse(&self, x: i32, y: i32) -> Result<(), String>;
    fn mouse_button(&self, x: i32, y: i32, button: &str, down: bool) -> Result<(), String>;
    fn click(&self, x: i32, y: i32, button: &str, count: u32) -> Result<(), String>;
    fn scroll(&self, x: i32, y: i32, delta: i32) -> Result<(), String>;
    fn type_text(&self, text: &str) -> Result<(), String>;
    fn press_combo(&self, combo: &str) -> Result<(), String>;
    fn key_event(&self, key: &str, down: bool) -> Result<(), String>;
    fn get_clipboard_text(&self) -> Result<String, String>;
    fn set_clipboard_text(&self, text: &str) -> Result<(), String>;
    fn clear_clipboard(&self) -> Result<(), String> {
        self.set_clipboard_text("")
    }
    fn release_all_held(&self);
}

/// Platform-independent window & accessibility tree interface.
pub trait A11yBackend: Send + Sync {
    fn foreground_hwnd_id(&self) -> u64 {
        0
    }
    fn list_displays(&self) -> Vec<DisplayInfo>;
    fn list_windows(&self) -> Vec<WindowInfo>;
    /// Checked window enumeration for fail-closed ingress privacy masking.
    fn try_list_windows(&self) -> Result<Vec<WindowInfo>, String> {
        Ok(self.list_windows())
    }
    /// Resolves the top-most visible window under virtual screen coordinates `(x, y)` (H4 5b).
    fn window_at_point(&self, x: i32, y: i32) -> Result<Option<WindowInfo>, String> {
        let wins = self.try_list_windows()?;
        Ok(wins.into_iter().find(|w| {
            !w.is_minimized
                && x >= w.bounds.x
                && x < w.bounds.x + w.bounds.w as i32
                && y >= w.bounds.y
                && y < w.bounds.y + w.bounds.h as i32
        }))
    }
    /// Returns the OS process creation time for `pid` to prevent PID reuse (Item 11b).
    fn process_start_time(&self, pid: u32) -> Option<u64> {
        crate::daemon::session::query_process_start_time(pid)
    }
    /// Returns `Ok(true)` if `pid` runs at a higher OS integrity level than MachDive (H4).
    /// Returns `Err` if integrity cannot be determined (callers must fail closed).
    fn is_process_elevated_above_self(&self, _pid: u32) -> Result<bool, String> {
        Ok(false)
    }
    fn list_elements(&self, app_filter: Option<&str>, max_items: usize) -> Vec<UiElement>;
    fn focus_window(&self, app: &str) -> Result<(), String>;
    fn minimize_window(&self, app: &str) -> Result<(), String>;
    fn maximize_window(&self, app: &str) -> Result<(), String>;
    fn restore_window(&self, app: &str) -> Result<(), String>;
    fn close_window(&self, app: &str) -> Result<(), String>;
    fn launch_app(&self, command: &str, args: &[String]) -> Result<(), String>;
}

/// Platform-independent live transparent desktop overlay (MachHUD).
pub trait HudBackend: Send + Sync {
    fn set_enabled(&self, enabled: bool);
    fn is_enabled(&self) -> bool;
    fn annotate(&self, rect: Rect, label: String, color: String, ttl_ms: u64);
    fn click_ripple(&self, x: i32, y: i32);
    fn show_approval_prompt(&self, _summary: String, _ttl_ms: u64) {}
    fn clear_approval_prompt(&self) {}
    fn clear(&self);
}

pub fn init_platform() {
    #[cfg(target_os = "windows")]
    windows::init_dpi_awareness();
}

pub fn create_capture_backend(display_index: usize) -> Result<Box<dyn CaptureBackend>, String> {
    create_capture_backend_with_options(CaptureOptions {
        display_index,
        hide_wgc_border: true,
    })
}

pub fn create_capture_backend_with_options(
    opts: CaptureOptions,
) -> Result<Box<dyn CaptureBackend>, String> {
    #[cfg(target_os = "windows")]
    {
        Ok(Box::new(windows::WindowsCapturer::new_with_options(opts)?))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = opts.hide_wgc_border;
        Ok(Box::new(macos::MacCapturer::new(opts.display_index)?))
    }
    #[cfg(target_os = "linux")]
    {
        let _ = opts.hide_wgc_border;
        Ok(Box::new(linux::LinuxCapturer::new(opts.display_index)?))
    }
}

#[cfg(not(windows))]
pub fn set_pinned_kb_target(_hwnd: u64, _pid: u32) {}

#[cfg(not(windows))]
pub fn clear_pinned_kb_target() {}

#[cfg(not(windows))]
pub fn take_swallowed_mismatch_count() -> u64 {
    0
}

#[cfg(windows)]
pub use windows::hooks::{
    clear_pinned_kb_target, set_pinned_kb_target, take_swallowed_mismatch_count,
};

pub fn create_input_backend() -> Box<dyn InputBackend> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsInput::new())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacInput::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxInput::new())
    }
}

pub fn create_a11y_backend() -> Box<dyn A11yBackend> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsA11y::new())
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacA11y::new())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxA11y::new())
    }
}

pub fn create_hud_backend(initial_enabled: bool) -> Box<dyn HudBackend> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsHud::new(initial_enabled))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = initial_enabled;
        Box::new(NoopHud)
    }
}

#[allow(dead_code)]
struct NoopHud;

impl HudBackend for NoopHud {
    fn set_enabled(&self, _enabled: bool) {}
    fn is_enabled(&self) -> bool {
        false
    }
    fn annotate(&self, _rect: Rect, _label: String, _color: String, _ttl_ms: u64) {}
    fn click_ripple(&self, _x: i32, _y: i32) {}
    fn clear(&self) {}
}
