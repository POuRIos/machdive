use super::hooks::{self, MACHDIVE_INPUT_MAGIC};
use crate::platform::InputBackend;
use machdive_core::protocol::Rect;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::time::Duration;
use windows::Win32::Foundation::{HANDLE, HGLOBAL, POINT};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEINPUT, MOUSE_EVENT_FLAGS, VIRTUAL_KEY, VK_BACK, VK_CONTROL, VK_DELETE,
    VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2, VK_F3, VK_F4, VK_F5, VK_F6,
    VK_F7, VK_F8, VK_F9, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN,
    VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
};

const CF_UNICODETEXT_U32: u32 = 13;

/// Win32 SendInput + UTF-16 clipboard backend with:
/// - `MACHDIVE_INPUT_MAGIC` tagging on every injected event
/// - Low-level hardware hooks (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`) distinguishing physical human input
/// - Strict `SendInput` return count verification (detecting UIPI / elevated target blocks)
/// - RAII held-key release on drop
pub struct WindowsInput {
    held_vks: Mutex<HashSet<u16>>,
    held_buttons: Mutex<HashSet<String>>,
}

impl WindowsInput {
    pub fn new() -> Self {
        hooks::ensure_hooks_installed();
        Self {
            held_vks: Mutex::new(HashSet::new()),
            held_buttons: Mutex::new(HashSet::new()),
        }
    }

    fn normalize_xy(x: i32, y: i32) -> (i32, i32) {
        // SAFETY: GetSystemMetrics with standard virtual-screen constants has no side effects.
        unsafe {
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
            let nx = (((x - vx) as i64 * 65535) / (vw - 1).max(1) as i64).clamp(0, 65535) as i32;
            let ny = (((y - vy) as i64 * 65535) / (vh - 1).max(1) as i64).clamp(0, 65535) as i32;
            (nx, ny)
        }
    }

    fn send_inputs_checked(inputs: &[INPUT]) -> Result<(), String> {
        if inputs.is_empty() {
            return Ok(());
        }
        // SAFETY: `inputs` is a valid contiguous slice of initialized `INPUT` structs.
        let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
        if sent as usize != inputs.len() {
            return Err(format!(
                "SendInput blocked (delivered {sent}/{} events; target window may be elevated / UIPI or on a secure desktop)",
                inputs.len()
            ));
        }
        Ok(())
    }

    fn send_mouse(flags: MOUSE_EVENT_FLAGS, x: i32, y: i32, data: u32) -> Result<(), String> {
        let (nx, ny) = Self::normalize_xy(x, y);
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: nx,
                    dy: ny,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: MACHDIVE_INPUT_MAGIC,
                },
            },
        };
        Self::send_inputs_checked(&[input])
    }

    fn send_vk(vk: u16, down: bool) -> Result<(), String> {
        let mut flags = if down {
            Default::default()
        } else {
            KEYEVENTF_KEYUP
        };
        if matches!(
            vk,
            33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 | 45 | 46 | 91 | 92
        ) {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(vk),
                    wScan: 0,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: MACHDIVE_INPUT_MAGIC,
                },
            },
        };
        Self::send_inputs_checked(&[input])
    }
}

impl Drop for WindowsInput {
    fn drop(&mut self) {
        self.release_all_held();
    }
}

impl InputBackend for WindowsInput {
    fn get_cursor_pos(&self) -> (i32, i32) {
        // SAFETY: `pt` is a valid stack-allocated POINT passed to GetCursorPos.
        unsafe {
            let mut pt = POINT::default();
            if GetCursorPos(&mut pt).is_ok() {
                (pt.x, pt.y)
            } else {
                (0, 0)
            }
        }
    }

    fn is_escape_pressed(&self) -> bool {
        if hooks::hooks_active() {
            return hooks::is_physical_esc_latched();
        }
        // Fallback only if low-level hooks failed to install.
        // SAFETY: GetAsyncKeyState takes a standard virtual-key code with no memory unsafety.
        unsafe { (GetAsyncKeyState(VK_ESCAPE.0 as i32) as u16 & 0x8000) != 0 }
    }

    fn drain_escape_latch(&self) {
        hooks::drain_physical_esc_latch();
        if !hooks::hooks_active() {
            // SAFETY: Drains fallback async key state if hooks are unavailable.
            unsafe {
                let _ = GetAsyncKeyState(VK_ESCAPE.0 as i32);
            }
        }
    }

    fn hardware_hooks_active(&self) -> bool {
        hooks::hooks_active()
    }

    fn hardware_hooks_degraded(&self) -> bool {
        hooks::hooks_degraded()
    }

    fn hardware_hooks_error(&self) -> Option<String> {
        hooks::hooks_last_error()
    }

    fn retry_hardware_hooks(&self) -> bool {
        hooks::retry_hooks_if_degraded()
    }

    fn consume_hardware_resume(&self) -> bool {
        hooks::consume_physical_resume_latch()
    }

    fn consume_hardware_approve(&self) -> Option<u64> {
        hooks::consume_physical_approve()
    }

    fn consume_hardware_deny(&self) -> bool {
        hooks::consume_physical_deny()
    }

    fn ping_hardware_hooks(&self) -> bool {
        hooks::ping_hook_thread()
    }

    fn hardware_hook_heartbeat_age_ms(&self) -> Option<u64> {
        hooks::hook_heartbeat_age_ms()
    }

    fn report_hooks_heartbeat_lost(&self, age_ms: u64) {
        hooks::mark_hooks_heartbeat_lost(age_ms);
    }

    fn run_hardware_hook_probe(&self, timeout_ms: u64) -> Result<u64, String> {
        hooks::run_active_hook_probe(timeout_ms)
    }

    fn hardware_hooks_last_probe_ok_ms(&self) -> Option<u64> {
        hooks::last_probe_ok_ms()
    }

    fn report_hooks_probe_failed(&self, reason: String) {
        hooks::mark_hooks_probe_failed(reason);
    }

    fn is_desktop_locked(&self) -> bool {
        hooks::is_desktop_locked()
    }

    fn desktop_lock_state_str(&self) -> &'static str {
        hooks::desktop_lock_state().as_str()
    }

    fn virtual_screen_bounds(&self) -> Rect {
        // SAFETY: GetSystemMetrics with standard virtual-screen constants has no side effects.
        unsafe {
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1) as u32;
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1) as u32;
            Rect::new(vx, vy, vw, vh)
        }
    }

    fn move_mouse(&self, x: i32, y: i32) -> Result<(), String> {
        Self::send_mouse(
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            x,
            y,
            0,
        )
    }

    fn mouse_button(&self, x: i32, y: i32, button: &str, down: bool) -> Result<(), String> {
        self.move_mouse(x, y)?;
        let flag = match (button, down) {
            ("right", true) => MOUSEEVENTF_RIGHTDOWN,
            ("right", false) => MOUSEEVENTF_RIGHTUP,
            ("middle", true) => MOUSEEVENTF_MIDDLEDOWN,
            ("middle", false) => MOUSEEVENTF_MIDDLEUP,
            (_, true) => MOUSEEVENTF_LEFTDOWN,
            (_, false) => MOUSEEVENTF_LEFTUP,
        };
        if down {
            self.held_buttons.lock().insert(button.to_string());
        } else {
            self.held_buttons.lock().remove(button);
        }
        Self::send_mouse(
            flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            x,
            y,
            0,
        )
    }

    fn click(&self, x: i32, y: i32, button: &str, count: u32) -> Result<(), String> {
        self.move_mouse(x, y)?;
        let (down_flag, up_flag) = match button {
            "right" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            "middle" => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
            _ => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
        };
        for i in 0..count.max(1) {
            Self::send_mouse(
                down_flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                x,
                y,
                0,
            )?;
            Self::send_mouse(
                up_flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                x,
                y,
                0,
            )?;
            if i + 1 < count {
                std::thread::sleep(Duration::from_millis(24));
            }
        }
        Ok(())
    }

    fn scroll(&self, x: i32, y: i32, delta: i32) -> Result<(), String> {
        self.move_mouse(x, y)?;
        let wheel_delta = (delta * 120) as u32;
        Self::send_mouse(
            MOUSEEVENTF_WHEEL | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
            x,
            y,
            wheel_delta,
        )
    }

    fn type_text(&self, text: &str) -> Result<(), String> {
        let mut inputs = Vec::with_capacity(text.len() * 2);
        for u in text.encode_utf16() {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: u,
                        dwFlags: KEYEVENTF_UNICODE,
                        time: 0,
                        dwExtraInfo: MACHDIVE_INPUT_MAGIC,
                    },
                },
            });
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: u,
                        dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: MACHDIVE_INPUT_MAGIC,
                    },
                },
            });
        }
        Self::send_inputs_checked(&inputs)
    }

    fn press_combo(&self, combo: &str) -> Result<(), String> {
        let parts: Vec<&str> = combo
            .split('+')
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        if parts.is_empty() {
            return Err("Empty key combo".to_string());
        }
        let mut vks = Vec::with_capacity(parts.len());
        for p in parts {
            vks.push(parse_vk(p)?);
        }
        for &vk in &vks {
            Self::send_vk(vk, true)?;
        }
        std::thread::sleep(Duration::from_millis(12));
        for &vk in vks.iter().rev() {
            let _ = Self::send_vk(vk, false);
        }
        Ok(())
    }

    fn key_event(&self, key: &str, down: bool) -> Result<(), String> {
        let vk = parse_vk(key)?;
        if down {
            self.held_vks.lock().insert(vk);
        } else {
            self.held_vks.lock().remove(&vk);
        }
        Self::send_vk(vk, down)
    }

    fn get_clipboard_text(&self) -> Result<String, String> {
        // SAFETY: Opens the Win32 clipboard, locks the returned CF_UNICODETEXT HGLOBAL, reads
        // until the NUL terminator, unlocks, and always closes the clipboard.
        unsafe {
            for _ in 0..8 {
                if OpenClipboard(None).is_ok() {
                    let result = (|| {
                        let handle = GetClipboardData(CF_UNICODETEXT_U32)
                            .map_err(|_| "no unicode clipboard data".to_string())?;
                        let hglobal = HGLOBAL(handle.0);
                        let ptr = GlobalLock(hglobal) as *const u16;
                        if ptr.is_null() {
                            return Err("GlobalLock null".to_string());
                        }
                        let mut len = 0usize;
                        while *ptr.add(len) != 0 {
                            len += 1;
                        }
                        let slice = std::slice::from_raw_parts(ptr, len);
                        let text = String::from_utf16_lossy(slice);
                        let _ = GlobalUnlock(hglobal);
                        Ok(text)
                    })();
                    let _ = CloseClipboard();
                    return result;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err("OpenClipboard busy".to_string())
        }
    }

    fn set_clipboard_text(&self, text: &str) -> Result<(), String> {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = wide.len() * 2;
        // SAFETY: Allocates movable global memory for the UTF-16 string, copies into it,
        // hands ownership to Windows via SetClipboardData, and always closes the clipboard.
        unsafe {
            for _ in 0..8 {
                if OpenClipboard(None).is_ok() {
                    let _ = EmptyClipboard();
                    let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes)
                        .map_err(|e| format!("GlobalAlloc: {e}"))?;
                    let ptr = GlobalLock(hmem) as *mut u16;
                    if !ptr.is_null() {
                        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                        let _ = GlobalUnlock(hmem);
                        let _ = SetClipboardData(CF_UNICODETEXT_U32, HANDLE(hmem.0));
                    }
                    let _ = CloseClipboard();
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err("OpenClipboard busy".to_string())
        }
    }

    fn clear_clipboard(&self) -> Result<(), String> {
        // SAFETY: Standard Win32 OpenClipboard / EmptyClipboard / CloseClipboard sequence.
        unsafe {
            for _ in 0..8 {
                if OpenClipboard(None).is_ok() {
                    let _ = EmptyClipboard();
                    let _ = CloseClipboard();
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err("OpenClipboard busy".to_string())
        }
    }

    fn release_all_held(&self) {
        let vks: Vec<u16> = self.held_vks.lock().drain().collect();
        for vk in vks {
            let _ = Self::send_vk(vk, false);
        }
        let buttons: Vec<String> = self.held_buttons.lock().drain().collect();
        let (x, y) = self.get_cursor_pos();
        for btn in buttons {
            let flag = match btn.as_str() {
                "right" => MOUSEEVENTF_RIGHTUP,
                "middle" => MOUSEEVENTF_MIDDLEUP,
                _ => MOUSEEVENTF_LEFTUP,
            };
            let _ = Self::send_mouse(
                flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                x,
                y,
                0,
            );
        }
    }
}

fn parse_vk(name: &str) -> Result<u16, String> {
    let k = name.trim().to_lowercase();
    let vk = match k.as_str() {
        "ctrl" | "control" | "lctrl" => VK_CONTROL.0,
        "alt" | "menu" | "lalt" => VK_MENU.0,
        "shift" | "lshift" => VK_SHIFT.0,
        "win" | "super" | "meta" | "lwin" => VK_LWIN.0,
        "enter" | "return" => VK_RETURN.0,
        "esc" | "escape" => VK_ESCAPE.0,
        "tab" => VK_TAB.0,
        "space" => VK_SPACE.0,
        "backspace" | "back" => VK_BACK.0,
        "delete" | "del" => VK_DELETE.0,
        "home" => VK_HOME.0,
        "end" => VK_END.0,
        "pageup" | "pgup" => VK_PRIOR.0,
        "pagedown" | "pgdn" => VK_NEXT.0,
        "up" => VK_UP.0,
        "down" => VK_DOWN.0,
        "left" => VK_LEFT.0,
        "right" => VK_RIGHT.0,
        "f1" => VK_F1.0,
        "f2" => VK_F2.0,
        "f3" => VK_F3.0,
        "f4" => VK_F4.0,
        "f5" => VK_F5.0,
        "f6" => VK_F6.0,
        "f7" => VK_F7.0,
        "f8" => VK_F8.0,
        "f9" => VK_F9.0,
        "f10" => VK_F10.0,
        "f11" => VK_F11.0,
        "f12" => VK_F12.0,
        s if s.len() == 1 => s.as_bytes()[0].to_ascii_uppercase() as u16,
        other => return Err(format!("Unsupported key token: '{other}'")),
    };
    Ok(vk)
}
