//! Low-level Win32 keyboard & mouse hooks (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`)
//! that distinguish genuine physical human input from synthetic `SendInput` events.
//!
//! Callbacks perform only lock-free atomic reads/writes so they return in microseconds
//! and never trigger Windows `LowLevelHooksTimeout` unhooking.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::OnceLock;
use windows::Win32::Foundation::{HINSTANCE, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_CONTROL_FLAGS, UOI_NAME,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    VK_CONTROL, VK_ESCAPE, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_MENU, VK_RCONTROL, VK_RMENU,
    VK_RSHIFT, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, SetWindowsHookExW, TranslateMessage,
    UnhookWindowsHookEx, KBDLLHOOKSTRUCT, LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLMHF_INJECTED,
    LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_KEYDOWN,
    WM_KEYUP, WM_MOUSEMOVE, WM_SYSKEYDOWN, WM_SYSKEYUP,
};

/// Unique non-zero tag stamped into `dwExtraInfo` on every MachDive `SendInput` event.
pub const MACHDIVE_INPUT_MAGIC: usize = 0x4D44_5633;

const MOD_CTRL: u8 = 0x01;
const MOD_ALT: u8 = 0x02;
const MOD_SHIFT: u8 = 0x04;
const VK_R_CODE: u32 = 0x52;

static HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);
static PHYSICAL_ESC_LATCHED: AtomicBool = AtomicBool::new(false);
static PHYSICAL_RESUME_LATCHED: AtomicBool = AtomicBool::new(false);
static PHYSICAL_MODS: AtomicU8 = AtomicU8::new(0);
static PHYSICAL_MOUSE_MOVED: AtomicBool = AtomicBool::new(false);
static LAST_PHYSICAL_MOUSE_X: AtomicI32 = AtomicI32::new(0);
static LAST_PHYSICAL_MOUSE_Y: AtomicI32 = AtomicI32::new(0);

static HOOK_INIT: OnceLock<()> = OnceLock::new();

/// Ensures the singleton low-level hardware hook thread is started once per process.
pub fn ensure_hooks_installed() {
    HOOK_INIT.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("machdive-ll-hooks".to_string())
            .spawn(hook_thread_main);
        // Brief yield so hooks can register before immediate status queries.
        for _ in 0..10 {
            if HOOKS_ACTIVE.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
}

pub fn hooks_active() -> bool {
    HOOKS_ACTIVE.load(Ordering::Acquire)
}

pub fn is_physical_esc_latched() -> bool {
    PHYSICAL_ESC_LATCHED.load(Ordering::Acquire)
}

pub fn drain_physical_esc_latch() {
    PHYSICAL_ESC_LATCHED.store(false, Ordering::Release);
}

pub fn consume_physical_resume_latch() -> bool {
    PHYSICAL_RESUME_LATCHED.swap(false, Ordering::AcqRel)
}

/// Returns true if the input desktop is locked, screen-saver, or inaccessible (Winlogon).
pub fn is_desktop_locked() -> bool {
    const DESKTOP_READOBJECTS: u32 = 0x0001;
    // SAFETY: OpenInputDesktop returns an owned HDESK or an error; if valid we query UOI_NAME
    // into a stack buffer and always close the handle with CloseDesktop before returning.
    unsafe {
        let Ok(hdesk) = OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            windows::Win32::System::StationsAndDesktops::DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS),
        ) else {
            return true;
        };
        let mut buf = [0u16; 128];
        let mut needed: u32 = 0;
        let ok = GetUserObjectInformationW(
            windows::Win32::Foundation::HANDLE(hdesk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
            (buf.len() * std::mem::size_of::<u16>()) as u32,
            Some(&mut needed),
        );
        let _ = CloseDesktop(hdesk);
        if ok.is_err() {
            return false;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..end]).to_ascii_lowercase();
        matches!(name.as_str(), "winlogon" | "screen-saver" | "disconnect")
    }
}

fn hook_thread_main() {
    // SAFETY: Installs process-owned low-level keyboard and mouse hooks on a dedicated
    // message-pump thread and unhooks cleanly if GetMessageW exits.
    unsafe {
        let hmod: HINSTANCE = GetModuleHandleW(None).unwrap_or_default().into();
        let kb = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), hmod, 0);
        let ms = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hmod, 0);
        let (kb_hook, ms_hook) = match (kb, ms) {
            (Ok(k), Ok(m)) => (k, m),
            (kb_res, ms_res) => {
                if let Ok(h) = kb_res {
                    let _ = UnhookWindowsHookEx(h);
                }
                if let Ok(h) = ms_res {
                    let _ = UnhookWindowsHookEx(h);
                }
                HOOKS_ACTIVE.store(false, Ordering::Release);
                return;
            }
        };
        HOOKS_ACTIVE.store(true, Ordering::Release);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        HOOKS_ACTIVE.store(false, Ordering::Release);
        let _ = UnhookWindowsHookEx(kb_hook);
        let _ = UnhookWindowsHookEx(ms_hook);
    }
}

/// Low-level keyboard hook callback.
///
/// # Safety
/// Invoked by Windows with a valid `lparam` pointing to `KBDLLHOOKSTRUCT` when `code >= 0`.
unsafe extern "system" fn kb_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        // SAFETY: When `code >= 0`, Windows guarantees `lparam` points to a readable KBDLLHOOKSTRUCT.
        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        let is_injected = (kb.flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED)).0 != 0
            || kb.dwExtraInfo == MACHDIVE_INPUT_MAGIC;

        if !is_injected {
            let msg = wparam.0 as u32;
            let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
            let vk = kb.vkCode;

            let mod_bit = if vk == VK_CONTROL.0 as u32
                || vk == VK_LCONTROL.0 as u32
                || vk == VK_RCONTROL.0 as u32
            {
                MOD_CTRL
            } else if vk == VK_MENU.0 as u32 || vk == VK_LMENU.0 as u32 || vk == VK_RMENU.0 as u32 {
                MOD_ALT
            } else if vk == VK_SHIFT.0 as u32
                || vk == VK_LSHIFT.0 as u32
                || vk == VK_RSHIFT.0 as u32
            {
                MOD_SHIFT
            } else {
                0
            };

            if mod_bit != 0 {
                if is_down {
                    PHYSICAL_MODS.fetch_or(mod_bit, Ordering::Relaxed);
                } else if is_up {
                    PHYSICAL_MODS.fetch_and(!mod_bit, Ordering::Relaxed);
                }
            }

            if is_down {
                if vk == VK_ESCAPE.0 as u32 {
                    PHYSICAL_ESC_LATCHED.store(true, Ordering::Release);
                } else if vk == VK_R_CODE
                    && (PHYSICAL_MODS.load(Ordering::Relaxed) & (MOD_CTRL | MOD_ALT | MOD_SHIFT))
                        == (MOD_CTRL | MOD_ALT | MOD_SHIFT)
                {
                    PHYSICAL_RESUME_LATCHED.store(true, Ordering::Release);
                }
            }
        }
    }
    // SAFETY: Pass hook chain notification unconditionally to Windows.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// Low-level mouse hook callback.
///
/// # Safety
/// Invoked by Windows with a valid `lparam` pointing to `MSLLHOOKSTRUCT` when `code >= 0`.
unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam.0 != 0 && wparam.0 as u32 == WM_MOUSEMOVE {
        // SAFETY: When `code >= 0`, Windows guarantees `lparam` points to a readable MSLLHOOKSTRUCT.
        let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        let is_injected = (ms.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) != 0
            || ms.dwExtraInfo == MACHDIVE_INPUT_MAGIC;
        if !is_injected {
            LAST_PHYSICAL_MOUSE_X.store(ms.pt.x, Ordering::Release);
            LAST_PHYSICAL_MOUSE_Y.store(ms.pt.y, Ordering::Release);
            PHYSICAL_MOUSE_MOVED.store(true, Ordering::Release);
        }
    }
    // SAFETY: Pass hook chain notification unconditionally to Windows.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}
