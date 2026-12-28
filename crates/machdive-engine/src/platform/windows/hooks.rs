//! Low-level Win32 keyboard & mouse hooks (`WH_KEYBOARD_LL` / `WH_MOUSE_LL`)
//! that distinguish genuine physical human input from synthetic `SendInput` events.
//!
//! Callbacks perform only lock-free atomic reads/writes so they return in microseconds
//! and never trigger Windows `LowLevelHooksTimeout` unhooking.

use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::{HINSTANCE, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_CONTROL_FLAGS, UOI_NAME,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    VK_CONTROL, VK_ESCAPE, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_MENU, VK_RCONTROL, VK_RMENU,
    VK_RSHIFT, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetCursorPos, GetForegroundWindow, GetMessageW,
    GetSystemMetrics, GetWindowThreadProcessId, KillTimer, PostThreadMessageW, SetTimer,
    SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, KBDLLHOOKSTRUCT, LLKHF_INJECTED,
    LLKHF_LOWER_IL_INJECTED, LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WM_APP, WM_KEYDOWN, WM_KEYUP, WM_MOUSEMOVE, WM_QUIT, WM_SYSKEYDOWN, WM_SYSKEYUP,
};

/// Unique non-zero tag stamped into `dwExtraInfo` on every MachDive `SendInput` event.
pub const MACHDIVE_INPUT_MAGIC: usize = 0x4D44_5633;
/// Prefix for active hook-liveness probe tags (`HOOK_PROBE_MAGIC_PREFIX | nonce`, M1).
pub const HOOK_PROBE_MAGIC_PREFIX: usize = 0x4D50_0000;
const VK_F24_CODE: u32 = 0x87;

const MOD_CTRL: u8 = 0x01;
const MOD_ALT: u8 = 0x02;
const MOD_SHIFT: u8 = 0x04;
const VK_N_CODE: u32 = 0x4E;
const VK_R_CODE: u32 = 0x52;
const VK_Y_CODE: u32 = 0x59;
const WM_APP_HEARTBEAT: u32 = WM_APP + 1;

const MAX_HOOK_INSTALL_ATTEMPTS: u32 = 3;
const HOOK_RETRY_COOLDOWN: Duration = Duration::from_secs(2);
pub const HOOK_HEARTBEAT_STALE_MS: u64 = 3_000;

static HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);
static HOOKS_DEGRADED: AtomicBool = AtomicBool::new(false);
static PHYSICAL_ESC_LATCHED: AtomicBool = AtomicBool::new(false);
static PHYSICAL_RESUME_LATCHED: AtomicBool = AtomicBool::new(false);
static PHYSICAL_APPROVE_AT_MS: AtomicU64 = AtomicU64::new(0);
static PHYSICAL_DENY_LATCHED: AtomicBool = AtomicBool::new(false);
static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static LAST_HOOK_HEARTBEAT_MS: AtomicU64 = AtomicU64::new(0);
static LAST_PROBE_OK_MS: AtomicU64 = AtomicU64::new(0);
static PROBE_NONCE: AtomicU32 = AtomicU32::new(1);
static ACTIVE_PROBE_TAG: AtomicU64 = AtomicU64::new(0);
static PROBE_ACK_KB: AtomicBool = AtomicBool::new(false);
static PROBE_ACK_MOUSE: AtomicBool = AtomicBool::new(false);
static PHYSICAL_MODS: AtomicU8 = AtomicU8::new(0);
static PHYSICAL_MOUSE_MOVED: AtomicBool = AtomicBool::new(false);
static LAST_PHYSICAL_MOUSE_X: AtomicI32 = AtomicI32::new(0);
static LAST_PHYSICAL_MOUSE_Y: AtomicI32 = AtomicI32::new(0);
static PINNED_KB_HWND: AtomicU64 = AtomicU64::new(0);
static PINNED_KB_PID: AtomicU32 = AtomicU32::new(0);
static PINNED_KB_ACTIVE: AtomicBool = AtomicBool::new(false);
static HOOK_SWALLOWED_MISMATCH: AtomicU64 = AtomicU64::new(0);

/// Pins the expected foreground HWND + PID while keyboard injection is in flight (Item 11b).
pub fn set_pinned_kb_target(hwnd: u64, pid: u32) {
    PINNED_KB_HWND.store(hwnd, Ordering::Release);
    PINNED_KB_PID.store(pid, Ordering::Release);
    PINNED_KB_ACTIVE.store(hwnd != 0 || pid != 0, Ordering::Release);
}

/// Clears the foreground pin (MUST be called BEFORE `release_all_held()` so cleanup key-ups pass).
pub fn clear_pinned_kb_target() {
    PINNED_KB_ACTIVE.store(false, Ordering::Release);
    PINNED_KB_HWND.store(0, Ordering::Release);
    PINNED_KB_PID.store(0, Ordering::Release);
}

/// Atomically returns and resets the count of marked injected events swallowed due to focus mismatch.
pub fn take_swallowed_mismatch_count() -> u64 {
    HOOK_SWALLOWED_MISMATCH.swap(0, Ordering::AcqRel)
}

/// Pure testable guard deciding whether a MachDive-injected keyboard event should be swallowed (Item 11b).
pub fn should_swallow_injected_kb(
    extra_info: usize,
    pinned_active: bool,
    pinned_hwnd: u64,
    pinned_pid: u32,
    fg_hwnd: u64,
    fg_pid: u32,
) -> bool {
    if extra_info != MACHDIVE_INPUT_MAGIC || !pinned_active {
        return false;
    }
    (pinned_hwnd != 0 && fg_hwnd != pinned_hwnd) || (pinned_pid != 0 && fg_pid != pinned_pid)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct HookInstallState {
    in_progress: bool,
    attempts: u32,
    last_attempt: Option<Instant>,
    last_error: Option<String>,
}

static HOOK_STATE: Mutex<HookInstallState> = Mutex::new(HookInstallState {
    in_progress: false,
    attempts: 0,
    last_attempt: None,
    last_error: None,
});

/// Fail-closed classification of the current Windows input desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopLockState {
    Unlocked,
    Locked,
    Unknown,
}

impl DesktopLockState {
    /// Fail-closed: only `Unlocked` permits input actions or visual reflexes.
    pub fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::Locked => "locked",
            Self::Unknown => "unknown",
        }
    }
}

/// Pure classifier used by `desktop_lock_state` and unit tests.
/// Any API error, empty name, or unexpected desktop name fails closed to `Unknown`.
pub(crate) fn classify_desktop_lock_result(name_result: Result<&str, ()>) -> DesktopLockState {
    let Ok(raw_name) = name_result else {
        return DesktopLockState::Unknown;
    };
    let name = raw_name.trim().to_ascii_lowercase();
    if name.is_empty() {
        return DesktopLockState::Unknown;
    }
    match name.as_str() {
        "default" => DesktopLockState::Unlocked,
        "winlogon" | "screen-saver" | "disconnect" => DesktopLockState::Locked,
        _ => DesktopLockState::Unknown,
    }
}

fn should_attempt_hook_install(state: &HookInstallState, now: Instant) -> bool {
    if state.in_progress || HOOKS_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    if state.attempts >= MAX_HOOK_INSTALL_ATTEMPTS {
        return false;
    }
    match state.last_attempt {
        None => true,
        Some(prev) => now.duration_since(prev) >= HOOK_RETRY_COOLDOWN,
    }
}

fn record_hook_failure(err: String) {
    let mut st = HOOK_STATE.lock();
    st.in_progress = false;
    st.last_error = Some(err.clone());
    HOOKS_ACTIVE.store(false, Ordering::Release);
    HOOKS_DEGRADED.store(true, Ordering::Release);
    eprintln!("[machdive] warning: low-level hardware hooks degraded: {err}");
}

/// Ensures the low-level hardware hook thread is installed with bounded retry on failure.
pub fn ensure_hooks_installed() -> bool {
    if HOOKS_ACTIVE.load(Ordering::Acquire) {
        return true;
    }
    {
        let mut st = HOOK_STATE.lock();
        let now = Instant::now();
        if !should_attempt_hook_install(&st, now) {
            return HOOKS_ACTIVE.load(Ordering::Acquire);
        }
        st.in_progress = true;
        st.attempts = st.attempts.saturating_add(1);
        st.last_attempt = Some(now);
    }

    match std::thread::Builder::new()
        .name("machdive-ll-hooks".to_string())
        .spawn(hook_thread_main)
    {
        Ok(_) => {
            // Brief yield so hooks can register before immediate status queries.
            for _ in 0..20 {
                if HOOKS_ACTIVE.load(Ordering::Acquire) || !HOOK_STATE.lock().in_progress {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if !HOOKS_ACTIVE.load(Ordering::Acquire) {
                let mut st = HOOK_STATE.lock();
                if st.in_progress {
                    st.in_progress = false;
                    if st.last_error.is_none() {
                        st.last_error =
                            Some("Hook thread did not report active within 100 ms".to_string());
                    }
                }
                HOOKS_DEGRADED.store(true, Ordering::Release);
            }
        }
        Err(e) => {
            record_hook_failure(format!("failed to spawn machdive-ll-hooks thread: {e}"));
        }
    }

    HOOKS_ACTIVE.load(Ordering::Acquire)
}

/// Retries hook installation when degraded, respecting max attempts and cooldown.
pub fn retry_hooks_if_degraded() -> bool {
    if HOOKS_ACTIVE.load(Ordering::Acquire) {
        return true;
    }
    ensure_hooks_installed()
}

pub fn hooks_active() -> bool {
    HOOKS_ACTIVE.load(Ordering::Acquire)
}

pub fn hooks_degraded() -> bool {
    HOOKS_DEGRADED.load(Ordering::Acquire) || !HOOKS_ACTIVE.load(Ordering::Acquire)
}

pub fn hooks_last_error() -> Option<String> {
    HOOK_STATE.lock().last_error.clone()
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

/// Consumes a genuine non-injected physical approval hotkey (`Ctrl+Alt+Shift+Y`) timestamp.
pub fn consume_physical_approve() -> Option<u64> {
    let ts = PHYSICAL_APPROVE_AT_MS.swap(0, Ordering::AcqRel);
    if ts == 0 {
        None
    } else {
        Some(ts)
    }
}

/// Consumes a genuine non-injected physical deny hotkey (`Ctrl+Alt+Shift+N`).
pub fn consume_physical_deny() -> bool {
    PHYSICAL_DENY_LATCHED.swap(false, Ordering::AcqRel)
}

/// Sends a lightweight heartbeat ping message to the hook thread's Win32 message pump.
pub fn ping_hook_thread() -> bool {
    let tid = HOOK_THREAD_ID.load(Ordering::Acquire);
    if tid == 0 {
        return false;
    }
    unsafe { PostThreadMessageW(tid, WM_APP_HEARTBEAT, WPARAM(0), LPARAM(0)).is_ok() }
}

/// Returns the age in milliseconds of the last message-pump heartbeat from `machdive-ll-hooks`.
pub fn hook_heartbeat_age_ms() -> Option<u64> {
    let last = LAST_HOOK_HEARTBEAT_MS.load(Ordering::Acquire);
    if last == 0 {
        return None;
    }
    Some(now_epoch_ms().saturating_sub(last))
}

/// Pure classifier for active keyboard hook probe events (M1).
pub(crate) fn classify_kb_probe(
    vk: u32,
    flags: u32,
    extra_info: usize,
    expected_tag: usize,
) -> bool {
    expected_tag != 0
        && vk == VK_F24_CODE
        && (flags & LLKHF_INJECTED.0) != 0
        && extra_info == expected_tag
}

/// Pure classifier for active mouse hook probe events (M1).
pub(crate) fn classify_mouse_probe(flags: u32, extra_info: usize, expected_tag: usize) -> bool {
    expected_tag != 0 && (flags & LLMHF_INJECTED) != 0 && extra_info == expected_tag
}

/// Returns the epoch timestamp (ms) of the last successful active hook probe, if any.
pub fn last_probe_ok_ms() -> Option<u64> {
    let ts = LAST_PROBE_OK_MS.load(Ordering::Acquire);
    if ts == 0 {
        None
    } else {
        Some(ts)
    }
}

/// Marks hooks degraded after a failed active probe, stops the old pump, triggers bounded
/// reinstall, and verifies recovery with an immediate follow-up probe (M1).
pub fn mark_hooks_probe_failed(reason: String) {
    let tid = HOOK_THREAD_ID.swap(0, Ordering::AcqRel);
    if tid != 0 {
        // SAFETY: Posts WM_QUIT to our own dedicated hook message-pump thread.
        unsafe {
            let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
        }
    }
    record_hook_failure(format!("active hook probe failed: {reason}"));
    if retry_hooks_if_degraded() {
        if let Err(follow_up) = run_active_hook_probe(250) {
            record_hook_failure(format!(
                "reinstalled hooks failed follow-up probe: {follow_up}"
            ));
        }
    }
}

/// Injects a harmless uniquely tagged `VK_F24` key-up + absolute virtual-desktop mouse move to
/// the exact current cursor coordinates and requires BOTH `WH_KEYBOARD_LL` and `WH_MOUSE_LL`
/// callbacks to observe and swallow the tag within `timeout_ms` (M1).
pub fn run_active_hook_probe(timeout_ms: u64) -> Result<u64, String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_MOVE, MOUSEEVENTF_VIRTUALDESK, MOUSEINPUT, VIRTUAL_KEY,
    };

    if !HOOKS_ACTIVE.load(Ordering::Acquire) {
        return Err("hooks not active".to_string());
    }
    // Windows drops relative 0px MOUSEEVENTF_MOVE and 0-delta WHEEL events before WH_MOUSE_LL.
    // Sending an absolute virtual-desktop move to the exact current cursor position is reliably
    // delivered to WH_MOUSE_LL and swallowed inside mouse_hook_proc with zero cursor movement.
    let mut pt = POINT::default();
    // SAFETY: `pt` is a valid stack out-pointer for GetCursorPos.
    let (ax, ay) = unsafe {
        let _ = GetCursorPos(&mut pt);
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(2) as i64;
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(2) as i64;
        let nx = (((pt.x as i64 - vx as i64) * 65_535 + vw / 2) / (vw - 1)).clamp(0, 65_535);
        let ny = (((pt.y as i64 - vy as i64) * 65_535 + vh / 2) / (vh - 1)).clamp(0, 65_535);
        (nx as i32, ny as i32)
    };
    let nonce = (PROBE_NONCE.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as usize;
    let tag = HOOK_PROBE_MAGIC_PREFIX | (if nonce == 0 { 1 } else { nonce });
    PROBE_ACK_KB.store(false, Ordering::Release);
    PROBE_ACK_MOUSE.store(false, Ordering::Release);
    ACTIVE_PROBE_TAG.store(tag as u64, Ordering::Release);

    let inputs = [
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_F24_CODE as u16),
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: tag,
                },
            },
        },
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: ax,
                    dy: ay,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: tag,
                },
            },
        },
    ];

    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent != 2 {
        ACTIVE_PROBE_TAG.store(0, Ordering::Release);
        return Err(format!("SendInput probe delivered only {sent}/2 events"));
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(25, 2_000));
    while Instant::now() < deadline {
        if PROBE_ACK_KB.load(Ordering::Acquire) && PROBE_ACK_MOUSE.load(Ordering::Acquire) {
            let ts = now_epoch_ms();
            LAST_PROBE_OK_MS.store(ts, Ordering::Release);
            ACTIVE_PROBE_TAG.store(0, Ordering::Release);
            return Ok(ts);
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let kb_ok = PROBE_ACK_KB.load(Ordering::Acquire);
    let ms_ok = PROBE_ACK_MOUSE.load(Ordering::Acquire);
    ACTIVE_PROBE_TAG.store(0, Ordering::Release);
    Err(format!(
        "active hook probe timed out after {timeout_ms}ms (kb_ok={kb_ok} mouse_ok={ms_ok})"
    ))
}

/// Pure classifier for hook thread heartbeat staleness.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_heartbeat_stale(age_ms: u64, threshold_ms: u64) -> bool {
    age_ms > threshold_ms
}

/// Marks hooks degraded when the liveness heartbeat stalls and permits bounded reinstall.
pub fn mark_hooks_heartbeat_lost(age_ms: u64) {
    let err =
        format!("hook thread heartbeat stalled (age={age_ms}ms > {HOOK_HEARTBEAT_STALE_MS}ms)");
    record_hook_failure(err);
    let _ = retry_hooks_if_degraded();
}

/// Queries the current input desktop lock state using fail-closed semantics.
pub fn desktop_lock_state() -> DesktopLockState {
    const DESKTOP_READOBJECTS: u32 = 0x0001;
    // SAFETY: OpenInputDesktop returns an owned HDESK or an error; if valid we query UOI_NAME
    // into a stack buffer and always close the handle with CloseDesktop before returning.
    unsafe {
        let Ok(hdesk) = OpenInputDesktop(
            DESKTOP_CONTROL_FLAGS(0),
            false,
            windows::Win32::System::StationsAndDesktops::DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS),
        ) else {
            return DesktopLockState::Locked;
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
            return classify_desktop_lock_result(Err(()));
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..end]);
        classify_desktop_lock_result(Ok(&name))
    }
}

/// Returns true if the input desktop is locked, screen-saver, inaccessible, or unknown (fail-closed).
pub fn is_desktop_locked() -> bool {
    desktop_lock_state().is_locked()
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
                let err = match (&kb_res, &ms_res) {
                    (Err(e1), Err(e2)) => format!("WH_KEYBOARD_LL ({e1}); WH_MOUSE_LL ({e2})"),
                    (Err(e), _) => format!("WH_KEYBOARD_LL failed: {e}"),
                    (_, Err(e)) => format!("WH_MOUSE_LL failed: {e}"),
                    _ => "unknown SetWindowsHookExW failure".to_string(),
                };
                if let Ok(h) = kb_res {
                    let _ = UnhookWindowsHookEx(h);
                }
                if let Ok(h) = ms_res {
                    let _ = UnhookWindowsHookEx(h);
                }
                record_hook_failure(err);
                return;
            }
        };
        let tid = GetCurrentThreadId();
        HOOK_THREAD_ID.store(tid, Ordering::Release);
        LAST_HOOK_HEARTBEAT_MS.store(now_epoch_ms(), Ordering::Release);
        let timer_id = SetTimer(None, 0, 500, None);
        {
            let mut st = HOOK_STATE.lock();
            st.in_progress = false;
            st.last_error = None;
        }
        HOOKS_ACTIVE.store(true, Ordering::Release);
        HOOKS_DEGRADED.store(false, Ordering::Release);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            LAST_HOOK_HEARTBEAT_MS.store(now_epoch_ms(), Ordering::Release);
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if timer_id != 0 {
            let _ = KillTimer(None, timer_id);
        }
        HOOK_THREAD_ID.store(0, Ordering::Release);
        HOOKS_ACTIVE.store(false, Ordering::Release);
        HOOKS_DEGRADED.store(true, Ordering::Release);
        {
            let mut st = HOOK_STATE.lock();
            st.in_progress = false;
            st.last_error = Some("hook message pump exited".to_string());
        }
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
        let expected_probe = ACTIVE_PROBE_TAG.load(Ordering::Acquire) as usize;
        if classify_kb_probe(kb.vkCode, kb.flags.0, kb.dwExtraInfo, expected_probe) {
            PROBE_ACK_KB.store(true, Ordering::Release);
            // Swallow our harmless uniquely-tagged probe so no desktop app sees it.
            return LRESULT(1);
        }
        // Item 11b: Last-moment foreground guard for MachDive-injected keyboard events.
        if kb.dwExtraInfo == MACHDIVE_INPUT_MAGIC && PINNED_KB_ACTIVE.load(Ordering::Acquire) {
            let fg_hwnd = unsafe { GetForegroundWindow() };
            let mut fg_pid = 0u32;
            unsafe {
                GetWindowThreadProcessId(fg_hwnd, Some(&mut fg_pid));
            }
            if should_swallow_injected_kb(
                kb.dwExtraInfo,
                true,
                PINNED_KB_HWND.load(Ordering::Acquire),
                PINNED_KB_PID.load(Ordering::Acquire),
                fg_hwnd.0 as u64,
                fg_pid,
            ) {
                HOOK_SWALLOWED_MISMATCH.fetch_add(1, Ordering::Relaxed);
                return LRESULT(1);
            }
        }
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
                let all_mods = (PHYSICAL_MODS.load(Ordering::Relaxed)
                    & (MOD_CTRL | MOD_ALT | MOD_SHIFT))
                    == (MOD_CTRL | MOD_ALT | MOD_SHIFT);
                if vk == VK_ESCAPE.0 as u32 {
                    PHYSICAL_ESC_LATCHED.store(true, Ordering::Release);
                } else if all_mods && vk == VK_R_CODE {
                    PHYSICAL_RESUME_LATCHED.store(true, Ordering::Release);
                } else if all_mods && vk == VK_Y_CODE {
                    PHYSICAL_APPROVE_AT_MS.store(now_epoch_ms(), Ordering::Release);
                } else if all_mods && vk == VK_N_CODE {
                    PHYSICAL_DENY_LATCHED.store(true, Ordering::Release);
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
        let expected_probe = ACTIVE_PROBE_TAG.load(Ordering::Acquire) as usize;
        if classify_mouse_probe(ms.flags, ms.dwExtraInfo, expected_probe) {
            PROBE_ACK_MOUSE.store(true, Ordering::Release);
            // Swallow our harmless uniquely-tagged probe so cursor and apps see zero movement.
            return LRESULT(1);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item11b_swallows_marked_injected_kb_on_foreground_mismatch() {
        // Matching foreground passes.
        assert!(!should_swallow_injected_kb(
            MACHDIVE_INPUT_MAGIC,
            true,
            100,
            200,
            100,
            200
        ));
        // Unmarked events are never swallowed by the pin guard.
        assert!(!should_swallow_injected_kb(0, true, 100, 200, 999, 888));
        // Inactive pin allows marked events (e.g., release_all_held cleanup).
        assert!(!should_swallow_injected_kb(
            MACHDIVE_INPUT_MAGIC,
            false,
            100,
            200,
            999,
            888
        ));
        // HWND change or PID change while pin active MUST swallow.
        assert!(should_swallow_injected_kb(
            MACHDIVE_INPUT_MAGIC,
            true,
            100,
            200,
            101,
            200
        ));
        assert!(should_swallow_injected_kb(
            MACHDIVE_INPUT_MAGIC,
            true,
            100,
            200,
            100,
            201
        ));
    }

    #[test]
    fn desktop_lock_classifier_fails_closed_on_api_error_and_unknown() {
        assert_eq!(
            classify_desktop_lock_result(Err(())),
            DesktopLockState::Unknown
        );
        assert!(classify_desktop_lock_result(Err(())).is_locked());

        assert_eq!(
            classify_desktop_lock_result(Ok("")),
            DesktopLockState::Unknown
        );
        assert!(classify_desktop_lock_result(Ok("")).is_locked());

        assert_eq!(
            classify_desktop_lock_result(Ok("Winlogon")),
            DesktopLockState::Locked
        );
        assert!(classify_desktop_lock_result(Ok("Winlogon")).is_locked());

        assert_eq!(
            classify_desktop_lock_result(Ok("Screen-saver")),
            DesktopLockState::Locked
        );
        assert_eq!(
            classify_desktop_lock_result(Ok("Disconnect")),
            DesktopLockState::Locked
        );
        assert_eq!(
            classify_desktop_lock_result(Ok("CustomSecureDesk")),
            DesktopLockState::Unknown
        );
    }

    #[test]
    fn m1_active_probe_classifier_matches_only_tagged_injected_events() {
        let tag = HOOK_PROBE_MAGIC_PREFIX | 0x42;
        assert!(classify_kb_probe(VK_F24_CODE, LLKHF_INJECTED.0, tag, tag));
        // Non-injected, wrong vk, or wrong tag MUST NOT satisfy probe.
        assert!(!classify_kb_probe(VK_F24_CODE, 0, tag, tag));
        assert!(!classify_kb_probe(
            VK_ESCAPE.0 as u32,
            LLKHF_INJECTED.0,
            tag,
            tag
        ));
        assert!(!classify_kb_probe(
            VK_F24_CODE,
            LLKHF_INJECTED.0,
            tag + 1,
            tag
        ));
        assert!(!classify_kb_probe(VK_F24_CODE, LLKHF_INJECTED.0, tag, 0));

        assert!(classify_mouse_probe(LLMHF_INJECTED, tag, tag));
        assert!(!classify_mouse_probe(0, tag, tag));
        assert!(!classify_mouse_probe(LLMHF_INJECTED, tag + 1, tag));
        assert!(!classify_mouse_probe(LLMHF_INJECTED, tag, 0));
        assert!(classify_desktop_lock_result(Ok("CustomSecureDesk")).is_locked());

        assert_eq!(
            classify_desktop_lock_result(Ok("Default")),
            DesktopLockState::Unlocked
        );
        assert!(!classify_desktop_lock_result(Ok("Default")).is_locked());
    }

    #[test]
    fn hook_retry_respects_attempt_limit_and_cooldown() {
        let now = Instant::now();
        let fresh = HookInstallState {
            in_progress: false,
            attempts: 0,
            last_attempt: None,
            last_error: None,
        };
        assert!(should_attempt_hook_install(&fresh, now));

        let exhausted = HookInstallState {
            in_progress: false,
            attempts: MAX_HOOK_INSTALL_ATTEMPTS,
            last_attempt: Some(now - Duration::from_secs(60)),
            last_error: Some("failed".into()),
        };
        assert!(!should_attempt_hook_install(&exhausted, now));

        let cooling = HookInstallState {
            in_progress: false,
            attempts: 1,
            last_attempt: Some(now),
            last_error: Some("transient".into()),
        };
        assert!(!should_attempt_hook_install(&cooling, now));
        assert!(should_attempt_hook_install(
            &cooling,
            now + HOOK_RETRY_COOLDOWN
        ));
    }

    #[test]
    fn heartbeat_staleness_and_physical_approval_latches() {
        assert!(!is_heartbeat_stale(0, HOOK_HEARTBEAT_STALE_MS));
        assert!(!is_heartbeat_stale(
            HOOK_HEARTBEAT_STALE_MS,
            HOOK_HEARTBEAT_STALE_MS
        ));
        assert!(is_heartbeat_stale(
            HOOK_HEARTBEAT_STALE_MS + 1,
            HOOK_HEARTBEAT_STALE_MS
        ));

        let ts = now_epoch_ms();
        PHYSICAL_APPROVE_AT_MS.store(ts, Ordering::Release);
        assert_eq!(consume_physical_approve(), Some(ts));
        assert_eq!(consume_physical_approve(), None);

        PHYSICAL_DENY_LATCHED.store(true, Ordering::Release);
        assert!(consume_physical_deny());
        assert!(!consume_physical_deny());
    }
}
