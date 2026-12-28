use crate::platform::A11yBackend;
use machdive_core::protocol::{DisplayInfo, Rect, UiElement, WindowInfo};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::process::Command;
use windows::Win32::Foundation::{CloseHandle, BOOL, HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationCondition, IUIAutomationElement, TreeScope_Children,
    UIA_ControlTypePropertyId, UIA_NamePropertyId,
};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetAncestor, GetForegroundWindow, GetWindowLongW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    PostMessageW, SetForegroundWindow, ShowWindow, WindowFromPoint, GA_ROOT, GWL_STYLE,
    SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, WM_CLOSE, WS_MINIMIZE,
};

/// Win32 Window + UI Automation backend.
pub struct WindowsA11y;

impl WindowsA11y {
    pub fn new() -> Self {
        Self
    }

    fn find_window(&self, app: &str) -> Option<WindowInfo> {
        let needle = app.to_lowercase();
        self.list_windows().into_iter().find(|w| {
            w.title.to_lowercase().contains(&needle)
                || w.process_name.to_lowercase().contains(&needle)
        })
    }
}

impl A11yBackend for WindowsA11y {
    fn foreground_hwnd_id(&self) -> u64 {
        // SAFETY: GetForegroundWindow takes no arguments and returns a handle or null.
        unsafe { GetForegroundWindow().0 as u64 }
    }

    fn list_displays(&self) -> Vec<DisplayInfo> {
        let mut list: Vec<DisplayInfo> = Vec::new();
        unsafe extern "system" fn mon_cb(
            hmon: HMONITOR,
            _hdc: HDC,
            _rect: *mut RECT,
            data: LPARAM,
        ) -> BOOL {
            // SAFETY: `data` points to the stack-local `Vec<DisplayInfo>` alive during EnumDisplayMonitors.
            let list = unsafe { &mut *(data.0 as *mut Vec<DisplayInfo>) };
            let mut mi = MONITORINFOEXW::default();
            mi.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
            // SAFETY: `mi` is initialized with the correct `cbSize`.
            if unsafe { GetMonitorInfoW(hmon, &mut mi.monitorInfo).as_bool() } {
                let r = mi.monitorInfo.rcMonitor;
                let w = (r.right - r.left).max(0) as u32;
                let h = (r.bottom - r.top).max(0) as u32;
                let end = mi
                    .szDevice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(mi.szDevice.len());
                let name = String::from_utf16_lossy(&mi.szDevice[..end]);
                let mut dpi_x = 96u32;
                let mut dpi_y = 96u32;
                // SAFETY: `hmon` is supplied by EnumDisplayMonitors and pointers reference stack locals.
                let scale_factor = if unsafe {
                    GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_ok()
                } && dpi_x > 0
                {
                    (dpi_x as f32 / 96.0).clamp(0.5, 4.0)
                } else {
                    1.0
                };
                list.push(DisplayInfo {
                    index: list.len(),
                    name,
                    width: w,
                    height: h,
                    origin_x: r.left,
                    origin_y: r.top,
                    scale_factor,
                    is_primary: (mi.monitorInfo.dwFlags & 1) != 0,
                });
            }
            BOOL(1)
        }
        // SAFETY: EnumDisplayMonitors invokes `mon_cb` synchronously on this thread.
        unsafe {
            let _ = EnumDisplayMonitors(
                None,
                None,
                Some(mon_cb),
                LPARAM(&mut list as *mut Vec<DisplayInfo> as isize),
            );
        }
        list
    }

    fn list_windows(&self) -> Vec<WindowInfo> {
        self.try_list_windows().unwrap_or_default()
    }

    fn try_list_windows(&self) -> Result<Vec<WindowInfo>, String> {
        struct EnumCtx {
            fg_hwnd: isize,
            out: Vec<WindowInfo>,
        }
        unsafe extern "system" fn win_cb(hwnd: HWND, data: LPARAM) -> BOOL {
            // SAFETY: `data` points to stack-local `EnumCtx` valid for the EnumWindows call.
            let ctx = unsafe { &mut *(data.0 as *mut EnumCtx) };
            // SAFETY: `hwnd` is supplied by Windows during EnumWindows.
            unsafe {
                if !IsWindowVisible(hwnd).as_bool() {
                    return BOOL(1);
                }
                let mut pid = 0u32;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                let proc_name = query_process_name(pid);

                let len = GetWindowTextLengthW(hwnd);
                let title = if len > 0 {
                    let mut buf = vec![0u16; (len + 1) as usize];
                    let copied = GetWindowTextW(hwnd, &mut buf);
                    if copied > 0 {
                        String::from_utf16_lossy(&buf[..copied as usize])
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                // Keep untitled visible windows when we know their owning process so
                // borderless password-manager popups are still matched by process name.
                if title.is_empty() && proc_name.is_empty() {
                    return BOOL(1);
                }
                if title == "MachDive HUD" && pid == std::process::id() {
                    return BOOL(1);
                }
                if title == "Program Manager" && proc_name.eq_ignore_ascii_case("explorer.exe") {
                    return BOOL(1);
                }

                let mut rect = RECT::default();
                let got_dwm = DwmGetWindowAttribute(
                    hwnd,
                    DWMWA_EXTENDED_FRAME_BOUNDS,
                    &mut rect as *mut RECT as *mut std::ffi::c_void,
                    std::mem::size_of::<RECT>() as u32,
                )
                .is_ok();
                if !got_dwm {
                    let _ = GetWindowRect(hwnd, &mut rect);
                }
                let w = (rect.right - rect.left).max(0) as u32;
                let h = (rect.bottom - rect.top).max(0) as u32;
                if w < 10 || h < 10 {
                    return BOOL(1);
                }

                let is_minimized = IsIconic(hwnd).as_bool()
                    || ((GetWindowLongW(hwnd, GWL_STYLE) as u32) & WS_MINIMIZE.0) != 0;

                ctx.out.push(WindowInfo {
                    id: hwnd.0 as u64,
                    title,
                    process_name: proc_name,
                    pid,
                    bounds: Rect::new(rect.left, rect.top, w, h),
                    is_foreground: hwnd.0 as isize == ctx.fg_hwnd,
                    is_minimized,
                });
            }
            BOOL(1)
        }

        // SAFETY: Queries foreground HWND and enumerates visible top-level windows synchronously.
        let fg = unsafe { GetForegroundWindow().0 as isize };
        let mut ctx = EnumCtx {
            fg_hwnd: fg,
            out: Vec::new(),
        };
        // SAFETY: `ctx` outlives the synchronous EnumWindows call.
        unsafe {
            EnumWindows(Some(win_cb), LPARAM(&mut ctx as *mut EnumCtx as isize))
                .map_err(|e| format!("EnumWindows failed: {e}"))?;
        }
        Ok(ctx.out)
    }

    fn window_at_point(&self, x: i32, y: i32) -> Result<Option<WindowInfo>, String> {
        // SAFETY: WindowFromPoint and GetAncestor take value arguments and safely handle null HWNDs.
        unsafe {
            let pt = POINT { x, y };
            let child = WindowFromPoint(pt);
            if child.is_invalid() {
                return Ok(None);
            }
            let root = GetAncestor(child, GA_ROOT);
            let hwnd = if root.is_invalid() { child } else { root };
            if !IsWindowVisible(hwnd).as_bool() {
                return Ok(None);
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            let proc_name = query_process_name(pid);
            let len = GetWindowTextLengthW(hwnd);
            let title = if len > 0 {
                let mut buf = vec![0u16; (len + 1) as usize];
                let copied = GetWindowTextW(hwnd, &mut buf);
                if copied > 0 {
                    String::from_utf16_lossy(&buf[..copied as usize])
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            let mut rect = RECT::default();
            let got_dwm = DwmGetWindowAttribute(
                hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                &mut rect as *mut RECT as *mut std::ffi::c_void,
                std::mem::size_of::<RECT>() as u32,
            )
            .is_ok();
            if !got_dwm {
                let _ = GetWindowRect(hwnd, &mut rect);
            }
            let w = (rect.right - rect.left).max(0) as u32;
            let h = (rect.bottom - rect.top).max(0) as u32;
            let fg = GetForegroundWindow().0 as isize;
            let is_minimized = IsIconic(hwnd).as_bool()
                || ((GetWindowLongW(hwnd, GWL_STYLE) as u32) & WS_MINIMIZE.0) != 0;
            Ok(Some(WindowInfo {
                id: hwnd.0 as u64,
                title,
                process_name: proc_name,
                pid,
                bounds: Rect::new(rect.left, rect.top, w, h),
                is_foreground: hwnd.0 as isize == fg,
                is_minimized,
            }))
        }
    }

    fn is_process_elevated_above_self(&self, pid: u32) -> Result<bool, String> {
        if pid == 0 {
            return Err("Invalid PID 0".to_string());
        }
        let target_rid = query_process_integrity_rid(pid)?;
        let self_rid = query_process_integrity_rid(std::process::id())?;
        Ok(target_rid > self_rid)
    }

    fn list_elements(&self, app_filter: Option<&str>, max_items: usize) -> Vec<UiElement> {
        let max_items = max_items.clamp(1, 100);
        let mut out = Vec::new();
        // SAFETY: Initializes COM on this thread, creates CUIAutomation, walks UIA elements
        // up to bounded depth/count, and calls CoUninitialize only when CoInitializeEx succeeded.
        unsafe {
            let hr_init = CoInitializeEx(None, COINIT_MULTITHREADED);
            let should_uninit = hr_init.is_ok();
            let auto_res: Result<IUIAutomation, _> =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER);
            let Ok(auto) = auto_res else {
                if should_uninit {
                    CoUninitialize();
                }
                return out;
            };

            let target_el: Option<IUIAutomationElement> = if let Some(app) = app_filter {
                if let Some(win) = self.find_window(app) {
                    auto.ElementFromHandle(HWND(win.id as *mut std::ffi::c_void))
                        .ok()
                } else {
                    // Fail closed: never fall back to the desktop root element (which could
                    // leak UIA text from unrelated sensitive windows).
                    None
                }
            } else {
                let fg = GetForegroundWindow();
                if !fg.is_invalid() {
                    auto.ElementFromHandle(fg).ok()
                } else {
                    None
                }
            };

            if let Some(root) = target_el {
                if let Ok(cond) = auto.CreateTrueCondition() {
                    walk_uia(&root, &cond, 0, 5, max_items, &mut out);
                }
            }

            if should_uninit {
                CoUninitialize();
            }
        }
        out
    }

    fn focus_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        let hwnd = HWND(win.id as *mut std::ffi::c_void);
        // SAFETY: Win32 window state APIs safely reject invalid/stale HWNDs.
        unsafe {
            if win.is_minimized {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(hwnd);
        }
        Ok(())
    }

    fn minimize_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        // SAFETY: Win32 ShowWindow handles stale HWNDs safely.
        unsafe {
            let _ = ShowWindow(HWND(win.id as *mut std::ffi::c_void), SW_MINIMIZE);
        }
        Ok(())
    }

    fn maximize_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        // SAFETY: Win32 ShowWindow handles stale HWNDs safely.
        unsafe {
            let _ = ShowWindow(HWND(win.id as *mut std::ffi::c_void), SW_MAXIMIZE);
        }
        Ok(())
    }

    fn restore_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        // SAFETY: Win32 ShowWindow handles stale HWNDs safely.
        unsafe {
            let _ = ShowWindow(HWND(win.id as *mut std::ffi::c_void), SW_RESTORE);
        }
        Ok(())
    }

    fn close_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        // SAFETY: PostMessageW(WM_CLOSE) sends a polite close request and ignores stale HWNDs.
        unsafe {
            let _ = PostMessageW(
                HWND(win.id as *mut std::ffi::c_void),
                WM_CLOSE,
                WPARAM(0),
                LPARAM(0),
            );
        }
        Ok(())
    }

    fn launch_app(&self, command: &str, args: &[String]) -> Result<(), String> {
        Command::new(command)
            .args(args)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("launch '{command}' failed: {e}"))
    }
}

/// Recursively inspects UI Automation child elements with bounded depth and count.
///
/// # Safety
/// Caller must have initialized COM on the current thread and pass valid UIA interfaces.
unsafe fn walk_uia(
    el: &IUIAutomationElement,
    cond: &IUIAutomationCondition,
    depth: usize,
    max_depth: usize,
    max_items: usize,
    out: &mut Vec<UiElement>,
) {
    if out.len() >= max_items || depth > max_depth {
        return;
    }

    if depth > 0 {
        // SAFETY: COM calls on valid IUIAutomationElement interface.
        if let Ok(rect) = unsafe { el.CurrentBoundingRectangle() } {
            let w = (rect.right - rect.left).max(0) as u32;
            let h = (rect.bottom - rect.top).max(0) as u32;
            if w > 4 && h > 4 {
                // SAFETY: Valid COM UIA element pointer guaranteed by caller.
                let name = unsafe { el.GetCurrentPropertyValue(UIA_NamePropertyId) }
                    .ok()
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                // SAFETY: Valid COM UIA element pointer guaranteed by caller.
                let ctype = unsafe { el.GetCurrentPropertyValue(UIA_ControlTypePropertyId) }
                    .ok()
                    .and_then(|v| i32::try_from(&v).ok())
                    .unwrap_or(0);
                let role = uia_role_name(ctype);
                if !name.is_empty()
                    || matches!(
                        role,
                        "Button" | "Edit" | "MenuItem" | "CheckBox" | "TabItem"
                    )
                {
                    let bounds = Rect::new(rect.left, rect.top, w, h);
                    // SAFETY: Valid COM UIA element pointer guaranteed by caller.
                    let is_focused = unsafe { el.CurrentHasKeyboardFocus() }
                        .map(|b| b.as_bool())
                        .unwrap_or(false);
                    // SAFETY: Valid COM UIA element pointer guaranteed by caller.
                    let is_enabled = unsafe { el.CurrentIsEnabled() }
                        .map(|b| b.as_bool())
                        .unwrap_or(true);
                    out.push(UiElement {
                        id: out.len() + 1,
                        role: role.to_string(),
                        name,
                        bounds,
                        center: bounds.center(),
                        is_focused,
                        is_enabled,
                    });
                }
            }
        }
    }

    // SAFETY: `el` and `cond` are valid COM UIA interfaces on this COM-initialized thread.
    if let Ok(children) = unsafe { el.FindAll(TreeScope_Children, cond) } {
        // SAFETY: `children` is a valid IUIAutomationElementArray returned by FindAll.
        if let Ok(len) = unsafe { children.Length() } {
            for i in 0..len.min(48) {
                if out.len() >= max_items {
                    break;
                }
                // SAFETY: `i < len` is within bounds of the UIA element array.
                if let Ok(child) = unsafe { children.GetElement(i) } {
                    // SAFETY: `child` and `cond` remain valid on this COM-initialized thread.
                    unsafe {
                        walk_uia(&child, cond, depth + 1, max_depth, max_items, out);
                    }
                }
            }
        }
    }
}

fn uia_role_name(id: i32) -> &'static str {
    match id {
        50000 => "Button",
        50001 => "Calendar",
        50002 => "CheckBox",
        50003 => "ComboBox",
        50004 => "Edit",
        50005 => "Hyperlink",
        50006 => "Image",
        50007 => "ListItem",
        50008 => "List",
        50009 => "Menu",
        50010 => "MenuBar",
        50011 => "MenuItem",
        50013 => "RadioButton",
        50018 => "Tab",
        50019 => "TabItem",
        50020 => "Text",
        50021 => "ToolBar",
        50023 => "Tree",
        50024 => "TreeItem",
        50030 => "Document",
        50032 => "Window",
        _ => "Control",
    }
}

fn query_process_name(pid: u32) -> String {
    // SAFETY: Opens the target process with limited query rights, reads image path into a
    // bounded UTF-16 buffer, and always closes the handle.
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buf = vec![0u16; 260];
        let mut size = buf.len() as u32;
        let res = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);
        if res.is_ok() && size > 0 {
            let full = OsString::from_wide(&buf[..size as usize])
                .to_string_lossy()
                .to_string();
            std::path::Path::new(&full)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or(full)
        } else {
            String::new()
        }
    }
}

/// Queries the Windows Mandatory Integrity Level RID for `pid` (e.g. Medium=0x2000, High=0x3000).
/// On `ERROR_ACCESS_DENIED` (higher-privilege/protected process), returns `u32::MAX` so callers
/// refuse input injection fail-closed (H4).
fn query_process_integrity_rid(pid: u32) -> Result<u32, String> {
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::OpenProcessToken;

    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(e) if e.code() == ERROR_ACCESS_DENIED.into() => return Ok(u32::MAX),
            Err(e) => return Err(format!("OpenProcess({pid}) failed: {e}")),
        };
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if let Err(e) = OpenProcessToken(handle, TOKEN_QUERY, &mut token) {
            let _ = CloseHandle(handle);
            if e.code() == ERROR_ACCESS_DENIED.into() {
                return Ok(u32::MAX);
            }
            return Err(format!("OpenProcessToken({pid}) failed: {e}"));
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            let _ = CloseHandle(handle);
            return Err(format!(
                "GetTokenInformation size query failed for pid {pid}"
            ));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        let _ = CloseHandle(handle);
        if let Err(e) = ok {
            return Err(format!("GetTokenInformation({pid}) failed: {e}"));
        }
        let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = label.Label.Sid;
        let count = *GetSidSubAuthorityCount(sid) as u32;
        if count == 0 {
            return Err(format!("Integrity SID has 0 sub-authorities for pid {pid}"));
        }
        let rid = *GetSidSubAuthority(sid, count - 1);
        Ok(rid)
    }
}
