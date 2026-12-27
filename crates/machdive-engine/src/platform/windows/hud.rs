use crate::platform::HudBackend;
use crossbeam_channel::{unbounded, Sender};
use machdive_core::protocol::Rect;
use parking_lot::Mutex;
use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, Ellipse, EndPaint, FillRect,
    GetStockObject, InvalidateRect, Rectangle, SelectObject, SetBkMode, SetTextColor, DT_LEFT,
    DT_SINGLELINE, DT_VCENTER, NULL_BRUSH, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetSystemMetrics, PeekMessageW,
    RegisterClassW, SetLayeredWindowAttributes, SetTimer, SetWindowDisplayAffinity, ShowWindow,
    TranslateMessage, LWA_COLORKEY, MSG, PM_REMOVE, SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_SHOWNA,
    WDA_EXCLUDEFROMCAPTURE, WM_DESTROY, WM_ERASEBKGND, WM_PAINT, WM_TIMER, WNDCLASSW,
    WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
};

/// Transparent click-through topmost Win32 desktop HUD overlay (MachHUD).
/// Marks its own window with `WDA_EXCLUDEFROMCAPTURE` so overlays never contaminate captures.
pub struct WindowsHud {
    enabled: Arc<AtomicBool>,
    tx: Sender<HudMsg>,
}

enum HudMsg {
    SetEnabled(bool),
    Annotate {
        rect: Rect,
        label: String,
        expires_at: Instant,
    },
    Ripple {
        x: i32,
        y: i32,
        expires_at: Instant,
    },
    Clear,
}

#[derive(Default)]
struct HudPaintState {
    enabled: bool,
    boxes: Vec<(Rect, String, Instant)>,
    ripples: Vec<(i32, i32, Instant)>,
}

static HUD_STATE: OnceLock<Arc<Mutex<HudPaintState>>> = OnceLock::new();

impl WindowsHud {
    pub fn new(initial_enabled: bool) -> Self {
        let enabled = Arc::new(AtomicBool::new(initial_enabled));
        let (tx, rx) = unbounded::<HudMsg>();
        let state = HUD_STATE
            .get_or_init(|| Arc::new(Mutex::new(HudPaintState::default())))
            .clone();
        state.lock().enabled = initial_enabled;

        std::thread::spawn(move || {
            // SAFETY: Owns the Win32 HUD window and its message loop on this dedicated thread;
            // sets WDA_EXCLUDEFROMCAPTURE on our own HWND so MachDive captures exclude the overlay.
            unsafe {
                let hinst = GetModuleHandleW(None).unwrap_or_default();
                let class_name: Vec<u16> = OsString::from("MachDiveHudClass")
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let title: Vec<u16> = OsString::from("MachDive HUD")
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();

                let wc = WNDCLASSW {
                    lpfnWndProc: Some(hud_wnd_proc),
                    hInstance: hinst.into(),
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    ..Default::default()
                };
                RegisterClassW(&wc);

                let sw = GetSystemMetrics(SM_CXSCREEN).max(1);
                let sh = GetSystemMetrics(SM_CYSCREEN).max(1);
                let Ok(hwnd) = CreateWindowExW(
                    WS_EX_LAYERED
                        | WS_EX_TRANSPARENT
                        | WS_EX_TOPMOST
                        | WS_EX_TOOLWINDOW
                        | WS_EX_NOACTIVATE,
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    WS_POPUP,
                    0,
                    0,
                    sw,
                    sh,
                    None,
                    None,
                    hinst,
                    None,
                ) else {
                    return;
                };
                let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 0, LWA_COLORKEY);
                // Exclude MachDive's own HUD overlay from screen captures (Windows 10 2004+).
                let _ = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
                if initial_enabled {
                    let _ = ShowWindow(hwnd, SW_SHOWNA);
                }
                SetTimer(hwnd, 1, 80, None);

                let mut msg = MSG::default();
                loop {
                    while let Ok(cmd) = rx.try_recv() {
                        let mut st = state.lock();
                        match cmd {
                            HudMsg::SetEnabled(en) => {
                                st.enabled = en;
                                let _ = ShowWindow(hwnd, if en { SW_SHOWNA } else { SW_HIDE });
                            }
                            HudMsg::Annotate {
                                rect,
                                label,
                                expires_at,
                            } => {
                                st.boxes.push((rect, label, expires_at));
                            }
                            HudMsg::Ripple { x, y, expires_at } => {
                                st.ripples.push((x, y, expires_at));
                            }
                            HudMsg::Clear => {
                                st.boxes.clear();
                                st.ripples.clear();
                            }
                        }
                        let _ = InvalidateRect(hwnd, None, BOOL(1));
                    }

                    while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });

        Self { enabled, tx }
    }
}

impl HudBackend for WindowsHud {
    fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
        let _ = self.tx.send(HudMsg::SetEnabled(enabled));
    }

    fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    fn annotate(&self, rect: Rect, label: String, _color: String, ttl_ms: u64) {
        let _ = self.tx.send(HudMsg::Annotate {
            rect,
            label,
            expires_at: Instant::now() + Duration::from_millis(ttl_ms.max(200)),
        });
    }

    fn click_ripple(&self, x: i32, y: i32) {
        if !self.is_enabled() {
            return;
        }
        let _ = self.tx.send(HudMsg::Ripple {
            x,
            y,
            expires_at: Instant::now() + Duration::from_millis(450),
        });
    }

    fn clear(&self) {
        let _ = self.tx.send(HudMsg::Clear);
    }

    fn show_approval_prompt(&self, summary: String, ttl_ms: u64) {
        let _ = self.tx.send(HudMsg::SetEnabled(true));
        let _ = self.tx.send(HudMsg::Annotate {
            rect: Rect::new(24, 24, 620, 72),
            label: format!("{summary} [Ctrl+Alt+Shift+Y approve | Ctrl+Alt+Shift+N deny]"),
            expires_at: Instant::now() + Duration::from_millis(ttl_ms.max(1_000)),
        });
    }

    fn clear_approval_prompt(&self) {
        let _ = self.tx.send(HudMsg::Clear);
    }
}

/// Window procedure for the transparent MachHUD overlay window.
///
/// # Safety
/// Invoked by Windows on the HUD thread with a valid `hwnd` created by `WindowsHud::new`.
unsafe extern "system" fn hud_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_TIMER => {
            if let Some(st) = HUD_STATE.get() {
                let mut guard = st.lock();
                let now = Instant::now();
                let before = guard.boxes.len() + guard.ripples.len();
                guard.boxes.retain(|(_, _, exp)| *exp > now);
                guard.ripples.retain(|(_, _, exp)| *exp > now);
                if before != guard.boxes.len() + guard.ripples.len() {
                    // SAFETY: `hwnd` is our live HUD window handle.
                    unsafe {
                        let _ = InvalidateRect(hwnd, None, BOOL(1));
                    }
                }
            }
            LRESULT(0)
        }
        WM_PAINT => {
            // SAFETY: Standard BeginPaint/EndPaint cycle creating and deleting GDI pens/brushes.
            unsafe {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let black_brush = CreateSolidBrush(COLORREF(0));
                let full_rect = RECT {
                    left: 0,
                    top: 0,
                    right: GetSystemMetrics(SM_CXSCREEN),
                    bottom: GetSystemMetrics(SM_CYSCREEN),
                };
                FillRect(hdc, &full_rect, black_brush);
                let _ = DeleteObject(black_brush);

                if let Some(st) = HUD_STATE.get() {
                    let guard = st.lock();
                    if guard.enabled {
                        let cyan_pen = CreatePen(PS_SOLID, 2, COLORREF(0x00FFE500));
                        let gold_pen = CreatePen(PS_SOLID, 2, COLORREF(0x0000D6FF));
                        let null_brush = GetStockObject(NULL_BRUSH);
                        SelectObject(hdc, null_brush);
                        SetBkMode(hdc, TRANSPARENT);
                        SetTextColor(hdc, COLORREF(0x00FFE500));

                        SelectObject(hdc, cyan_pen);
                        for (r, label, _) in &guard.boxes {
                            let _ = Rectangle(hdc, r.x, r.y, r.x + r.w as i32, r.y + r.h as i32);
                            if !label.is_empty() {
                                let mut wide: Vec<u16> = label.encode_utf16().collect();
                                let mut tr = RECT {
                                    left: r.x + 4,
                                    top: (r.y - 22).max(2),
                                    right: r.x + 360,
                                    bottom: (r.y - 2).max(22),
                                };
                                DrawTextW(
                                    hdc,
                                    &mut wide,
                                    &mut tr,
                                    DT_LEFT | DT_SINGLELINE | DT_VCENTER,
                                );
                            }
                        }

                        SelectObject(hdc, gold_pen);
                        for (x, y, _) in &guard.ripples {
                            let _ = Ellipse(hdc, x - 16, y - 16, x + 16, y + 16);
                        }

                        let _ = DeleteObject(cyan_pen);
                        let _ = DeleteObject(gold_pen);
                    }
                }
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
        }
        WM_DESTROY => LRESULT(0),
        // SAFETY: Delegates unhandled messages to the default Win32 window procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
