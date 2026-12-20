use crate::platform::{
    A11yBackend, CaptureBackend, CaptureOutcome, HudBackend, InputBackend,
};
use crossbeam_channel::{unbounded, Sender};
use machdive_core::protocol::{DisplayInfo, Rect, UiElement, WindowInfo};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows::core::{Interface, PCWSTR};
use windows::Graphics::Capture::{
    Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Win32::Foundation::{
    BOOL, COLORREF, HGLOBAL, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_UNKNOWN};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIDevice, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication,
    IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleDC, CreateDIBSection, CreatePen, CreateSolidBrush,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, EnumDisplayMonitors, GetDC, GetMonitorInfoW,
    GetStockObject, InvalidateRect, ReleaseDC, SelectObject, SetBkMode, SetTextColor, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, HBITMAP, HDC,
    HMONITOR, MONITORINFOEXW, NULL_BRUSH, PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, TreeScope_Children,
    UIA_ControlTypePropertyId, UIA_NamePropertyId,
};
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY, VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN,
    VK_END, VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2, VK_F3, VK_F4, VK_F5, VK_F6,
    VK_F7, VK_F8, VK_F9, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN,
    VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, EnumWindows,
    GetCursorPos, GetForegroundWindow, GetSystemMetrics, GetWindowLongW, GetWindowTextLengthW,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    PeekMessageW, PostMessageW, RegisterClassW, SetForegroundWindow, SetLayeredWindowAttributes,
    SetTimer, ShowWindow, TranslateMessage, GWL_STYLE, LWA_COLORKEY, MSG,
    PM_REMOVE, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SW_SHOWNA,
    WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_PAINT, WM_TIMER, WNDCLASSW, WS_EX_LAYERED,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_MINIMIZE, WS_POPUP,
};

const CF_UNICODETEXT_U32: u32 = 13;

pub fn init_dpi_awareness() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// Captures frames using persistent Windows.Graphics.Capture (WGC 60 FPS GPU pool),
/// falling back to DXGI Desktop Duplication and then persistent GDI DIBSection.
pub struct WindowsCapturer {
    display_index: usize,
    wgc: Option<WgcState>,
    dxgi: Option<DxgiState>,
    gdi: Option<GdiState>,
    width: u32,
    height: u32,
    last_wgc_retry: Option<Instant>,
}

struct WgcState {
    _device: ID3D11Device,
    context: ID3D11DeviceContext,
    _winrt_device: IDirect3DDevice,
    pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    _item: GraphicsCaptureItem,
    staging: ID3D11Texture2D,
    width: u32,
    height: u32,
}

impl Drop for WgcState {
    fn drop(&mut self) {
        let _ = self.session.Close();
        let _ = self.pool.Close();
    }
}

struct DxgiState {
    _device: ID3D11Device,
    context: ID3D11DeviceContext,
    dupl: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u32,
    height: u32,
}

struct GdiState {
    mem_dc: HDC,
    bitmap: HBITMAP,
    bits: *mut u8,
    width: u32,
    height: u32,
}

unsafe impl Send for WindowsCapturer {}
unsafe impl Send for WgcState {}
unsafe impl Send for DxgiState {}
unsafe impl Send for GdiState {}

impl Drop for GdiState {
    fn drop(&mut self) {
        unsafe {
            if !self.bitmap.is_invalid() {
                let _ = DeleteObject(self.bitmap);
            }
            if !self.mem_dc.is_invalid() {
                let _ = DeleteDC(self.mem_dc);
            }
        }
    }
}

impl WindowsCapturer {
    pub fn new(display_index: usize) -> Result<Self, String> {
        if let Ok(wgc) = WgcState::new(display_index) {
            let (w, h) = (wgc.width, wgc.height);
            return Ok(Self {
                display_index,
                wgc: Some(wgc),
                dxgi: None,
                gdi: None,
                width: w,
                height: h,
                last_wgc_retry: None,
            });
        }
        match DxgiState::new(display_index) {
            Ok(dxgi) => {
                let (w, h) = (dxgi.width, dxgi.height);
                Ok(Self {
                    display_index,
                    wgc: None,
                    dxgi: Some(dxgi),
                    gdi: None,
                    width: w,
                    height: h,
                    last_wgc_retry: Some(Instant::now()),
                })
            }
            Err(_) => {
                let gdi = GdiState::new()?;
                let (w, h) = (gdi.width, gdi.height);
                Ok(Self {
                    display_index,
                    wgc: None,
                    dxgi: None,
                    gdi: Some(gdi),
                    width: w,
                    height: h,
                    last_wgc_retry: Some(Instant::now()),
                })
            }
        }
    }
}

impl CaptureBackend for WindowsCapturer {
    fn backend_name(&self) -> &'static str {
        if self.wgc.is_some() {
            "wgc_gpu_60fps"
        } else if self.dxgi.is_some() {
            "dxgi_desktop_duplication"
        } else {
            "gdi_bitblt_dib"
        }
    }

    fn dimensions(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn capture_frame(&mut self, timeout_ms: u32) -> Result<CaptureOutcome, String> {
        self.capture_frame_into(timeout_ms, None)
    }

    fn capture_frame_into(
        &mut self,
        timeout_ms: u32,
        mut reuse: Option<Vec<u8>>,
    ) -> Result<CaptureOutcome, String> {
        // Periodically try recovering WGC if we transiently dropped to DXGI/GDI.
        if self.wgc.is_none()
            && self
                .last_wgc_retry
                .map(|t| t.elapsed() >= Duration::from_secs(10))
                .unwrap_or(true)
        {
            self.last_wgc_retry = Some(Instant::now());
            if let Ok(wgc) = WgcState::new(self.display_index) {
                self.width = wgc.width;
                self.height = wgc.height;
                self.wgc = Some(wgc);
            }
        }

        if let Some(wgc) = self.wgc.as_mut() {
            match wgc.acquire(timeout_ms, reuse.take()) {
                Ok(Some(bgra)) => {
                    self.width = wgc.width;
                    self.height = wgc.height;
                    return Ok(CaptureOutcome::Frame {
                        width: wgc.width,
                        height: wgc.height,
                        bgra,
                        backend: "wgc_gpu_60fps",
                    });
                }
                Ok(None) => return Ok(CaptureOutcome::Unchanged),
                Err(_) => {
                    self.wgc = WgcState::new(self.display_index).ok();
                    self.last_wgc_retry = Some(Instant::now());
                }
            }
        }

        if let Some(dxgi) = self.dxgi.as_mut() {
            match dxgi.acquire(timeout_ms, reuse.take()) {
                Ok(Some(bgra)) => {
                    self.width = dxgi.width;
                    self.height = dxgi.height;
                    return Ok(CaptureOutcome::Frame {
                        width: dxgi.width,
                        height: dxgi.height,
                        bgra,
                        backend: "dxgi_desktop_duplication",
                    });
                }
                Ok(None) => return Ok(CaptureOutcome::Unchanged),
                Err(code) if code == DXGI_ERROR_ACCESS_LOST.0 => {
                    self.dxgi = DxgiState::new(self.display_index).ok();
                }
                Err(_) => {
                    self.dxgi = None;
                }
            }
        }

        if self.gdi.is_none() {
            self.gdi = Some(GdiState::new()?);
        }
        if let Some(gdi) = self.gdi.as_mut() {
            let bgra = gdi.capture(reuse.take())?;
            self.width = gdi.width;
            self.height = gdi.height;
            return Ok(CaptureOutcome::Frame {
                width: gdi.width,
                height: gdi.height,
                bgra,
                backend: "gdi_bitblt_dib",
            });
        }

        Err("No Windows capture backend available".to_string())
    }
}

impl WgcState {
    fn new(target_display: usize) -> Result<Self, String> {
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
            if !GraphicsCaptureSession::IsSupported().unwrap_or(false) {
                return Err("Windows.Graphics.Capture not supported".to_string());
            }

            let mut monitors: Vec<HMONITOR> = Vec::new();
            unsafe extern "system" fn mon_collect(
                hmon: HMONITOR,
                _hdc: HDC,
                _rect: *mut RECT,
                data: LPARAM,
            ) -> BOOL {
                let list = &mut *(data.0 as *mut Vec<HMONITOR>);
                list.push(hmon);
                BOOL(1)
            }
            let _ = EnumDisplayMonitors(
                None,
                None,
                Some(mon_collect),
                LPARAM(&mut monitors as *mut Vec<HMONITOR> as isize),
            );
            let hmon = *monitors
                .get(target_display)
                .or_else(|| monitors.first())
                .ok_or("No display monitor found for WGC")?;

            let interop: IGraphicsCaptureItemInterop =
                windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                    .map_err(|e| format!("IGraphicsCaptureItemInterop: {e}"))?;
            let item: GraphicsCaptureItem = interop
                .CreateForMonitor(hmon)
                .map_err(|e| format!("CreateForMonitor: {e}"))?;
            let size = item.Size().map_err(|e| format!("item.Size: {e}"))?;
            if size.Width <= 0 || size.Height <= 0 {
                return Err("WGC item has zero size".to_string());
            }
            let width = size.Width as u32;
            let height = size.Height as u32;

            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("WGC D3D11CreateDevice: {e}"))?;
            let device = device.ok_or("null D3D11 device")?;
            let context = context.ok_or("null D3D11 context")?;
            let dxgi_dev: IDXGIDevice = device.cast().map_err(|e| format!("IDXGIDevice: {e}"))?;
            let insp = CreateDirect3D11DeviceFromDXGIDevice(&dxgi_dev)
                .map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice: {e}"))?;
            let winrt_device: IDirect3DDevice =
                insp.cast().map_err(|e| format!("IDirect3DDevice: {e}"))?;

            let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
                &winrt_device,
                DirectXPixelFormat::B8G8R8A8UIntNormalized,
                2,
                size,
            )
            .map_err(|e| format!("CreateFreeThreaded: {e}"))?;
            let session = pool
                .CreateCaptureSession(&item)
                .map_err(|e| format!("CreateCaptureSession: {e}"))?;
            let _ = session.SetIsCursorCaptureEnabled(true);
            let _ = session.SetIsBorderRequired(false);
            session
                .StartCapture()
                .map_err(|e| format!("StartCapture: {e}"))?;

            let tex_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging: Option<ID3D11Texture2D> = None;
            device
                .CreateTexture2D(&tex_desc, None, Some(&mut staging))
                .map_err(|e| format!("WGC CreateTexture2D: {e}"))?;
            let staging = staging.ok_or("null WGC staging texture")?;

            Ok(Self {
                _device: device,
                context,
                _winrt_device: winrt_device,
                pool,
                session,
                _item: item,
                staging,
                width,
                height,
            })
        }
    }

    fn acquire(&mut self, timeout_ms: u32, reuse: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, String> {
        // Detect display resize/mode change and force WGC recreation.
        if let Ok(sz) = self._item.Size() {
            if sz.Width > 0 && sz.Height > 0 && (sz.Width as u32 != self.width || sz.Height as u32 != self.height) {
                return Err("WGC display dimensions changed".to_string());
            }
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        let mut latest_frame = None;

        // Drain any already-queued frames so we always read the freshest GPU surface
        while let Ok(f) = self.pool.TryGetNextFrame() {
            latest_frame = Some(f);
        }
        while latest_frame.is_none() {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(1));
            while let Ok(f) = self.pool.TryGetNextFrame() {
                latest_frame = Some(f);
            }
        }

        let frame = latest_frame.unwrap();
        let surface = frame.Surface().map_err(|e| format!("Surface: {e}"))?;
        let access: IDirect3DDxgiInterfaceAccess =
            surface.cast().map_err(|e| format!("IDirect3DDxgiInterfaceAccess: {e}"))?;
        let src_tex: ID3D11Texture2D = unsafe {
            access
                .GetInterface()
                .map_err(|e| format!("GetInterface<ID3D11Texture2D>: {e}"))?
        };

        unsafe {
            let src_res: ID3D11Resource = src_tex.cast().map_err(|e| e.to_string())?;
            let dst_res: ID3D11Resource = self.staging.cast().map_err(|e| e.to_string())?;
            self.context.CopyResource(&dst_res, &src_res);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("WGC Map: {e}"))?;

            let row_bytes = (self.width * 4) as usize;
            let need = row_bytes * self.height as usize;
            let mut out = match reuse {
                Some(b) if b.len() == need => b,
                _ => vec![0u8; need],
            };
            let src_ptr = mapped.pData as *const u8;
            let pitch = mapped.RowPitch as usize;
            for y in 0..self.height as usize {
                let src_row = std::slice::from_raw_parts(src_ptr.add(y * pitch), row_bytes);
                let dst_row = &mut out[y * row_bytes..(y + 1) * row_bytes];
                dst_row.copy_from_slice(src_row);
            }
            self.context.Unmap(&dst_res, 0);
            Ok(Some(out))
        }
    }
}

impl DxgiState {
    fn new(target_display: usize) -> Result<Self, String> {
        unsafe {
            let factory: IDXGIFactory1 =
                CreateDXGIFactory1().map_err(|e| format!("CreateDXGIFactory1: {e}"))?;

            let mut current_output_idx = 0usize;
            let mut adapter_idx = 0u32;
            while let Ok(adapter) = factory.EnumAdapters1(adapter_idx) {
                adapter_idx += 1;
                let mut output_idx = 0u32;
                while let Ok(output) = adapter.EnumOutputs(output_idx) {
                    output_idx += 1;
                    if current_output_idx != target_display {
                        current_output_idx += 1;
                        continue;
                    }

                    let desc = output.GetDesc().map_err(|e| format!("GetDesc: {e}"))?;
                    let rect = desc.DesktopCoordinates;
                    let width = (rect.right - rect.left).max(1) as u32;
                    let height = (rect.bottom - rect.top).max(1) as u32;

                    let mut device: Option<ID3D11Device> = None;
                    let mut context: Option<ID3D11DeviceContext> = None;
                    let base_adapter: windows::Win32::Graphics::Dxgi::IDXGIAdapter =
                        adapter.cast().map_err(|e| format!("adapter cast: {e}"))?;

                    D3D11CreateDevice(
                        &base_adapter,
                        D3D_DRIVER_TYPE_UNKNOWN,
                        None,
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        None,
                        D3D11_SDK_VERSION,
                        Some(&mut device),
                        None,
                        Some(&mut context),
                    )
                    .map_err(|e| format!("D3D11CreateDevice: {e}"))?;

                    let device = device.ok_or("null D3D11 device")?;
                    let context = context.ok_or("null D3D11 context")?;
                    let output1: IDXGIOutput1 =
                        output.cast().map_err(|e| format!("IDXGIOutput1 cast: {e}"))?;
                    let dupl = output1
                        .DuplicateOutput(&device)
                        .map_err(|e| format!("DuplicateOutput: {e}"))?;

                    let tex_desc = D3D11_TEXTURE2D_DESC {
                        Width: width,
                        Height: height,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        SampleDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                        MiscFlags: 0,
                    };
                    let mut staging: Option<ID3D11Texture2D> = None;
                    device
                        .CreateTexture2D(&tex_desc, None, Some(&mut staging))
                        .map_err(|e| format!("CreateTexture2D: {e}"))?;
                    let staging = staging.ok_or("null staging texture")?;

                    return Ok(Self {
                        _device: device,
                        context,
                        dupl,
                        staging,
                        width,
                        height,
                    });
                }
            }
            Err(format!("Display {target_display} not found via DXGI"))
        }
    }

    fn acquire(&mut self, timeout_ms: u32, reuse: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, i32> {
        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            let hr = self
                .dupl
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource);
            if let Err(e) = hr {
                let code = e.code().0;
                if code == DXGI_ERROR_WAIT_TIMEOUT.0 {
                    return Ok(None);
                }
                return Err(code);
            }

            let res = match resource {
                Some(r) => r,
                None => {
                    let _ = self.dupl.ReleaseFrame();
                    return Ok(None);
                }
            };

            let src_tex: ID3D11Texture2D = match res.cast() {
                Ok(t) => t,
                Err(_) => {
                    let _ = self.dupl.ReleaseFrame();
                    return Err(-1);
                }
            };

            let src_res: ID3D11Resource = src_tex.cast().map_err(|_| -1)?;
            let dst_res: ID3D11Resource = self.staging.cast().map_err(|_| -1)?;
            self.context.CopyResource(&dst_res, &src_res);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            let map_res = self
                .context
                .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped));
            if map_res.is_err() {
                let _ = self.dupl.ReleaseFrame();
                return Err(-1);
            }

            let row_bytes = (self.width * 4) as usize;
            let need = row_bytes * self.height as usize;
            let mut out = match reuse {
                Some(b) if b.len() == need => b,
                _ => vec![0u8; need],
            };
            let src_ptr = mapped.pData as *const u8;
            let pitch = mapped.RowPitch as usize;

            for y in 0..self.height as usize {
                let src_row = std::slice::from_raw_parts(src_ptr.add(y * pitch), row_bytes);
                let dst_row = &mut out[y * row_bytes..(y + 1) * row_bytes];
                dst_row.copy_from_slice(src_row);
            }

            self.context.Unmap(&dst_res, 0);
            let _ = self.dupl.ReleaseFrame();
            Ok(Some(out))
        }
    }
}

impl GdiState {
    fn new() -> Result<Self, String> {
        unsafe {
            let width = GetSystemMetrics(SM_CXSCREEN).max(1) as u32;
            let height = GetSystemMetrics(SM_CYSCREEN).max(1) as u32;
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                return Err("GetDC(NULL) failed".to_string());
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_invalid() {
                ReleaseDC(None, screen_dc);
                return Err("CreateCompatibleDC failed".to_string());
            }

            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32), // top-down
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
            let bitmap = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, None, 0)
                .map_err(|e| format!("CreateDIBSection: {e}"))?;
            ReleaseDC(None, screen_dc);

            if bitmap.is_invalid() || bits.is_null() {
                let _ = DeleteDC(mem_dc);
                return Err("CreateDIBSection returned null".to_string());
            }
            SelectObject(mem_dc, bitmap);

            Ok(Self {
                mem_dc,
                bitmap,
                bits: bits as *mut u8,
                width,
                height,
            })
        }
    }

    fn capture(&mut self, reuse: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                return Err("GetDC failed".to_string());
            }
            let ok = BitBlt(
                self.mem_dc,
                0,
                0,
                self.width as i32,
                self.height as i32,
                screen_dc,
                0,
                0,
                SRCCOPY,
            );
            ReleaseDC(None, screen_dc);
            ok.map_err(|e| format!("BitBlt failed: {e}"))?;

            let byte_len = (self.width as usize) * (self.height as usize) * 4;
            let slice = std::slice::from_raw_parts(self.bits, byte_len);
            match reuse {
                Some(mut b) if b.len() == byte_len => {
                    b.copy_from_slice(slice);
                    Ok(b)
                }
                _ => Ok(slice.to_vec()),
            }
        }
    }
}

/// Win32 SendInput + UTF-16 clipboard backend with RAII held-key tracking.
pub struct WindowsInput {
    held_vks: Mutex<HashSet<u16>>,
    held_buttons: Mutex<HashSet<String>>,
}

impl WindowsInput {
    pub fn new() -> Self {
        Self {
            held_vks: Mutex::new(HashSet::new()),
            held_buttons: Mutex::new(HashSet::new()),
        }
    }

    fn normalize_xy(x: i32, y: i32) -> (i32, i32) {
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

    fn send_mouse(flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS, x: i32, y: i32, data: u32) {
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
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe {
            SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
        }
    }

    fn send_vk(vk: u16, down: bool) {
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
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe {
            SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
        }
    }
}

impl Drop for WindowsInput {
    fn drop(&mut self) {
        self.release_all_held();
    }
}

impl InputBackend for WindowsInput {
    fn get_cursor_pos(&self) -> (i32, i32) {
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
        // Check both currently-down (0x8000) and tapped-since-last-query (0x0001).
        unsafe { (GetAsyncKeyState(VK_ESCAPE.0 as i32) as u16 & 0x8001) != 0 }
    }

    fn drain_escape_latch(&self) {
        unsafe {
            let _ = GetAsyncKeyState(VK_ESCAPE.0 as i32);
        }
    }

    fn virtual_screen_bounds(&self) -> Rect {
        unsafe {
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1) as u32;
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1) as u32;
            Rect::new(vx, vy, vw, vh)
        }
    }

    fn move_mouse(&self, x: i32, y: i32) -> Result<(), String> {
        Self::send_mouse(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, x, y, 0);
        Ok(())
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
        Self::send_mouse(flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, x, y, 0);
        Ok(())
    }

    fn click(&self, x: i32, y: i32, button: &str, count: u32) -> Result<(), String> {
        self.move_mouse(x, y)?;
        let (down_flag, up_flag) = match button {
            "right" => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            "middle" => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
            _ => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
        };
        for i in 0..count.max(1) {
            Self::send_mouse(down_flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, x, y, 0);
            Self::send_mouse(up_flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, x, y, 0);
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
        );
        Ok(())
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
                        dwExtraInfo: 0,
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
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        if !inputs.is_empty() {
            unsafe {
                SendInput(&inputs, std::mem::size_of::<INPUT>() as i32);
            }
        }
        Ok(())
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
            Self::send_vk(vk, true);
        }
        std::thread::sleep(Duration::from_millis(12));
        for &vk in vks.iter().rev() {
            Self::send_vk(vk, false);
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
        Self::send_vk(vk, down);
        Ok(())
    }

    fn get_clipboard_text(&self) -> Result<String, String> {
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
                        let _ = SetClipboardData(
                            CF_UNICODETEXT_U32,
                            windows::Win32::Foundation::HANDLE(hmem.0),
                        );
                    }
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
            Self::send_vk(vk, false);
        }
        let buttons: Vec<String> = self.held_buttons.lock().drain().collect();
        let (x, y) = self.get_cursor_pos();
        for btn in buttons {
            let flag = match btn.as_str() {
                "right" => MOUSEEVENTF_RIGHTUP,
                "middle" => MOUSEEVENTF_MIDDLEUP,
                _ => MOUSEEVENTF_LEFTUP,
            };
            Self::send_mouse(flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, x, y, 0);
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
        s if s.len() == 1 => {
            let b = s.as_bytes()[0].to_ascii_uppercase();
            b as u16
        }
        other => return Err(format!("Unsupported key token: '{other}'")),
    };
    Ok(vk)
}

/// Win32 Window + UI Automation backend.
pub struct WindowsA11y;

impl WindowsA11y {
    pub fn new() -> Self {
        Self
    }

    fn find_window(&self, app: &str) -> Option<WindowInfo> {
        let needle = app.to_lowercase();
        let wins = self.list_windows();
        wins.into_iter().find(|w| {
            w.title.to_lowercase().contains(&needle)
                || w.process_name.to_lowercase().contains(&needle)
        })
    }
}

impl A11yBackend for WindowsA11y {
    fn foreground_hwnd_id(&self) -> u64 {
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
            let list = &mut *(data.0 as *mut Vec<DisplayInfo>);
            let mut mi = MONITORINFOEXW::default();
            mi.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
            if GetMonitorInfoW(hmon, &mut mi.monitorInfo).as_bool() {
                let r = mi.monitorInfo.rcMonitor;
                let w = (r.right - r.left).max(0) as u32;
                let h = (r.bottom - r.top).max(0) as u32;
                let end = mi
                    .szDevice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(mi.szDevice.len());
                let name = String::from_utf16_lossy(&mi.szDevice[..end]);
                list.push(DisplayInfo {
                    index: list.len(),
                    name,
                    width: w,
                    height: h,
                    scale_factor: 1.0,
                    is_primary: (mi.monitorInfo.dwFlags & 1) != 0,
                });
            }
            BOOL(1)
        }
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
        struct EnumCtx {
            fg_hwnd: isize,
            out: Vec<WindowInfo>,
        }
        unsafe extern "system" fn win_cb(hwnd: HWND, data: LPARAM) -> BOOL {
            let ctx = &mut *(data.0 as *mut EnumCtx);
            if !IsWindowVisible(hwnd).as_bool() {
                return BOOL(1);
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return BOOL(1);
            }
            let mut buf = vec![0u16; (len + 1) as usize];
            let copied = GetWindowTextW(hwnd, &mut buf);
            if copied <= 0 {
                return BOOL(1);
            }
            let title = String::from_utf16_lossy(&buf[..copied as usize]);
            if title == "Program Manager" || title == "MachDive HUD" {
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
                let _ = windows::Win32::UI::WindowsAndMessaging::GetWindowRect(hwnd, &mut rect);
            }
            let w = (rect.right - rect.left).max(0) as u32;
            let h = (rect.bottom - rect.top).max(0) as u32;
            if w < 10 || h < 10 {
                return BOOL(1);
            }

            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            let proc_name = query_process_name(pid);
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
            BOOL(1)
        }

        let fg = unsafe { GetForegroundWindow().0 as isize };
        let mut ctx = EnumCtx {
            fg_hwnd: fg,
            out: Vec::new(),
        };
        unsafe {
            let _ = EnumWindows(Some(win_cb), LPARAM(&mut ctx as *mut EnumCtx as isize));
        }
        ctx.out
    }

    fn list_elements(&self, app_filter: Option<&str>, max_items: usize) -> Vec<UiElement> {
        let max_items = max_items.clamp(1, 100);
        let mut out = Vec::new();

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
                    auto.GetRootElement().ok()
                }
            } else {
                let fg = GetForegroundWindow();
                if !fg.is_invalid() {
                    auto.ElementFromHandle(fg).ok()
                } else {
                    auto.GetRootElement().ok()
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
        unsafe {
            let _ = ShowWindow(HWND(win.id as *mut std::ffi::c_void), SW_MINIMIZE);
        }
        Ok(())
    }

    fn maximize_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        unsafe {
            let _ = ShowWindow(HWND(win.id as *mut std::ffi::c_void), SW_MAXIMIZE);
        }
        Ok(())
    }

    fn restore_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
        unsafe {
            let _ = ShowWindow(HWND(win.id as *mut std::ffi::c_void), SW_RESTORE);
        }
        Ok(())
    }

    fn close_window(&self, app: &str) -> Result<(), String> {
        let win = self
            .find_window(app)
            .ok_or_else(|| format!("Window matching '{app}' not found"))?;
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

unsafe fn walk_uia(
    el: &IUIAutomationElement,
    cond: &windows::Win32::UI::Accessibility::IUIAutomationCondition,
    depth: usize,
    max_depth: usize,
    max_items: usize,
    out: &mut Vec<UiElement>,
) {
    if out.len() >= max_items || depth > max_depth {
        return;
    }

    if depth > 0 {
        if let Ok(rect) = el.CurrentBoundingRectangle() {
            let w = (rect.right - rect.left).max(0) as u32;
            let h = (rect.bottom - rect.top).max(0) as u32;
            if w > 4 && h > 4 {
                let name = el
                    .GetCurrentPropertyValue(UIA_NamePropertyId)
                    .ok()
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let ctype = el
                    .GetCurrentPropertyValue(UIA_ControlTypePropertyId)
                    .ok()
                    .and_then(|v| i32::try_from(&v).ok())
                    .unwrap_or(0);
                let role = uia_role_name(ctype);
                if !name.is_empty() || matches!(role, "Button" | "Edit" | "MenuItem" | "CheckBox" | "TabItem") {
                    let bounds = Rect::new(rect.left, rect.top, w, h);
                    let is_focused = el.CurrentHasKeyboardFocus().map(|b| b.as_bool()).unwrap_or(false);
                    let is_enabled = el.CurrentIsEnabled().map(|b| b.as_bool()).unwrap_or(true);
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

    if let Ok(children) = el.FindAll(TreeScope_Children, cond) {
        if let Ok(len) = children.Length() {
            for i in 0..len.min(48) {
                if out.len() >= max_items {
                    break;
                }
                if let Ok(child) = children.GetElement(i) {
                    walk_uia(&child, cond, depth + 1, max_depth, max_items, out);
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
        let _ = windows::Win32::Foundation::CloseHandle(handle);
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

/// Transparent click-through topmost Win32 desktop HUD overlay (MachHUD).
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

static HUD_STATE: std::sync::OnceLock<Arc<Mutex<HudPaintState>>> = std::sync::OnceLock::new();

impl WindowsHud {
    pub fn new(initial_enabled: bool) -> Self {
        let enabled = Arc::new(AtomicBool::new(initial_enabled));
        let (tx, rx) = unbounded::<HudMsg>();
        let state = HUD_STATE
            .get_or_init(|| Arc::new(Mutex::new(HudPaintState::default())))
            .clone();
        state.lock().enabled = initial_enabled;

        std::thread::spawn(move || unsafe {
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
            let hwnd = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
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
            );
            let Ok(hwnd) = hwnd else { return; };
            let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 0, LWA_COLORKEY);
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
                            let _ = ShowWindow(hwnd, if en { SW_SHOWNA } else { windows::Win32::UI::WindowsAndMessaging::SW_HIDE });
                        }
                        HudMsg::Annotate { rect, label, expires_at } => {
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
}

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
                    let _ = InvalidateRect(hwnd, None, BOOL(1));
                }
            }
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let black_brush = CreateSolidBrush(COLORREF(0));
            let full_rect = RECT {
                left: 0,
                top: 0,
                right: GetSystemMetrics(SM_CXSCREEN),
                bottom: GetSystemMetrics(SM_CYSCREEN),
            };
            windows::Win32::Graphics::Gdi::FillRect(hdc, &full_rect, black_brush);
            let _ = DeleteObject(black_brush);

            if let Some(st) = HUD_STATE.get() {
                let guard = st.lock();
                if guard.enabled {
                    let cyan_pen = CreatePen(PS_SOLID, 2, COLORREF(0x00FFE500)); // BGR cyan
                    let gold_pen = CreatePen(PS_SOLID, 2, COLORREF(0x0000D6FF)); // BGR gold
                    let null_brush = GetStockObject(NULL_BRUSH);
                    SelectObject(hdc, null_brush);
                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, COLORREF(0x00FFE500));

                    SelectObject(hdc, cyan_pen);
                    for (r, label, _) in &guard.boxes {
                        let _ = windows::Win32::Graphics::Gdi::Rectangle(
                            hdc,
                            r.x,
                            r.y,
                            r.x + r.w as i32,
                            r.y + r.h as i32,
                        );
                        if !label.is_empty() {
                            let mut wide: Vec<u16> = label.encode_utf16().collect();
                            let mut tr = RECT {
                                left: r.x + 4,
                                top: (r.y - 22).max(2),
                                right: r.x + 360,
                                bottom: (r.y - 2).max(22),
                            };
                            DrawTextW(hdc, &mut wide, &mut tr, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
                        }
                    }

                    SelectObject(hdc, gold_pen);
                    for (x, y, _) in &guard.ripples {
                        let _ = windows::Win32::Graphics::Gdi::Ellipse(
                            hdc,
                            x - 16,
                            y - 16,
                            x + 16,
                            y + 16,
                        );
                    }

                    let _ = DeleteObject(cyan_pen);
                    let _ = DeleteObject(gold_pen);
                }
            }
            let _ = full_rect.right;
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_DESTROY => LRESULT(0),
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
