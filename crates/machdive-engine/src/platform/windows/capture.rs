use crate::platform::{CaptureBackend, CaptureOptions, CaptureOutcome};
use std::time::{Duration, Instant};
use windows::core::Interface;
use windows::Graphics::Capture::{
    Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Win32::Foundation::{BOOL, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_UNKNOWN};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter, IDXGIDevice, IDXGIFactory1, IDXGIOutput1,
    IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, EnumDisplayMonitors,
    GetDC, GetMonitorInfoW, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HBITMAP, HDC, HMONITOR, MONITORINFO, SRCCOPY,
};
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

/// Captures frames using persistent Windows.Graphics.Capture (WGC 60 FPS GPU pool),
/// falling back to DXGI Desktop Duplication and then persistent GDI DIBSection.
pub struct WindowsCapturer {
    display_index: usize,
    hide_wgc_border: bool,
    wgc: Option<WgcState>,
    dxgi: Option<DxgiState>,
    gdi: Option<GdiState>,
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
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
    hmon: HMONITOR,
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
    border_hidden: bool,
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
    hmon: HMONITOR,
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
}

struct GdiState {
    mem_dc: HDC,
    bitmap: HBITMAP,
    bits: *mut u8,
    hmon: Option<HMONITOR>,
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
}

// SAFETY: WindowsCapturer and all inner D3D11/WinRT/GDI handles are owned exclusively by
// a single capture thread at a time (never accessed concurrently across threads).
unsafe impl Send for WindowsCapturer {}
// SAFETY: WgcState owns its D3D11 device/context/pool/session and is only used from one thread.
unsafe impl Send for WgcState {}
// SAFETY: DxgiState owns its D3D11 device/context/duplication and is only used from one thread.
unsafe impl Send for DxgiState {}
// SAFETY: GdiState owns its memory DC and DIBSection exclusively and frees them on Drop.
unsafe impl Send for GdiState {}

impl Drop for GdiState {
    fn drop(&mut self) {
        // SAFETY: Both handles were created by GdiState::new and are released exactly once.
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
    pub fn new_with_options(opts: CaptureOptions) -> Result<Self, String> {
        let display_index = opts.display_index;
        let hide_wgc_border = opts.hide_wgc_border;
        if let Ok(wgc) = WgcState::new(display_index, hide_wgc_border) {
            let (w, h, ox, oy) = (wgc.width, wgc.height, wgc.origin_x, wgc.origin_y);
            return Ok(Self {
                display_index,
                hide_wgc_border,
                wgc: Some(wgc),
                dxgi: None,
                gdi: None,
                width: w,
                height: h,
                origin_x: ox,
                origin_y: oy,
                last_wgc_retry: None,
            });
        }
        match DxgiState::new(display_index) {
            Ok(dxgi) => {
                let (w, h, ox, oy) = (dxgi.width, dxgi.height, dxgi.origin_x, dxgi.origin_y);
                Ok(Self {
                    display_index,
                    hide_wgc_border,
                    wgc: None,
                    dxgi: Some(dxgi),
                    gdi: None,
                    width: w,
                    height: h,
                    origin_x: ox,
                    origin_y: oy,
                    last_wgc_retry: Some(Instant::now()),
                })
            }
            Err(_) => {
                let gdi = GdiState::new(display_index)?;
                let (w, h, ox, oy) = (gdi.width, gdi.height, gdi.origin_x, gdi.origin_y);
                Ok(Self {
                    display_index,
                    hide_wgc_border,
                    wgc: None,
                    dxgi: None,
                    gdi: Some(gdi),
                    width: w,
                    height: h,
                    origin_x: ox,
                    origin_y: oy,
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

    fn origin(&self) -> (i32, i32) {
        (self.origin_x, self.origin_y)
    }

    fn wgc_border_hidden(&self) -> bool {
        self.wgc.as_ref().map(|w| w.border_hidden).unwrap_or(false)
    }

    fn capture_frame(&mut self, timeout_ms: u32) -> Result<CaptureOutcome, String> {
        self.capture_frame_into(timeout_ms, None)
    }

    fn capture_frame_into(
        &mut self,
        timeout_ms: u32,
        mut reuse: Option<Vec<u8>>,
    ) -> Result<CaptureOutcome, String> {
        if self.wgc.is_none()
            && self
                .last_wgc_retry
                .map(|t| t.elapsed() >= Duration::from_secs(10))
                .unwrap_or(true)
        {
            self.last_wgc_retry = Some(Instant::now());
            if let Ok(wgc) = WgcState::new(self.display_index, self.hide_wgc_border) {
                self.width = wgc.width;
                self.height = wgc.height;
                self.origin_x = wgc.origin_x;
                self.origin_y = wgc.origin_y;
                self.wgc = Some(wgc);
            }
        }

        if let Some(wgc) = self.wgc.as_mut() {
            match wgc.acquire(timeout_ms, reuse.take()) {
                Ok(Some(bgra)) => {
                    self.width = wgc.width;
                    self.height = wgc.height;
                    self.origin_x = wgc.origin_x;
                    self.origin_y = wgc.origin_y;
                    return Ok(CaptureOutcome::Frame {
                        width: wgc.width,
                        height: wgc.height,
                        origin_x: wgc.origin_x,
                        origin_y: wgc.origin_y,
                        bgra,
                        backend: "wgc_gpu_60fps",
                    });
                }
                Ok(None) => return Ok(CaptureOutcome::Unchanged),
                Err(_) => {
                    self.wgc = WgcState::new(self.display_index, self.hide_wgc_border).ok();
                    self.last_wgc_retry = Some(Instant::now());
                }
            }
        }

        if let Some(dxgi) = self.dxgi.as_mut() {
            match dxgi.acquire(timeout_ms, reuse.take()) {
                Ok(Some(bgra)) => {
                    self.width = dxgi.width;
                    self.height = dxgi.height;
                    self.origin_x = dxgi.origin_x;
                    self.origin_y = dxgi.origin_y;
                    return Ok(CaptureOutcome::Frame {
                        width: dxgi.width,
                        height: dxgi.height,
                        origin_x: dxgi.origin_x,
                        origin_y: dxgi.origin_y,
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
            self.gdi = Some(GdiState::new(self.display_index)?);
        }
        let gdi_res = match self.gdi.as_mut() {
            Some(gdi) => gdi.capture(reuse.take()),
            None => return Err("No Windows capture backend available".to_string()),
        };
        let bgra = match gdi_res {
            Ok(b) => b,
            Err(_) => {
                // Rebuild GDI DIBSection once on monitor topology/DPI change.
                self.gdi = Some(GdiState::new(self.display_index)?);
                let gdi = self
                    .gdi
                    .as_mut()
                    .ok_or_else(|| "No Windows capture backend available".to_string())?;
                gdi.capture(reuse.take())?
            }
        };
        if let Some(gdi) = self.gdi.as_ref() {
            self.width = gdi.width;
            self.height = gdi.height;
            self.origin_x = gdi.origin_x;
            self.origin_y = gdi.origin_y;
            return Ok(CaptureOutcome::Frame {
                width: gdi.width,
                height: gdi.height,
                origin_x: gdi.origin_x,
                origin_y: gdi.origin_y,
                bgra,
                backend: "gdi_bitblt_dib",
            });
        }

        Err("No Windows capture backend available".to_string())
    }
}

impl WgcState {
    fn new(target_display: usize, hide_border: bool) -> Result<Self, String> {
        // SAFETY: All WinRT/D3D11/DXGI calls initialize valid COM/WinRT objects on this thread,
        // check errors via `?`, and store handles in RAII wrappers.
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
                // SAFETY: `data` points to the stack-local `Vec<HMONITOR>` valid for the duration of EnumDisplayMonitors.
                let list = unsafe { &mut *(data.0 as *mut Vec<HMONITOR>) };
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

            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let (origin_x, origin_y) = if GetMonitorInfoW(hmon, &mut mi).as_bool() {
                (mi.rcMonitor.left, mi.rcMonitor.top)
            } else {
                (0, 0)
            };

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
            let border_hidden = if hide_border {
                // On Windows 11 (21H2+), hides the yellow capture border; ignored on older builds.
                session.SetIsBorderRequired(false).is_ok()
            } else {
                false
            };
            session
                .StartCapture()
                .map_err(|e| format!("StartCapture: {e}"))?;

            let tex_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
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
                hmon,
                width,
                height,
                origin_x,
                origin_y,
                border_hidden,
            })
        }
    }

    fn acquire(
        &mut self,
        timeout_ms: u32,
        reuse: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `mi` is initialized with `cbSize`; `self.hmon` is checked via return value.
        if !unsafe { GetMonitorInfoW(self.hmon, &mut mi).as_bool() } {
            return Err("WGC monitor disconnected or invalidated".to_string());
        }
        let mon_w = (mi.rcMonitor.right - mi.rcMonitor.left).max(0) as u32;
        let mon_h = (mi.rcMonitor.bottom - mi.rcMonitor.top).max(0) as u32;
        if (mon_w > 0 && mon_w != self.width) || (mon_h > 0 && mon_h != self.height) {
            return Err("WGC monitor dimensions or DPI changed".to_string());
        }
        self.origin_x = mi.rcMonitor.left;
        self.origin_y = mi.rcMonitor.top;

        if let Ok(sz) = self._item.Size() {
            if sz.Width > 0
                && sz.Height > 0
                && (sz.Width as u32 != self.width || sz.Height as u32 != self.height)
            {
                return Err("WGC display dimensions changed".to_string());
            }
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        let mut latest_frame = None;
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
        let access: IDirect3DDxgiInterfaceAccess = surface
            .cast()
            .map_err(|e| format!("IDirect3DDxgiInterfaceAccess: {e}"))?;
        // SAFETY: `access` wraps a valid Direct3D11 capture surface backed by ID3D11Texture2D.
        let src_tex: ID3D11Texture2D = unsafe {
            access
                .GetInterface()
                .map_err(|e| format!("GetInterface<ID3D11Texture2D>: {e}"))?
        };

        // SAFETY: `self.staging` matches `src_tex` dimensions and BGRA format; we map strictly
        // for reading, copy row-by-row respecting `RowPitch`, and always unmap before returning.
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
        // SAFETY: Enumerates DXGI adapters/outputs and creates a matching D3D11 device and
        // staging texture owned by `Self`.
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
                    let origin_x = rect.left;
                    let origin_y = rect.top;
                    let width = (rect.right - rect.left).max(1) as u32;
                    let height = (rect.bottom - rect.top).max(1) as u32;

                    let mut device: Option<ID3D11Device> = None;
                    let mut context: Option<ID3D11DeviceContext> = None;
                    let base_adapter: IDXGIAdapter =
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
                    let output1: IDXGIOutput1 = output
                        .cast()
                        .map_err(|e| format!("IDXGIOutput1 cast: {e}"))?;
                    let dupl = output1
                        .DuplicateOutput(&device)
                        .map_err(|e| format!("DuplicateOutput: {e}"))?;

                    let tex_desc = D3D11_TEXTURE2D_DESC {
                        Width: width,
                        Height: height,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                        SampleDesc: DXGI_SAMPLE_DESC {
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
                        hmon: desc.Monitor,
                        width,
                        height,
                        origin_x,
                        origin_y,
                    });
                }
            }
            Err(format!("Display {target_display} not found via DXGI"))
        }
    }

    fn acquire(&mut self, timeout_ms: u32, reuse: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, i32> {
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `mi` is initialized with `cbSize`; return value guards stale/disconnected handles.
        if !unsafe { GetMonitorInfoW(self.hmon, &mut mi).as_bool() } {
            return Err(DXGI_ERROR_ACCESS_LOST.0);
        }
        let mon_w = (mi.rcMonitor.right - mi.rcMonitor.left).max(0) as u32;
        let mon_h = (mi.rcMonitor.bottom - mi.rcMonitor.top).max(0) as u32;
        if (mon_w > 0 && mon_w != self.width) || (mon_h > 0 && mon_h != self.height) {
            return Err(DXGI_ERROR_ACCESS_LOST.0);
        }
        self.origin_x = mi.rcMonitor.left;
        self.origin_y = mi.rcMonitor.top;

        // SAFETY: Acquires the next DXGI duplication frame, copies into the owned staging
        // texture, copies rows respecting `RowPitch`, unmaps, and releases the DXGI frame.
        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            if let Err(e) = self
                .dupl
                .AcquireNextFrame(timeout_ms, &mut frame_info, &mut resource)
            {
                let code = e.code().0;
                if code == DXGI_ERROR_WAIT_TIMEOUT.0 {
                    return Ok(None);
                }
                return Err(code);
            }

            let Some(res) = resource else {
                let _ = self.dupl.ReleaseFrame();
                return Ok(None);
            };

            let Ok(src_tex) = res.cast::<ID3D11Texture2D>() else {
                let _ = self.dupl.ReleaseFrame();
                return Err(-1);
            };

            let src_res: ID3D11Resource = src_tex.cast().map_err(|_| -1)?;
            let dst_res: ID3D11Resource = self.staging.cast().map_err(|_| -1)?;
            self.context.CopyResource(&dst_res, &src_res);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            if self
                .context
                .Map(&dst_res, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .is_err()
            {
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
    fn new(target_display: usize) -> Result<Self, String> {
        // SAFETY: Creates a memory DC and top-down 32-bit DIBSection matching the selected
        // display monitor; always releases the screen DC and cleans up handles on error or Drop.
        unsafe {
            let mut rects: Vec<(Option<HMONITOR>, i32, i32, u32, u32)> = Vec::new();
            unsafe extern "system" fn mon_rect_cb(
                hmon: HMONITOR,
                _hdc: HDC,
                _rect: *mut RECT,
                data: LPARAM,
            ) -> BOOL {
                // SAFETY: `data` points to stack-local `Vec` alive during EnumDisplayMonitors.
                let list =
                    unsafe { &mut *(data.0 as *mut Vec<(Option<HMONITOR>, i32, i32, u32, u32)>) };
                let mut mi = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                // SAFETY: `mi` is initialized with `cbSize`.
                if unsafe { GetMonitorInfoW(hmon, &mut mi).as_bool() } {
                    let r = mi.rcMonitor;
                    list.push((
                        Some(hmon),
                        r.left,
                        r.top,
                        (r.right - r.left).max(1) as u32,
                        (r.bottom - r.top).max(1) as u32,
                    ));
                }
                BOOL(1)
            }
            let _ = EnumDisplayMonitors(
                None,
                None,
                Some(mon_rect_cb),
                LPARAM(&mut rects as *mut Vec<(Option<HMONITOR>, i32, i32, u32, u32)> as isize),
            );
            let (hmon, origin_x, origin_y, width, height) = rects
                .get(target_display)
                .or_else(|| rects.first())
                .copied()
                .unwrap_or_else(|| {
                    (
                        None,
                        0,
                        0,
                        GetSystemMetrics(SM_CXSCREEN).max(1) as u32,
                        GetSystemMetrics(SM_CYSCREEN).max(1) as u32,
                    )
                });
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
                    biHeight: -(height as i32),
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
                hmon,
                width,
                height,
                origin_x,
                origin_y,
            })
        }
    }

    fn capture(&mut self, reuse: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
        if let Some(hm) = self.hmon {
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            // SAFETY: `mi` is initialized with `cbSize`; invalid monitor handles trigger rebuild.
            if !unsafe { GetMonitorInfoW(hm, &mut mi).as_bool() } {
                return Err("GDI monitor disconnected or invalidated".to_string());
            }
            let mon_w = (mi.rcMonitor.right - mi.rcMonitor.left).max(0) as u32;
            let mon_h = (mi.rcMonitor.bottom - mi.rcMonitor.top).max(0) as u32;
            if (mon_w > 0 && mon_w != self.width) || (mon_h > 0 && mon_h != self.height) {
                return Err("GDI monitor topology changed".to_string());
            }
            self.origin_x = mi.rcMonitor.left;
            self.origin_y = mi.rcMonitor.top;
        }
        // SAFETY: `self.bits` points to `width * height * 4` valid bytes owned by `self.bitmap`.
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
                self.origin_x,
                self.origin_y,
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
