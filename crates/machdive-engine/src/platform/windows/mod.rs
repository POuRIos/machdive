mod a11y;
mod capture;
pub mod hooks;
mod hud;
mod input;

pub use a11y::WindowsA11y;
pub use capture::WindowsCapturer;
pub use hud::WindowsHud;
pub use input::WindowsInput;

use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};

/// Enables per-monitor V2 DPI awareness so capture and input coordinates align 1:1.
pub fn init_dpi_awareness() {
    // SAFETY: Process-wide DPI awareness API takes a valid static handle constant;
    // failing on older builds or repeated calls is safely ignored.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}
