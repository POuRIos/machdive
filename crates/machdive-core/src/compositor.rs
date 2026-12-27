use crate::protocol::{ImageFormat, ObserveMode, Rect, UiElement};
use crate::ring_buffer::FrameSlot;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder, Rgb, RgbImage};
use parking_lot::{Condvar, Mutex};
use std::io::Cursor;
use std::sync::{Arc, OnceLock};

/// Result of compositing and encoding an observation image.
pub struct RenderedObservation {
    pub width: u32,
    pub height: u32,
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub foveal_crop_rect: Option<Rect>,
}

/// Translates virtual-desktop rectangles into frame-local coordinates relative to `(origin_x, origin_y)`.
pub fn rects_to_frame_local(rects: &[Rect], origin_x: i32, origin_y: i32) -> Vec<Rect> {
    rects
        .iter()
        .map(|r| r.to_frame_local(origin_x, origin_y))
        .collect()
}

/// Applies blocklist privacy masks expressed in global virtual-desktop coordinates to a frame
/// whose top-left pixel corresponds to `(origin_x, origin_y)`.
pub fn apply_privacy_masks_in_frame(
    bgra: &mut [u8],
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
    global_masks: &[Rect],
) {
    if global_masks.is_empty() || width == 0 || height == 0 {
        return;
    }
    let local = rects_to_frame_local(global_masks, origin_x, origin_y);
    apply_privacy_masks(bgra, width, height, &local);
}

/// Applies allowlist privacy masking expressed in global virtual-desktop coordinates to a frame
/// whose top-left pixel corresponds to `(origin_x, origin_y)`.
pub fn apply_allowlist_mask_in_frame(
    bgra: &mut [u8],
    width: u32,
    height: u32,
    origin_x: i32,
    origin_y: i32,
    global_allowed: &[Rect],
) {
    if width == 0 || height == 0 {
        return;
    }
    let local = rects_to_frame_local(global_allowed, origin_x, origin_y);
    apply_allowlist_mask(bgra, width, height, &local);
}

const MASK_PIXEL: [u8; 4] = [12, 14, 18, 255];

#[inline]
fn fill_mask_span(bgra: &mut [u8], row: usize, x0: usize, x1: usize) {
    let start = row + x0 * 4;
    let end = (row + x1 * 4).min(bgra.len());
    if start >= end {
        return;
    }
    for px in bgra[start..end].as_chunks_mut::<4>().0 {
        *px = MASK_PIXEL;
    }
}

/// Zeroes out pixels in `bgra` inside any privacy-masked rectangle (in-place in RAM).
pub fn apply_privacy_masks(bgra: &mut [u8], width: u32, height: u32, masks: &[Rect]) {
    if masks.is_empty() || width == 0 || height == 0 {
        return;
    }
    let stride = width as usize * 4;
    for raw_rect in masks {
        let r = raw_rect.clamp_to(width, height);
        if r.w == 0 || r.h == 0 {
            continue;
        }
        let x0 = r.x as usize;
        let x1 = x0 + r.w as usize;
        let y0 = r.y as usize;
        let y1 = y0 + r.h as usize;
        for y in y0..y1 {
            fill_mask_span(bgra, y * stride, x0, x1);
        }
    }
}

/// Blacks out every pixel in `bgra` outside the union of `allowed_rects` (allowlist privacy mode).
pub fn apply_allowlist_mask(bgra: &mut [u8], width: u32, height: u32, allowed_rects: &[Rect]) {
    if width == 0 || height == 0 {
        return;
    }
    let clamped: Vec<(usize, usize, usize, usize)> = allowed_rects
        .iter()
        .map(|r| r.clamp_to(width, height))
        .filter(|r| r.w > 0 && r.h > 0)
        .map(|r| {
            let x0 = r.x as usize;
            let y0 = r.y as usize;
            (x0, x0 + r.w as usize, y0, y0 + r.h as usize)
        })
        .collect();

    let stride = width as usize * 4;
    let w_usize = width as usize;
    let h_usize = height as usize;

    // Fast path when nothing is allowlisted: mask the entire frame.
    if clamped.is_empty() {
        let end = (h_usize * stride).min(bgra.len());
        for px in bgra[..end].as_chunks_mut::<4>().0 {
            *px = MASK_PIXEL;
        }
        return;
    }

    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(clamped.len());
    for y in 0..h_usize {
        spans.clear();
        for &(x0, x1, y0, y1) in &clamped {
            if y >= y0 && y < y1 {
                spans.push((x0, x1));
            }
        }
        let row = y * stride;
        if spans.is_empty() {
            fill_mask_span(bgra, row, 0, w_usize);
            continue;
        }
        spans.sort_unstable_by_key(|s| s.0);
        let mut cursor_x = 0usize;
        for (sx0, sx1) in spans.iter().copied() {
            if sx0 > cursor_x {
                fill_mask_span(bgra, row, cursor_x, sx0.min(w_usize));
            }
            if sx1 > cursor_x {
                cursor_x = sx1;
            }
        }
        if cursor_x < w_usize {
            fill_mask_span(bgra, row, cursor_x, w_usize);
        }
    }
}

/// Fast 2x BGRA box/nearest downscaler (cuts raw video clip bytes by 4x).
pub fn downscale_bgra_half(bgra: &[u8], src_w: u32, src_h: u32) -> (Vec<u8>, u32, u32) {
    let dst_w = (src_w / 2).max(2) & !1;
    let dst_h = (src_h / 2).max(2) & !1;
    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return (out, dst_w, dst_h);
    }
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;
    for dy in 0..dst_h as usize {
        let srow = (dy * 2) * src_stride;
        let drow = dy * dst_stride;
        for dx in 0..dst_w as usize {
            let si = srow + (dx * 2) * 4;
            let di = drow + dx * 4;
            out[di] = bgra[si];
            out[di + 1] = bgra[si + 1];
            out[di + 2] = bgra[si + 2];
            out[di + 3] = bgra[si + 3];
        }
    }
    (out, dst_w, dst_h)
}

/// Fast BGRA-to-BGRA downscaler using a precomputed x-LUT and 4-byte pixel copies.
/// Enables direct SIMD JPEG encoding from BGRA without allocating or swizzling an `RgbImage`.
pub fn bgra_to_bgra_scaled(bgra: &[u8], src_w: u32, src_h: u32, scale: f32) -> (Vec<u8>, u32, u32) {
    let s = scale.clamp(0.1, 1.0);
    let dst_w = ((src_w as f32 * s).round() as u32).max(16);
    let dst_h = ((src_h as f32 * s).round() as u32).max(16);
    let dst_len = (dst_w as usize) * (dst_h as usize) * 4;
    let mut out = vec![0u8; dst_len];

    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return (out, dst_w, dst_h);
    }

    let src_w_u64 = src_w as u64;
    let src_h_u64 = src_h as u64;
    let dst_w_u64 = dst_w as u64;
    let dst_h_u64 = dst_h as u64;
    let max_sx = src_w_u64 - 1;
    let max_sy = src_h_u64 - 1;
    let stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;

    let mut x_offsets = Vec::with_capacity(dst_w as usize);
    for dx in 0..dst_w {
        let sx = ((dx as u64 * src_w_u64) / dst_w_u64).min(max_sx) as usize;
        x_offsets.push(sx * 4);
    }

    for dy in 0..dst_h as usize {
        let sy = ((dy as u64 * src_h_u64) / dst_h_u64).min(max_sy) as usize;
        let srow = &bgra[sy * stride..];
        let drow = &mut out[dy * dst_stride..(dy + 1) * dst_stride];
        for (dst_px, &soff) in drow.as_chunks_mut::<4>().0.iter_mut().zip(x_offsets.iter()) {
            dst_px.copy_from_slice(&srow[soff..soff + 4]);
        }
    }
    (out, dst_w, dst_h)
}

/// Encodes a BGRA buffer directly to JPEG using SIMD-accelerated `jpeg-encoder` without RGB swizzle.
pub fn checked_u16_dim(val: u32, label: &str) -> Result<u16, String> {
    u16::try_from(val).map_err(|_| format!("{label} ({val}) exceeds JPEG u16 limit (65535)"))
}

static JPEG_PARALLEL_FALLBACKS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
static INJECT_STITCH_FAILURE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Total number of times parallel JPEG encoding fell back to the direct encoder (M2).
pub fn jpeg_parallel_fallbacks() -> u64 {
    JPEG_PARALLEL_FALLBACKS.load(std::sync::atomic::Ordering::Relaxed)
}

fn encode_rgb_jpeg_direct(rgb: &[u8], width: u32, height: u32, quality: u8) -> Result<(Vec<u8>, String), String> {
    let w16 = checked_u16_dim(width, "JPEG width")?;
    let h16 = checked_u16_dim(height, "JPEG height")?;
    let mut buf = Vec::with_capacity(64 * 1024);
    let q = quality.clamp(35, 95);
    let mut enc = jpeg_encoder::Encoder::new(&mut buf, q);
    enc.set_sampling_factor(if q < 90 {
        jpeg_encoder::SamplingFactor::F_2_2
    } else {
        jpeg_encoder::SamplingFactor::F_1_1
    });
    enc.set_optimized_huffman_tables(false);
    enc.encode(rgb, w16, h16, jpeg_encoder::ColorType::Rgb)
        .map_err(|e| format!("jpeg rgb encode failed: {e}"))?;
    Ok((buf, "image/jpeg".to_string()))
}

fn encode_bgra_jpeg_direct(
    bgra: &[u8],
    width: u32,
    height: u32,
    quality: u8,
) -> Result<(Vec<u8>, String), String> {
    let w16 = checked_u16_dim(width, "JPEG width")?;
    let h16 = checked_u16_dim(height, "JPEG height")?;
    let mut buf = Vec::with_capacity(64 * 1024);
    let q = quality.clamp(35, 95);
    let mut encoder = jpeg_encoder::Encoder::new(&mut buf, q);
    encoder.set_sampling_factor(if q < 90 {
        jpeg_encoder::SamplingFactor::F_2_2
    } else {
        jpeg_encoder::SamplingFactor::F_1_1
    });
    encoder.set_optimized_huffman_tables(false);
    encoder
        .encode(bgra, w16, h16, jpeg_encoder::ColorType::Bgra)
        .map_err(|e| format!("jpeg bgra encode failed: {e}"))?;
    Ok((buf, "image/jpeg".to_string()))
}

fn parallel_jpeg_strips() -> usize {
    static STRIPS: OnceLock<usize> = OnceLock::new();
    *STRIPS.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8)
    })
}

thread_local! {
    static STRIP_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

type StripJob = Box<dyn FnOnce() + Send>;

struct StripPoolInner {
    state: Mutex<std::collections::VecDeque<StripJob>>,
    wake: Condvar,
}

fn global_strip_pool() -> &'static Arc<StripPoolInner> {
    static POOL: OnceLock<Arc<StripPoolInner>> = OnceLock::new();
    POOL.get_or_init(|| {
        let inner = Arc::new(StripPoolInner {
            state: Mutex::new(std::collections::VecDeque::with_capacity(32)),
            wake: Condvar::new(),
        });
        for i in 0..parallel_jpeg_strips().saturating_sub(1) {
            let worker = Arc::clone(&inner);
            let _ = std::thread::Builder::new()
                .name(format!("machdive-jpg-{i}"))
                .spawn(move || loop {
                    let job = {
                        let mut q = worker.state.lock();
                        while q.is_empty() {
                            worker.wake.wait(&mut q);
                        }
                        q.pop_front()
                    };
                    if let Some(f) = job {
                        f();
                    }
                });
        }
        inner
    })
}

fn run_parallel_strips<T, F>(count: usize, make_job: F) -> Result<Vec<T>, String>
where
    T: Send + 'static,
    F: Fn(usize) -> T + Send + Sync + 'static,
{
    struct RemainingGuard(Arc<(Mutex<usize>, Condvar)>);
    impl Drop for RemainingGuard {
        fn drop(&mut self) {
            let mut r = self.0 .0.lock();
            *r = r.saturating_sub(1);
            if *r == 0 {
                self.0 .1.notify_one();
            }
        }
    }

    let pool = global_strip_pool();
    type StripResultSlot<U> = Mutex<Option<Result<U, String>>>;
    let results: Arc<Vec<StripResultSlot<T>>> =
        Arc::new((0..count).map(|_| Mutex::new(None)).collect());
    let remaining = Arc::new((Mutex::new(count.saturating_sub(1)), Condvar::new()));
    let job_fn = Arc::new(make_job);

    if count > 1 {
        let mut q = pool.state.lock();
        for idx in 1..count {
            let res_c = Arc::clone(&results);
            let rem_c = Arc::clone(&remaining);
            let fn_c = Arc::clone(&job_fn);
            q.push_back(Box::new(move || {
                let _guard = RemainingGuard(rem_c);
                let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fn_c(idx)))
                    .map_err(|_| format!("parallel JPEG strip {idx} panicked"));
                *res_c[idx].lock() = Some(out);
            }));
        }
        drop(q);
        pool.wake.notify_all();
    }

    // Main thread executes strip 0 directly (zero extra wakeup latency).
    let out0 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job_fn(0)))
        .map_err(|_| "parallel JPEG strip 0 panicked".to_string());
    *results[0].lock() = Some(out0);

    if count > 1 {
        let mut r = remaining.0.lock();
        while *r > 0 {
            remaining.1.wait(&mut r);
        }
    }

    let mut collected = Vec::with_capacity(count);
    for (idx, slot) in results.iter().enumerate() {
        let res = slot
            .lock()
            .take()
            .unwrap_or_else(|| Err(format!("strip job {idx} result missing")))?;
        collected.push(res);
    }
    Ok(collected)
}

fn find_jpeg_sos_data_start(data: &[u8]) -> Result<usize, String> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return Err("Invalid JPEG SOI header".to_string());
    }
    let mut i = 2usize;
    while i + 1 < data.len() {
        if data[i] != 0xFF {
            return Err("Malformed JPEG marker alignment".to_string());
        }
        let marker = data[i + 1];
        if marker == 0xDA {
            if i + 4 > data.len() {
                return Err("Truncated JPEG SOS marker".to_string());
            }
            let seg_len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
            let start = i + 2 + seg_len;
            if start > data.len() {
                return Err("Truncated JPEG SOS payload".to_string());
            }
            return Ok(start);
        }
        if marker == 0xD9 {
            return Err("Encountered EOI before SOS".to_string());
        }
        if i + 4 > data.len() {
            return Err("Truncated JPEG marker length".to_string());
        }
        let seg_len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        if seg_len < 2 || i + 2 + seg_len > data.len() {
            return Err("Invalid JPEG marker length".to_string());
        }
        i += 2 + seg_len;
    }
    Err("JPEG SOS marker not found".to_string())
}

/// Stitches independent Baseline JPEG horizontal strips encoded with identical quantization,
/// Huffman tables, and `SamplingFactor` into a single valid ITU-T T.81 JPEG using `DRI`/`RSTm`.
fn stitch_dri_jpeg(
    strips: &[Vec<u8>],
    full_height: u16,
    restart_interval: u16,
) -> Result<Vec<u8>, String> {
    if strips.is_empty() {
        return Err("No JPEG strips to stitch".to_string());
    }
    if strips.len() == 1 {
        return Ok(strips[0].clone());
    }
    let s0 = &strips[0];
    if s0.len() < 4 || s0[0] != 0xFF || s0[1] != 0xD8 {
        return Err("Invalid first strip SOI header".to_string());
    }

    let total_est: usize = strips.iter().map(|s| s.len()).sum::<usize>() + 64;
    let mut out = Vec::with_capacity(total_est);
    out.extend_from_slice(&[0xFF, 0xD8]);

    let mut i = 2usize;
    let mut patched_sof = false;
    let mut sos_data_start0 = 0usize;
    while i + 1 < s0.len() {
        if s0[i] != 0xFF {
            return Err("Malformed marker in strip 0".to_string());
        }
        let marker = s0[i + 1];
        if i + 4 > s0.len() {
            return Err("Truncated marker in strip 0".to_string());
        }
        let seg_len = u16::from_be_bytes([s0[i + 2], s0[i + 3]]) as usize;
        let seg_end = i + 2 + seg_len;
        if seg_len < 2 || seg_end > s0.len() {
            return Err("Invalid marker length in strip 0".to_string());
        }

        if marker == 0xC0 {
            if seg_end < i + 7 {
                return Err("Truncated SOF0 segment".to_string());
            }
            let h_bytes = full_height.to_be_bytes();
            out.extend_from_slice(&s0[i..i + 5]);
            out.extend_from_slice(&h_bytes);
            out.extend_from_slice(&s0[i + 7..seg_end]);
            patched_sof = true;
            i = seg_end;
        } else if marker == 0xDA {
            let ri = restart_interval.to_be_bytes();
            out.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04, ri[0], ri[1]]);
            out.extend_from_slice(&s0[i..seg_end]);
            sos_data_start0 = seg_end;
            break;
        } else {
            out.extend_from_slice(&s0[i..seg_end]);
            i = seg_end;
        }
    }
    if !patched_sof || sos_data_start0 == 0 {
        return Err("Missing SOF0 or SOS marker in strip 0".to_string());
    }
    if s0.len() < sos_data_start0 + 2 || s0[s0.len() - 2] != 0xFF || s0[s0.len() - 1] != 0xD9 {
        return Err("Strip 0 missing trailing EOI".to_string());
    }
    out.extend_from_slice(&s0[sos_data_start0..s0.len() - 2]);

    for (k, strip) in strips.iter().enumerate().skip(1) {
        let start = find_jpeg_sos_data_start(strip)?;
        if strip.len() < start + 2
            || strip[strip.len() - 2] != 0xFF
            || strip[strip.len() - 1] != 0xD9
        {
            return Err(format!("Strip {k} missing trailing EOI"));
        }
        let rst = 0xD0u8 + (((k - 1) & 7) as u8);
        out.extend_from_slice(&[0xFF, rst]);
        out.extend_from_slice(&strip[start..strip.len() - 2]);
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    Ok(out)
}

struct StripPlan {
    sampling: jpeg_encoder::SamplingFactor,
    strips: Vec<(u32, u32)>,
    restart_interval: u16,
}

fn parallel_strip_plan(width: u32, height: u32, quality: u8) -> Option<StripPlan> {
    let q = quality.clamp(35, 95);
    let (sampling, mcu_size) = if q < 90 {
        (jpeg_encoder::SamplingFactor::F_2_2, 16u32)
    } else {
        (jpeg_encoder::SamplingFactor::F_1_1, 8u32)
    };
    if height < 128 || width == 0 || width > u16::MAX as u32 || height > u16::MAX as u32 {
        return None;
    }
    let mcu_cols = width.div_ceil(mcu_size);
    let mcu_rows = height.div_ceil(mcu_size);
    if mcu_rows < 2 {
        return None;
    }
    let num_strips = parallel_jpeg_strips().min(mcu_rows as usize);
    let rows_per_strip = mcu_rows.div_ceil(num_strips as u32);
    let restart_interval = rows_per_strip.checked_mul(mcu_cols)?;
    if restart_interval == 0 || restart_interval > u16::MAX as u32 {
        return None;
    }
    let mut strips = Vec::with_capacity(num_strips);
    let mut mcu_y = 0u32;
    while mcu_y < mcu_rows {
        let y0 = mcu_y * mcu_size;
        let y1 = ((mcu_y + rows_per_strip) * mcu_size).min(height);
        if y0 < y1 {
            strips.push((y0, y1));
        }
        mcu_y += rows_per_strip;
    }
    if strips.len() < 2 {
        return None;
    }
    let ri_u16 = u16::try_from(restart_interval).ok()?;
    Some(StripPlan {
        sampling,
        strips,
        restart_interval: ri_u16,
    })
}

fn encode_raw_strip(
    slice: &[u8],
    width: u32,
    height: u32,
    quality: u8,
    sampling: jpeg_encoder::SamplingFactor,
    color_type: jpeg_encoder::ColorType,
) -> Result<Vec<u8>, String> {
    let w16 = checked_u16_dim(width, "JPEG strip width")?;
    let h16 = checked_u16_dim(height, "JPEG strip height")?;
    let mut buf = Vec::with_capacity(32 * 1024);
    let mut enc = jpeg_encoder::Encoder::new(&mut buf, quality);
    enc.set_sampling_factor(sampling);
    enc.set_optimized_huffman_tables(false);
    enc.encode(slice, w16, h16, color_type)
        .map_err(|e| format!("jpeg strip encode failed: {e}"))?;
    Ok(buf)
}

/// Encodes a BGRA buffer to Baseline JPEG using 4-thread parallel `DRI`/`RST` strips (AVX2).
/// On strip worker or stitch error, increments `jpeg_parallel_fallbacks()` and falls back once
/// to the direct single-shot JPEG encoder (M2).
pub fn encode_bgra_jpeg_parallel(
    bgra: Arc<Vec<u8>>,
    width: u32,
    height: u32,
    quality: u8,
) -> Result<(Vec<u8>, String), String> {
    let _w16 = checked_u16_dim(width, "JPEG width")?;
    let h16 = checked_u16_dim(height, "JPEG height")?;
    let needed = (width as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| "BGRA buffer dimensions overflow".to_string())?;
    if bgra.len() < needed {
        return Err(format!(
            "BGRA buffer too small: got {} bytes, expected at least {needed} for {width}x{height}",
            bgra.len()
        ));
    }
    let q = quality.clamp(35, 95);
    let Some(StripPlan {
        sampling,
        strips,
        restart_interval: ri,
    }) = parallel_strip_plan(width, height, q)
    else {
        return encode_bgra_jpeg_direct(&bgra, width, height, q);
    };
    let stride = width as usize * 4;
    let strip_ranges = Arc::new(strips);
    let n = strip_ranges.len();
    let bgra_par = Arc::clone(&bgra);
    let par_res: Result<Vec<u8>, String> = (|| {
        let results = run_parallel_strips(n, move |idx| {
            let (y0, y1) = strip_ranges[idx];
            let start = y0 as usize * stride;
            let end = y1 as usize * stride;
            encode_raw_strip(
                &bgra_par[start..end],
                width,
                y1 - y0,
                q,
                sampling,
                jpeg_encoder::ColorType::Bgra,
            )
        })?;
        let mut encoded = Vec::with_capacity(n);
        for r in results {
            encoded.push(r?);
        }
        #[cfg(test)]
        if INJECT_STITCH_FAILURE.load(std::sync::atomic::Ordering::Acquire) {
            return Err("injected stitch failure".to_string());
        }
        stitch_dri_jpeg(&encoded, h16, ri)
    })();
    match par_res {
        Ok(stitched) => Ok((stitched, "image/jpeg".to_string())),
        Err(_) => {
            JPEG_PARALLEL_FALLBACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            encode_bgra_jpeg_direct(&bgra, width, height, q)
        }
    }
}

/// Encodes an RGB buffer to Baseline JPEG using 4-thread parallel `DRI`/`RST` strips (AVX2).
/// On strip worker or stitch error, increments `jpeg_parallel_fallbacks()` and falls back once
/// to the direct single-shot JPEG encoder (M2).
pub fn encode_rgb_jpeg_parallel(
    rgb: Arc<Vec<u8>>,
    width: u32,
    height: u32,
    quality: u8,
) -> Result<(Vec<u8>, String), String> {
    let _w16 = checked_u16_dim(width, "JPEG width")?;
    let h16 = checked_u16_dim(height, "JPEG height")?;
    let needed = (width as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(3))
        .ok_or_else(|| "RGB buffer dimensions overflow".to_string())?;
    if rgb.len() < needed {
        return Err(format!(
            "RGB buffer too small: got {} bytes, expected at least {needed} for {width}x{height}",
            rgb.len()
        ));
    }
    let q = quality.clamp(35, 95);
    let Some(StripPlan {
        sampling,
        strips,
        restart_interval: ri,
    }) = parallel_strip_plan(width, height, q)
    else {
        return encode_rgb_jpeg_direct(&rgb, width, height, q);
    };
    let stride = width as usize * 3;
    let strip_ranges = Arc::new(strips);
    let n = strip_ranges.len();
    let rgb_par = Arc::clone(&rgb);
    let par_res: Result<Vec<u8>, String> = (|| {
        let results = run_parallel_strips(n, move |idx| {
            let (y0, y1) = strip_ranges[idx];
            let start = y0 as usize * stride;
            let end = y1 as usize * stride;
            encode_raw_strip(
                &rgb_par[start..end],
                width,
                y1 - y0,
                q,
                sampling,
                jpeg_encoder::ColorType::Rgb,
            )
        })?;
        let mut encoded = Vec::with_capacity(n);
        for r in results {
            encoded.push(r?);
        }
        #[cfg(test)]
        if INJECT_STITCH_FAILURE.load(std::sync::atomic::Ordering::Acquire) {
            return Err("injected stitch failure".to_string());
        }
        stitch_dri_jpeg(&encoded, h16, ri)
    })();
    match par_res {
        Ok(stitched) => Ok((stitched, "image/jpeg".to_string())),
        Err(_) => {
            JPEG_PARALLEL_FALLBACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            encode_rgb_jpeg_direct(&rgb, width, height, q)
        }
    }
}

/// Fuses BGRA downscaling and 4-thread parallel `DRI`/`RST` Baseline JPEG encoding with zero
/// full-frame intermediate allocation. Returns `(jpeg_bytes, mime_type, dst_width, dst_height)`.
/// On strip worker or stitch error, increments `jpeg_parallel_fallbacks()` and falls back once
/// to the direct single-shot JPEG encoder (M2).
pub fn encode_bgra_scaled_jpeg_parallel(
    bgra: Arc<Vec<u8>>,
    src_w: u32,
    src_h: u32,
    scale: f32,
    quality: u8,
) -> Result<(Vec<u8>, String, u32, u32), String> {
    let s = scale.clamp(0.1, 1.0);
    let dst_w = ((src_w as f32 * s).round() as u32).max(16);
    let dst_h = ((src_h as f32 * s).round() as u32).max(16);
    let _dst_w16 = checked_u16_dim(dst_w, "JPEG scaled width")?;
    let dst_h16 = checked_u16_dim(dst_h, "JPEG scaled height")?;
    let q = quality.clamp(35, 95);
    let Some(StripPlan {
        sampling,
        strips,
        restart_interval: ri,
    }) = parallel_strip_plan(dst_w, dst_h, q)
    else {
        let (scaled, sw, sh) = bgra_to_bgra_scaled(&bgra, src_w, src_h, s);
        let (bytes, mime) = encode_bgra_jpeg_direct(&scaled, sw, sh, q)?;
        return Ok((bytes, mime, sw, sh));
    };
    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        let (scaled, sw, sh) = bgra_to_bgra_scaled(&bgra, src_w, src_h, s);
        let (bytes, mime) = encode_bgra_jpeg_direct(&scaled, sw, sh, q)?;
        return Ok((bytes, mime, sw, sh));
    }

    let src_w_u64 = src_w as u64;
    let src_h_u64 = src_h as u64;
    let dst_w_u64 = dst_w as u64;
    let dst_h_u64 = dst_h as u64;
    let max_sx = src_w_u64 - 1;
    let max_sy = src_h_u64 - 1;
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 4;

    let fast_half = (s - 0.5).abs() < 1e-4 && src_w >= dst_w * 2 && src_h >= dst_h * 2;
    let x_offsets = if fast_half {
        Arc::new(Vec::new())
    } else {
        let mut xo = Vec::with_capacity(dst_w as usize);
        for dx in 0..dst_w {
            let sx = ((dx as u64 * src_w_u64) / dst_w_u64).min(max_sx) as usize;
            xo.push(sx * 4);
        }
        Arc::new(xo)
    };
    let strip_ranges = Arc::new(strips);
    let n = strip_ranges.len();
    let bgra_par = Arc::clone(&bgra);

    let par_res: Result<Vec<u8>, String> = (|| {
        let results = run_parallel_strips(n, move |idx| {
            let (y0, y1) = strip_ranges[idx];
            let sh = (y1 - y0) as usize;
            let needed = sh * dst_stride;
            STRIP_SCRATCH.with(|cell| {
                let mut scratch = cell.borrow_mut();
                if scratch.len() < needed {
                    scratch.resize(needed, 0);
                }
                let buf = &mut scratch[..needed];
                if fast_half {
                    for row in 0..sh {
                        let dy = y0 as usize + row;
                        let sy = ((dy as u64 * src_h_u64) / dst_h_u64).min(max_sy) as usize;
                        let srow = &bgra_par[sy * src_stride..];
                        let drow = &mut buf[row * dst_stride..(row + 1) * dst_stride];
                        for (dx, dst_px) in drow.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                            let soff = dx * 8;
                            dst_px.copy_from_slice(&srow[soff..soff + 4]);
                        }
                    }
                } else {
                    for row in 0..sh {
                        let dy = y0 as usize + row;
                        let sy = ((dy as u64 * src_h_u64) / dst_h_u64).min(max_sy) as usize;
                        let srow = &bgra_par[sy * src_stride..];
                        let drow = &mut buf[row * dst_stride..(row + 1) * dst_stride];
                        for (dst_px, &soff) in
                            drow.as_chunks_mut::<4>().0.iter_mut().zip(x_offsets.iter())
                        {
                            dst_px.copy_from_slice(&srow[soff..soff + 4]);
                        }
                    }
                }
                encode_raw_strip(
                    buf,
                    dst_w,
                    sh as u32,
                    q,
                    sampling,
                    jpeg_encoder::ColorType::Bgra,
                )
            })
        })?;

        let mut encoded = Vec::with_capacity(n);
        for r in results {
            encoded.push(r?);
        }
        #[cfg(test)]
        if INJECT_STITCH_FAILURE.load(std::sync::atomic::Ordering::Acquire) {
            return Err("injected stitch failure".to_string());
        }
        stitch_dri_jpeg(&encoded, dst_h16, ri)
    })();

    match par_res {
        Ok(stitched) => Ok((stitched, "image/jpeg".to_string(), dst_w, dst_h)),
        Err(_) => {
            JPEG_PARALLEL_FALLBACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (scaled, sw, sh) = bgra_to_bgra_scaled(&bgra, src_w, src_h, s);
            let (bytes, mime) = encode_bgra_jpeg_direct(&scaled, sw, sh, q)?;
            Ok((bytes, mime, sw, sh))
        }
    }
}

/// Converts BGRA buffer to an `RgbImage` scaled by `scale` (fast precomputed x-LUT, direct slice write).
pub fn bgra_to_rgb_scaled(bgra: &[u8], src_w: u32, src_h: u32, scale: f32) -> RgbImage {
    let s = scale.clamp(0.1, 1.0);
    let dst_w = ((src_w as f32 * s).round() as u32).max(16);
    let dst_h = ((src_h as f32 * s).round() as u32).max(16);
    let dst_len = (dst_w as usize) * (dst_h as usize) * 3;
    let mut out = vec![0u8; dst_len];

    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return RgbImage::from_raw(dst_w, dst_h, out).unwrap();
    }

    let src_w_u64 = src_w as u64;
    let src_h_u64 = src_h as u64;
    let dst_w_u64 = dst_w as u64;
    let dst_h_u64 = dst_h as u64;
    let max_sx = src_w_u64 - 1;
    let max_sy = src_h_u64 - 1;
    let stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 3;

    // Precompute source byte offsets once per column to avoid per-pixel division in the inner loop.
    let mut x_offsets = Vec::with_capacity(dst_w as usize);
    for dx in 0..dst_w {
        let sx = ((dx as u64 * src_w_u64) / dst_w_u64).min(max_sx) as usize;
        x_offsets.push(sx * 4);
    }

    for dy in 0..dst_h as usize {
        let sy = ((dy as u64 * src_h_u64) / dst_h_u64).min(max_sy) as usize;
        let srow = &bgra[sy * stride..];
        let drow = &mut out[dy * dst_stride..(dy + 1) * dst_stride];
        for (dst_px, &soff) in drow.as_chunks_mut::<3>().0.iter_mut().zip(x_offsets.iter()) {
            dst_px[0] = srow[soff + 2];
            dst_px[1] = srow[soff + 1];
            dst_px[2] = srow[soff];
        }
    }
    RgbImage::from_raw(dst_w, dst_h, out).unwrap()
}

/// Extracts a 1:1 native-resolution RGB crop from a BGRA buffer using direct slice writes.
pub fn crop_bgra_to_rgb(bgra: &[u8], src_w: u32, src_h: u32, rect: Rect) -> RgbImage {
    let r = rect.clamp_to(src_w, src_h);
    let cw = r.w.max(1) as usize;
    let ch = r.h.max(1) as usize;
    let mut out = vec![0u8; cw * ch * 3];
    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return RgbImage::from_raw(cw as u32, ch as u32, out).unwrap();
    }
    let stride = src_w as usize * 4;
    let dst_stride = cw * 3;
    let rx = r.x as usize;
    let ry = r.y as usize;
    let max_sx = src_w as usize - 1;
    let max_sy = src_h as usize - 1;
    for dy in 0..ch {
        let sy = (ry + dy).min(max_sy);
        let srow = &bgra[sy * stride..];
        let drow = &mut out[dy * dst_stride..(dy + 1) * dst_stride];
        for dx in 0..cw {
            let sx = (rx + dx).min(max_sx);
            let si = sx * 4;
            let di = dx * 3;
            drow[di] = srow[si + 2];
            drow[di + 1] = srow[si + 1];
            drow[di + 2] = srow[si];
        }
    }
    RgbImage::from_raw(cw as u32, ch as u32, out).unwrap()
}

/// Extracts a 1:1 native-resolution packed BGRA crop from a BGRA buffer using row `copy_from_slice`.
pub fn crop_bgra_packed(bgra: &[u8], src_w: u32, src_h: u32, rect: Rect) -> (Vec<u8>, u32, u32) {
    let r = rect.clamp_to(src_w, src_h);
    let cw = r.w.max(1) as usize;
    let ch = r.h.max(1) as usize;
    let mut out = vec![0u8; cw * ch * 4];
    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return (out, cw as u32, ch as u32);
    }
    let src_stride = src_w as usize * 4;
    let dst_stride = cw * 4;
    let rx = r.x as usize;
    let ry = r.y as usize;
    let max_sy = src_h as usize - 1;
    let row_bytes = (src_w as usize - rx).min(cw) * 4;
    for dy in 0..ch {
        let sy = (ry + dy).min(max_sy);
        let src_start = sy * src_stride + rx * 4;
        let dst_start = dy * dst_stride;
        out[dst_start..dst_start + row_bytes]
            .copy_from_slice(&bgra[src_start..src_start + row_bytes]);
    }
    (out, cw as u32, ch as u32)
}

/// Extracts and nearest-neighbor downscales a region directly from a BGRA buffer into an `RgbImage`
/// without allocating a full-resolution intermediate crop or calling `imageops::resize`.
pub fn crop_bgra_to_rgb_scaled(
    bgra: &[u8],
    src_w: u32,
    src_h: u32,
    rect: Rect,
    scale: f32,
) -> RgbImage {
    let r = rect.clamp_to(src_w, src_h);
    let s = scale.clamp(0.25, 1.0);
    let cw = r.w.max(1);
    let ch = r.h.max(1);
    let dst_w = ((cw as f32 * s).round() as u32).max(16).min(cw.max(16));
    let dst_h = ((ch as f32 * s).round() as u32).max(16).min(ch.max(16));
    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 3];
    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return RgbImage::from_raw(dst_w, dst_h, out).unwrap();
    }
    let src_stride = src_w as usize * 4;
    let dst_stride = dst_w as usize * 3;
    let rx = r.x as usize;
    let ry = r.y as usize;
    let max_sx = src_w as usize - 1;
    let max_sy = src_h as usize - 1;
    let cw_u64 = cw as u64;
    let ch_u64 = ch as u64;
    let dw_u64 = dst_w as u64;
    let dh_u64 = dst_h as u64;

    let mut x_offsets = Vec::with_capacity(dst_w as usize);
    for dx in 0..dst_w {
        let sx = (rx + ((dx as u64 * cw_u64) / dw_u64) as usize).min(max_sx);
        x_offsets.push(sx * 4);
    }

    for dy in 0..dst_h as usize {
        let sy = (ry + ((dy as u64 * ch_u64) / dh_u64) as usize).min(max_sy);
        let srow = &bgra[sy * src_stride..];
        let drow = &mut out[dy * dst_stride..(dy + 1) * dst_stride];
        for (dst_px, &soff) in drow.as_chunks_mut::<3>().0.iter_mut().zip(x_offsets.iter()) {
            dst_px[0] = srow[soff + 2];
            dst_px[1] = srow[soff + 1];
            dst_px[2] = srow[soff];
        }
    }
    RgbImage::from_raw(dst_w, dst_h, out).unwrap()
}

/// Renders a screen-coordinate Region of Interest (ROI) directly from a redacted `FrameSlot`
/// for ultra-low-latency chart, orderbook, and DOM scanning.
pub fn render_region_observation(
    latest: &FrameSlot,
    region: Rect,
    scale: f32,
    quality: u8,
    format: ImageFormat,
    cursor: (i32, i32),
    draw_grid: bool,
) -> Result<RenderedObservation, String> {
    let local = region
        .to_frame_local(latest.origin_x, latest.origin_y)
        .clamp_to(latest.width, latest.height);
    if local.w == 0 || local.h == 0 {
        return Err("Requested ROI region is outside the captured display bounds".to_string());
    }
    let local_cursor = (
        cursor
            .0
            .saturating_sub(latest.origin_x)
            .saturating_sub(local.x),
        cursor
            .1
            .saturating_sub(latest.origin_y)
            .saturating_sub(local.y),
    );
    let cursor_inside = local_cursor.0 >= 0
        && local_cursor.0 < local.w as i32
        && local_cursor.1 >= 0
        && local_cursor.1 < local.h as i32;

    // Zero-swizzle packed BGRA + parallel SIMD JPEG fast path for clean ROI scans.
    if format == ImageFormat::Jpeg && !draw_grid && scale >= 0.99 && !cursor_inside {
        let (packed, width, height) =
            crop_bgra_packed(&latest.bgra, latest.width, latest.height, local);
        let (bytes, mime_type) =
            encode_bgra_jpeg_parallel(Arc::new(packed), width, height, quality)?;
        return Ok(RenderedObservation {
            width,
            height,
            mime_type,
            bytes,
            foveal_crop_rect: Some(local),
        });
    }

    let mut patch = if scale < 0.99 {
        crop_bgra_to_rgb_scaled(&latest.bgra, latest.width, latest.height, local, scale)
    } else {
        crop_bgra_to_rgb(&latest.bgra, latest.width, latest.height, local)
    };
    if draw_grid {
        let label = format!("ROI ({},{}) {}X{}", region.x, region.y, local.w, local.h);
        draw_label_badge(
            &mut patch,
            4,
            4,
            &label,
            Rgb([10, 14, 22]),
            Rgb([16, 185, 129]),
        );
    }
    if cursor_inside {
        draw_cursor_crosshair(
            &mut patch,
            local_cursor,
            local.w,
            local.h,
            Rgb([255, 214, 0]),
        );
    }
    let width = patch.width();
    let height = patch.height();
    let (bytes, mime_type) = match format {
        ImageFormat::Jpeg => {
            encode_rgb_jpeg_parallel(Arc::new(patch.into_raw()), width, height, quality)?
        }
        ImageFormat::Png => encode_rgb(&patch, format, quality)?,
    };
    Ok(RenderedObservation {
        width,
        height,
        mime_type,
        bytes,
        foveal_crop_rect: Some(local),
    })
}

/// Renders an observation image in the requested `ObserveMode`.
#[allow(clippy::too_many_arguments)]
pub fn render_observation(
    latest: &FrameSlot,
    filmstrip_slots: &[FrameSlot],
    mode: ObserveMode,
    scale: f32,
    quality: u8,
    format: ImageFormat,
    cursor: (i32, i32),
    elements: &[UiElement],
    draw_grid: bool,
    privacy_masks: &[Rect],
) -> Result<RenderedObservation, String> {
    let mut masked_latest_bgra;
    let latest_bgra: &[u8] = if privacy_masks.is_empty() {
        &latest.bgra
    } else {
        masked_latest_bgra = (*latest.bgra).clone();
        apply_privacy_masks(
            &mut masked_latest_bgra,
            latest.width,
            latest.height,
            privacy_masks,
        );
        &masked_latest_bgra
    };

    let local_cursor = (
        cursor.0.saturating_sub(latest.origin_x),
        cursor.1.saturating_sub(latest.origin_y),
    );
    let local_elements: Vec<UiElement> = elements
        .iter()
        .map(|el| {
            let mut copy = el.clone();
            copy.bounds = el.bounds.to_frame_local(latest.origin_x, latest.origin_y);
            copy.center = copy.bounds.center();
            copy
        })
        .collect();

    if mode == ObserveMode::Foveal && format == ImageFormat::Jpeg && privacy_masks.is_empty() {
        return render_foveal_bgra_fast(
            latest,
            scale,
            quality,
            local_cursor,
            &local_elements,
            draw_grid,
        );
    }

    let (canvas, foveal_crop_rect) = match mode {
        ObserveMode::TelemetryOnly => {
            return Ok(RenderedObservation {
                width: 0,
                height: 0,
                mime_type: "none".to_string(),
                bytes: Vec::new(),
                foveal_crop_rect: latest.diff.dirty_bbox,
            });
        }
        ObserveMode::Full => {
            let mut img = bgra_to_rgb_scaled(latest_bgra, latest.width, latest.height, scale);
            if draw_grid {
                draw_coord_grid(&mut img, latest.width, latest.height);
            }
            draw_cursor_crosshair(
                &mut img,
                local_cursor,
                latest.width,
                latest.height,
                Rgb([0, 229, 255]),
            );
            (img, None)
        }
        ObserveMode::Annotated => {
            let mut img = bgra_to_rgb_scaled(latest_bgra, latest.width, latest.height, scale);
            if draw_grid {
                draw_coord_grid(&mut img, latest.width, latest.height);
            }
            if let Some(bbox) = latest.diff.dirty_bbox {
                draw_scaled_rect(
                    &mut img,
                    bbox,
                    latest.width,
                    latest.height,
                    Rgb([0, 229, 255]),
                    2,
                );
            }
            draw_som_elements(&mut img, &local_elements, latest.width, latest.height);
            draw_cursor_crosshair(
                &mut img,
                local_cursor,
                latest.width,
                latest.height,
                Rgb([255, 214, 0]),
            );
            (img, latest.diff.dirty_bbox)
        }
        ObserveMode::DeltaPatch => {
            let crop_rect = select_delta_patch_rect(latest, local_cursor);
            let mut patch = crop_bgra_to_rgb(latest_bgra, latest.width, latest.height, crop_rect);
            let label = format!(
                "PATCH ({},{}) {}X{}",
                crop_rect.x, crop_rect.y, crop_rect.w, crop_rect.h
            );
            draw_label_badge(
                &mut patch,
                4,
                4,
                &label,
                Rgb([10, 14, 22]),
                Rgb([16, 185, 129]),
            );
            (patch, Some(crop_rect))
        }
        ObserveMode::Foveal => {
            // Left: compact 35% peripheral overview; Right: crisp 1:1 native-res crop of dirty_bbox (or cursor neighborhood)
            let overview_scale = scale.clamp(0.28, 0.45);
            let mut overview =
                bgra_to_rgb_scaled(latest_bgra, latest.width, latest.height, overview_scale);
            if draw_grid {
                draw_coord_grid(&mut overview, latest.width, latest.height);
            }

            let crop_rect = select_foveal_rect(latest, local_cursor);
            draw_scaled_rect(
                &mut overview,
                crop_rect,
                latest.width,
                latest.height,
                Rgb([0, 229, 255]),
                2,
            );
            draw_som_elements(&mut overview, &local_elements, latest.width, latest.height);
            draw_cursor_crosshair(
                &mut overview,
                local_cursor,
                latest.width,
                latest.height,
                Rgb([255, 214, 0]),
            );

            let mut fovea = crop_bgra_to_rgb(latest_bgra, latest.width, latest.height, crop_rect);
            // Draw header bar on foveal crop with exact screen origin
            let label = format!(
                "FOVEA 1:1 ({},{}) {}x{}",
                crop_rect.x, crop_rect.y, crop_rect.w, crop_rect.h
            );
            draw_label_badge(
                &mut fovea,
                6,
                6,
                &label,
                Rgb([10, 14, 22]),
                Rgb([0, 229, 255]),
            );

            let gap = 8u32;
            let out_w = overview.width() + gap + fovea.width();
            let out_h = overview.height().max(fovea.height());
            let mut composite = RgbImage::from_pixel(out_w, out_h, Rgb([11, 15, 23]));
            blit_rgb(&mut composite, &overview, 0, 0);
            blit_rgb(&mut composite, &fovea, overview.width() + gap, 0);

            (composite, Some(crop_rect))
        }
        ObserveMode::Filmstrip => {
            let slots: Vec<&FrameSlot> = if filmstrip_slots.is_empty() {
                vec![latest]
            } else {
                filmstrip_slots.iter().collect()
            };
            let tile_scale = 0.28f32;
            let gap = 6u32;
            let latest_ts = slots.last().map(|s| s.timestamp_us).unwrap_or(0);

            let mut tiles = Vec::with_capacity(slots.len());
            for (idx, slot) in slots.iter().enumerate() {
                let mut bgra_buf;
                let src_bgra: &[u8] = if privacy_masks.is_empty() {
                    &slot.bgra
                } else {
                    bgra_buf = (*slot.bgra).clone();
                    apply_privacy_masks(&mut bgra_buf, slot.width, slot.height, privacy_masks);
                    &bgra_buf
                };
                let mut tile = bgra_to_rgb_scaled(src_bgra, slot.width, slot.height, tile_scale);
                if let Some(bbox) = slot.diff.dirty_bbox {
                    draw_scaled_rect(
                        &mut tile,
                        bbox,
                        slot.width,
                        slot.height,
                        Rgb([0, 229, 255]),
                        2,
                    );
                }
                let dt_ms = latest_ts.saturating_sub(slot.timestamp_us) / 1000;
                let tag = if idx + 1 == slots.len() {
                    format!("LIVE #{}", slot.seq)
                } else {
                    format!("T-{}MS", dt_ms)
                };
                draw_label_badge(&mut tile, 6, 6, &tag, Rgb([10, 14, 22]), Rgb([0, 229, 255]));
                tiles.push(tile);
            }

            let total_w: u32 =
                tiles.iter().map(|t| t.width()).sum::<u32>() + gap * (tiles.len() as u32 - 1);
            let max_h: u32 = tiles.iter().map(|t| t.height()).max().unwrap_or(100);
            let mut strip = RgbImage::from_pixel(total_w.max(1), max_h.max(1), Rgb([11, 15, 23]));
            let mut x_off = 0u32;
            for tile in tiles {
                blit_rgb(&mut strip, &tile, x_off, 0);
                x_off += tile.width() + gap;
            }
            (strip, latest.diff.dirty_bbox)
        }
    };

    let width = canvas.width();
    let height = canvas.height();
    let (bytes, mime_type) = match (format, mode) {
        (ImageFormat::Jpeg, ObserveMode::Full | ObserveMode::Annotated | ObserveMode::Foveal) => {
            encode_rgb_jpeg_parallel(Arc::new(canvas.into_raw()), width, height, quality)?
        }
        _ => encode_rgb(&canvas, format, quality)?,
    };
    Ok(RenderedObservation {
        width,
        height,
        mime_type,
        bytes,
        foveal_crop_rect,
    })
}

#[inline]
fn put_bgra_px(buf: &mut [u8], w: u32, h: u32, x: i32, y: i32, color: [u8; 4]) {
    if x < 0 || y < 0 || x >= w as i32 || y >= h as i32 {
        return;
    }
    let idx = (y as usize * w as usize + x as usize) * 4;
    if idx + 4 <= buf.len() {
        buf[idx..idx + 4].copy_from_slice(&color);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_rect_outline_bgra(
    buf: &mut [u8],
    w: u32,
    h: u32,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    color: [u8; 4],
) {
    let wi = w as i32;
    let hi = h as i32;
    for x in x0.max(0)..=x1.min(wi - 1) {
        put_bgra_px(buf, w, h, x, y0, color);
        put_bgra_px(buf, w, h, x, y1, color);
    }
    for y in y0.max(0)..=y1.min(hi - 1) {
        put_bgra_px(buf, w, h, x0, y, color);
        put_bgra_px(buf, w, h, x1, y, color);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_scaled_rect_bgra(
    buf: &mut [u8],
    canvas_w: u32,
    canvas_h: u32,
    region_w: u32,
    region_h: u32,
    rect: Rect,
    screen_w: u32,
    screen_h: u32,
    color: [u8; 4],
    thickness: i32,
) {
    if screen_w == 0 || screen_h == 0 {
        return;
    }
    let sx = region_w as f32 / screen_w as f32;
    let sy = region_h as f32 / screen_h as f32;
    let x0 = (rect.x as f32 * sx).round() as i32;
    let y0 = (rect.y as f32 * sy).round() as i32;
    let x1 = ((rect.x + rect.w as i32) as f32 * sx).round() as i32;
    let y1 = ((rect.y + rect.h as i32) as f32 * sy).round() as i32;
    for t in 0..thickness {
        let rx0 = (x0 + t).clamp(0, region_w as i32 - 1);
        let rx1 = (x1 - t).clamp(0, region_w as i32 - 1);
        let ry0 = (y0 + t).clamp(0, canvas_h.min(region_h) as i32 - 1);
        let ry1 = (y1 - t).clamp(0, canvas_h.min(region_h) as i32 - 1);
        draw_rect_outline_bgra(buf, canvas_w, canvas_h, rx0, ry0, rx1, ry1, color);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_label_badge_bgra(
    buf: &mut [u8],
    canvas_w: u32,
    canvas_h: u32,
    x: u32,
    y: u32,
    text: &str,
    bg: [u8; 4],
    fg: [u8; 4],
) {
    let chars: Vec<char> = text.chars().take(42).collect();
    let box_w = (chars.len() as u32 * 4) + 4;
    let box_h = 9u32;
    for dy in 0..box_h {
        if y + dy >= canvas_h {
            break;
        }
        for dx in 0..box_w {
            if x + dx >= canvas_w {
                break;
            }
            put_bgra_px(
                buf,
                canvas_w,
                canvas_h,
                (x + dx) as i32,
                (y + dy) as i32,
                bg,
            );
        }
    }
    for (ci, ch) in chars.iter().enumerate() {
        let glyph = glyph_3x5(*ch);
        let cx = x + 2 + ci as u32 * 4;
        let cy = y + 2;
        for (row, bits) in glyph.iter().enumerate() {
            for col in 0..3 {
                if (bits >> (2 - col)) & 1 == 1 {
                    let px = cx + col;
                    let py = cy + row as u32;
                    if px < canvas_w && py < canvas_h {
                        put_bgra_px(buf, canvas_w, canvas_h, px as i32, py as i32, fg);
                    }
                }
            }
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn put_bgra_px_band(buf: &mut [u8], w: u32, y0: u32, y1: u32, x: i32, y: i32, color: [u8; 4]) {
    if x < 0 || x >= w as i32 || y < y0 as i32 || y >= y1 as i32 {
        return;
    }
    let local_y = (y - y0 as i32) as usize;
    let idx = (local_y * w as usize + x as usize) * 4;
    if idx + 4 <= buf.len() {
        buf[idx..idx + 4].copy_from_slice(&color);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_rect_outline_bgra_band(
    buf: &mut [u8],
    w: u32,
    y0: u32,
    y1: u32,
    x0: i32,
    ry0: i32,
    x1: i32,
    ry1: i32,
    color: [u8; 4],
) {
    let wi = w as i32;
    if ry0 >= y0 as i32 && ry0 < y1 as i32 {
        for x in x0.max(0)..=x1.min(wi - 1) {
            put_bgra_px_band(buf, w, y0, y1, x, ry0, color);
        }
    }
    if ry1 >= y0 as i32 && ry1 < y1 as i32 {
        for x in x0.max(0)..=x1.min(wi - 1) {
            put_bgra_px_band(buf, w, y0, y1, x, ry1, color);
        }
    }
    let sy0 = ry0.max(y0 as i32);
    let sy1 = ry1.min(y1 as i32 - 1);
    for y in sy0..=sy1 {
        put_bgra_px_band(buf, w, y0, y1, x0, y, color);
        put_bgra_px_band(buf, w, y0, y1, x1, y, color);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_scaled_rect_bgra_band(
    buf: &mut [u8],
    canvas_w: u32,
    canvas_h: u32,
    y0: u32,
    y1: u32,
    region_w: u32,
    region_h: u32,
    rect: Rect,
    screen_w: u32,
    screen_h: u32,
    color: [u8; 4],
    thickness: i32,
) {
    if screen_w == 0 || screen_h == 0 {
        return;
    }
    let sx = region_w as f32 / screen_w as f32;
    let sy = region_h as f32 / screen_h as f32;
    let x0 = (rect.x as f32 * sx).round() as i32;
    let ry0 = (rect.y as f32 * sy).round() as i32;
    let x1 = ((rect.x + rect.w as i32) as f32 * sx).round() as i32;
    let ry1 = ((rect.y + rect.h as i32) as f32 * sy).round() as i32;
    for t in 0..thickness {
        let rx0 = (x0 + t).clamp(0, region_w as i32 - 1);
        let rx1 = (x1 - t).clamp(0, region_w as i32 - 1);
        let clamped_y0 = (ry0 + t).clamp(0, canvas_h.min(region_h) as i32 - 1);
        let clamped_y1 = (ry1 - t).clamp(0, canvas_h.min(region_h) as i32 - 1);
        draw_rect_outline_bgra_band(
            buf, canvas_w, y0, y1, rx0, clamped_y0, rx1, clamped_y1, color,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_label_badge_bgra_band(
    buf: &mut [u8],
    canvas_w: u32,
    canvas_h: u32,
    y0: u32,
    y1: u32,
    x: u32,
    y: u32,
    text: &str,
    bg: [u8; 4],
    fg: [u8; 4],
) {
    let box_h = 9u32;
    if y + box_h <= y0 || y >= y1 {
        return;
    }
    let chars: Vec<char> = text.chars().take(42).collect();
    let box_w = (chars.len() as u32 * 4) + 4;
    for dy in 0..box_h {
        let py = y + dy;
        if py >= canvas_h || py >= y1 {
            break;
        }
        if py < y0 {
            continue;
        }
        for dx in 0..box_w {
            if x + dx >= canvas_w {
                break;
            }
            put_bgra_px_band(buf, canvas_w, y0, y1, (x + dx) as i32, py as i32, bg);
        }
    }
    for (ci, ch) in chars.iter().enumerate() {
        let glyph = glyph_3x5(*ch);
        let cx = x + 2 + ci as u32 * 4;
        let cy = y + 2;
        for (row, bits) in glyph.iter().enumerate() {
            let py = cy + row as u32;
            if py < y0 || py >= y1 || py >= canvas_h {
                continue;
            }
            for col in 0..3 {
                if (bits >> (2 - col)) & 1 == 1 {
                    let px = cx + col;
                    if px < canvas_w {
                        put_bgra_px_band(buf, canvas_w, y0, y1, px as i32, py as i32, fg);
                    }
                }
            }
        }
    }
}

/// Renders `ObserveMode::Foveal` directly into parallel thread-local BGRA strips and encodes
/// via ITU-T T.81 `DRI`/`RST` Baseline JPEG with zero full-frame intermediate allocations.
fn render_foveal_bgra_fast(
    latest: &FrameSlot,
    scale: f32,
    quality: u8,
    local_cursor: (i32, i32),
    local_elements: &[UiElement],
    draw_grid: bool,
) -> Result<RenderedObservation, String> {
    let ov_scale = scale.clamp(0.28, 0.45);
    let ov_w = ((latest.width as f32 * ov_scale).round() as u32).max(16);
    let ov_h = ((latest.height as f32 * ov_scale).round() as u32).max(16);
    let crop_rect = select_foveal_rect(latest, local_cursor);
    let crop_w = crop_rect.w.max(1);
    let crop_h = crop_rect.h.max(1);
    let gap = 8u32;
    let out_w = ov_w + gap + crop_w;
    let out_h = ov_h.max(crop_h);
    let q = quality.clamp(35, 95);

    if let Some(StripPlan {
        sampling,
        strips,
        restart_interval: ri,
    }) = parallel_strip_plan(out_w, out_h, q)
    {
        let bg_px: [u8; 4] = [23, 15, 11, 255]; // RGB(11, 15, 23) in BGRA
        let src_bgra = Arc::clone(&latest.bgra);
        let src_w = latest.width;
        let src_h = latest.height;
        let has_src =
            src_w > 0 && src_h > 0 && src_bgra.len() >= (src_w as usize * src_h as usize * 4);
        let src_w_u64 = src_w as u64;
        let src_h_u64 = src_h as u64;
        let ov_w_u64 = ov_w as u64;
        let ov_h_u64 = ov_h as u64;
        let max_sx = src_w_u64.saturating_sub(1);
        let max_sy = src_h_u64.saturating_sub(1);
        let src_stride = src_w as usize * 4;
        let dst_stride = out_w as usize * 4;
        let rx = crop_rect.x.max(0) as usize;
        let ry = crop_rect.y.max(0) as usize;
        let fovea_ox = (ov_w + gap) as usize * 4;
        let crop_row_bytes = if has_src {
            (crop_w as usize).min(src_w as usize - rx.min(src_w as usize)) * 4
        } else {
            0
        };

        let mut x_offsets = Vec::with_capacity(ov_w as usize);
        if has_src {
            for dx in 0..ov_w {
                let sx = ((dx as u64 * src_w_u64) / ov_w_u64).min(max_sx) as usize;
                x_offsets.push(sx * 4);
            }
        }
        let x_offsets = Arc::new(x_offsets);
        let elems_arc: Arc<Vec<UiElement>> =
            Arc::new(local_elements.iter().take(40).cloned().collect());
        let label = format!(
            "FOVEA 1:1 ({},{}) {}x{}",
            crop_rect.x, crop_rect.y, crop_rect.w, crop_rect.h
        );
        let label_arc = Arc::new(label);
        let strip_ranges = Arc::new(strips);
        let n = strip_ranges.len();

        let results = run_parallel_strips(n, move |idx| {
            let (y0, y1) = strip_ranges[idx];
            let sh = (y1 - y0) as usize;
            let needed = sh * dst_stride;
            STRIP_SCRATCH.with(|cell| {
                let mut scratch = cell.borrow_mut();
                if scratch.len() < needed {
                    scratch.resize(needed, 0);
                }
                let buf = &mut scratch[..needed];
                let ov_bytes = ov_w as usize * 4;
                let gap_end = (ov_w + gap) as usize * 4;
                for row in 0..sh {
                    let dy = y0 as usize + row;
                    let drow = &mut buf[row * dst_stride..(row + 1) * dst_stride];
                    if has_src && dy < ov_h as usize {
                        let sy = ((dy as u64 * src_h_u64) / ov_h_u64).min(max_sy) as usize;
                        let srow = &src_bgra[sy * src_stride..];
                        for (dst_px, &soff) in drow[..ov_bytes]
                            .as_chunks_mut::<4>()
                            .0
                            .iter_mut()
                            .zip(x_offsets.iter())
                        {
                            dst_px.copy_from_slice(&srow[soff..soff + 4]);
                        }
                    } else {
                        for px in drow[..ov_bytes].as_chunks_mut::<4>().0 {
                            *px = bg_px;
                        }
                    }
                    for px in drow[ov_bytes..gap_end].as_chunks_mut::<4>().0 {
                        *px = bg_px;
                    }
                    if has_src && dy < crop_h as usize && crop_row_bytes > 0 {
                        let sy = (ry + dy).min(src_h as usize - 1);
                        let s_off = sy * src_stride + rx * 4;
                        let f_end = fovea_ox + crop_row_bytes;
                        if s_off + crop_row_bytes <= src_bgra.len() && f_end <= drow.len() {
                            drow[fovea_ox..f_end]
                                .copy_from_slice(&src_bgra[s_off..s_off + crop_row_bytes]);
                        }
                        if f_end < drow.len() {
                            for px in drow[f_end..].as_chunks_mut::<4>().0 {
                                *px = bg_px;
                            }
                        }
                    } else {
                        for px in drow[gap_end..].as_chunks_mut::<4>().0 {
                            *px = bg_px;
                        }
                    }
                }

                if draw_grid {
                    let grid_bgra = [95, 75, 45, 255];
                    for step in 1..4 {
                        let gx = (ov_w * step) / 4;
                        let gy = (ov_h * step) / 4;
                        for y in (y0..y1.min(ov_h)).filter(|v| v % 4 == 0) {
                            put_bgra_px_band(
                                buf,
                                out_w,
                                y0,
                                y1,
                                gx.min(ov_w - 1) as i32,
                                y as i32,
                                grid_bgra,
                            );
                        }
                        if gy >= y0 && gy < y1 {
                            for x in (0..ov_w).step_by(4) {
                                put_bgra_px_band(
                                    buf,
                                    out_w,
                                    y0,
                                    y1,
                                    x as i32,
                                    gy.min(ov_h - 1) as i32,
                                    grid_bgra,
                                );
                            }
                        }
                        let sx = (src_w * step) / 4;
                        let sy = (src_h * step) / 4;
                        draw_label_badge_bgra_band(
                            buf,
                            out_w,
                            out_h,
                            y0,
                            y1,
                            gx.saturating_sub(14),
                            2,
                            &sx.to_string(),
                            [26, 18, 14, 255],
                            [255, 210, 140, 255],
                        );
                        draw_label_badge_bgra_band(
                            buf,
                            out_w,
                            out_h,
                            y0,
                            y1,
                            2,
                            gy.saturating_sub(6),
                            &sy.to_string(),
                            [26, 18, 14, 255],
                            [255, 210, 140, 255],
                        );
                    }
                }

                draw_scaled_rect_bgra_band(
                    buf,
                    out_w,
                    out_h,
                    y0,
                    y1,
                    ov_w,
                    ov_h,
                    crop_rect,
                    src_w,
                    src_h,
                    [255, 229, 0, 255],
                    2,
                );

                if !elems_arc.is_empty() && src_w > 0 && src_h > 0 {
                    let sx = ov_w as f32 / src_w as f32;
                    let sy = ov_h as f32 / src_h as f32;
                    for el in elems_arc.iter() {
                        draw_scaled_rect_bgra_band(
                            buf,
                            out_w,
                            out_h,
                            y0,
                            y1,
                            ov_w,
                            ov_h,
                            el.bounds,
                            src_w,
                            src_h,
                            [0, 168, 255, 255],
                            1,
                        );
                        let lx = ((el.bounds.x as f32 * sx).round() as i32).max(0) as u32;
                        let ly = ((el.bounds.y as f32 * sy).round() as i32).max(0) as u32;
                        draw_label_badge_bgra_band(
                            buf,
                            out_w,
                            out_h,
                            y0,
                            y1,
                            lx,
                            ly,
                            &format!("[{}]", el.id),
                            [4, 16, 24, 255],
                            [64, 196, 255, 255],
                        );
                    }
                }

                if src_w > 0 && src_h > 0 {
                    let cx = ((local_cursor.0 as f32 / src_w as f32) * ov_w as f32).round() as i32;
                    let cy = ((local_cursor.1 as f32 / src_h as f32) * ov_h as f32).round() as i32;
                    let yellow = [0, 214, 255, 255];
                    for d in -8..=8 {
                        if cx + d >= 0 && cx + d < ov_w as i32 && cy >= 0 && cy < ov_h as i32 {
                            put_bgra_px_band(buf, out_w, y0, y1, cx + d, cy, yellow);
                        }
                        if cy + d >= 0 && cy + d < ov_h as i32 && cx >= 0 && cx < ov_w as i32 {
                            put_bgra_px_band(buf, out_w, y0, y1, cx, cy + d, yellow);
                        }
                    }
                }

                draw_label_badge_bgra_band(
                    buf,
                    out_w,
                    out_h,
                    y0,
                    y1,
                    ov_w + gap + 6,
                    6,
                    &label_arc,
                    [22, 14, 10, 255],
                    [255, 229, 0, 255],
                );

                encode_raw_strip(
                    buf,
                    out_w,
                    sh as u32,
                    q,
                    sampling,
                    jpeg_encoder::ColorType::Bgra,
                )
            })
        })?;

        let mut encoded = Vec::with_capacity(n);
        for r in results {
            encoded.push(r?);
        }
        let out_h16 = checked_u16_dim(out_h, "JPEG foveal height")?;
        let bytes = stitch_dri_jpeg(&encoded, out_h16, ri)?;
        return Ok(RenderedObservation {
            width: out_w,
            height: out_h,
            mime_type: "image/jpeg".to_string(),
            bytes,
            foveal_crop_rect: Some(crop_rect),
        });
    }

    let bg_px: [u8; 4] = [23, 15, 11, 255]; // RGB(11, 15, 23) in BGRA
    let mut canvas = vec![0u8; (out_w as usize) * (out_h as usize) * 4];
    for px in canvas.as_chunks_mut::<4>().0 {
        *px = bg_px;
    }

    if latest.width > 0
        && latest.height > 0
        && latest.bgra.len() >= (latest.width as usize * latest.height as usize * 4)
    {
        let src_w_u64 = latest.width as u64;
        let src_h_u64 = latest.height as u64;
        let ov_w_u64 = ov_w as u64;
        let ov_h_u64 = ov_h as u64;
        let max_sx = src_w_u64 - 1;
        let max_sy = src_h_u64 - 1;
        let src_stride = latest.width as usize * 4;
        let dst_stride = out_w as usize * 4;

        let mut x_offsets = Vec::with_capacity(ov_w as usize);
        for dx in 0..ov_w {
            let sx = ((dx as u64 * src_w_u64) / ov_w_u64).min(max_sx) as usize;
            x_offsets.push(sx * 4);
        }

        // Write scaled overview directly into left side of canvas.
        for dy in 0..ov_h as usize {
            let sy = ((dy as u64 * src_h_u64) / ov_h_u64).min(max_sy) as usize;
            let srow = &latest.bgra[sy * src_stride..];
            let drow = &mut canvas[dy * dst_stride..dy * dst_stride + ov_w as usize * 4];
            for (dst_px, &soff) in drow.as_chunks_mut::<4>().0.iter_mut().zip(x_offsets.iter()) {
                dst_px.copy_from_slice(&srow[soff..soff + 4]);
            }
        }

        // Copy 1:1 native-resolution foveal crop directly into right side of canvas.
        let rx = crop_rect.x.max(0) as usize;
        let ry = crop_rect.y.max(0) as usize;
        let fovea_ox = (ov_w + gap) as usize * 4;
        let row_bytes =
            (crop_w as usize).min(latest.width as usize - rx.min(latest.width as usize)) * 4;
        for dy in 0..crop_h as usize {
            let sy = (ry + dy).min(latest.height as usize - 1);
            let s_off = sy * src_stride + rx * 4;
            let d_off = dy * dst_stride + fovea_ox;
            if s_off + row_bytes <= latest.bgra.len() && d_off + row_bytes <= canvas.len() {
                canvas[d_off..d_off + row_bytes]
                    .copy_from_slice(&latest.bgra[s_off..s_off + row_bytes]);
            }
        }
    }

    if draw_grid {
        let grid_bgra = [95, 75, 45, 255];
        for step in 1..4 {
            let gx = (ov_w * step) / 4;
            let gy = (ov_h * step) / 4;
            for y in (0..ov_h).step_by(4) {
                put_bgra_px(
                    &mut canvas,
                    out_w,
                    out_h,
                    gx.min(ov_w - 1) as i32,
                    y as i32,
                    grid_bgra,
                );
            }
            for x in (0..ov_w).step_by(4) {
                put_bgra_px(
                    &mut canvas,
                    out_w,
                    out_h,
                    x as i32,
                    gy.min(ov_h - 1) as i32,
                    grid_bgra,
                );
            }
            let sx = (latest.width * step) / 4;
            let sy = (latest.height * step) / 4;
            draw_label_badge_bgra(
                &mut canvas,
                out_w,
                out_h,
                gx.saturating_sub(14),
                2,
                &sx.to_string(),
                [26, 18, 14, 255],
                [255, 210, 140, 255],
            );
            draw_label_badge_bgra(
                &mut canvas,
                out_w,
                out_h,
                2,
                gy.saturating_sub(6),
                &sy.to_string(),
                [26, 18, 14, 255],
                [255, 210, 140, 255],
            );
        }
    }

    draw_scaled_rect_bgra(
        &mut canvas,
        out_w,
        out_h,
        ov_w,
        ov_h,
        crop_rect,
        latest.width,
        latest.height,
        [255, 229, 0, 255], // RGB(0, 229, 255)
        2,
    );

    if !local_elements.is_empty() && latest.width > 0 && latest.height > 0 {
        let sx = ov_w as f32 / latest.width as f32;
        let sy = ov_h as f32 / latest.height as f32;
        for el in local_elements.iter().take(40) {
            draw_scaled_rect_bgra(
                &mut canvas,
                out_w,
                out_h,
                ov_w,
                ov_h,
                el.bounds,
                latest.width,
                latest.height,
                [0, 168, 255, 255],
                1,
            );
            let lx = ((el.bounds.x as f32 * sx).round() as i32).max(0) as u32;
            let ly = ((el.bounds.y as f32 * sy).round() as i32).max(0) as u32;
            draw_label_badge_bgra(
                &mut canvas,
                out_w,
                out_h,
                lx,
                ly,
                &format!("[{}]", el.id),
                [4, 16, 24, 255],
                [64, 196, 255, 255],
            );
        }
    }

    if latest.width > 0 && latest.height > 0 {
        let cx = ((local_cursor.0 as f32 / latest.width as f32) * ov_w as f32).round() as i32;
        let cy = ((local_cursor.1 as f32 / latest.height as f32) * ov_h as f32).round() as i32;
        let yellow = [0, 214, 255, 255];
        for d in -8..=8 {
            if cx + d >= 0 && cx + d < ov_w as i32 && cy >= 0 && cy < ov_h as i32 {
                put_bgra_px(&mut canvas, out_w, out_h, cx + d, cy, yellow);
            }
            if cy + d >= 0 && cy + d < ov_h as i32 && cx >= 0 && cx < ov_w as i32 {
                put_bgra_px(&mut canvas, out_w, out_h, cx, cy + d, yellow);
            }
        }
    }

    let label = format!(
        "FOVEA 1:1 ({},{}) {}x{}",
        crop_rect.x, crop_rect.y, crop_rect.w, crop_rect.h
    );
    draw_label_badge_bgra(
        &mut canvas,
        out_w,
        out_h,
        ov_w + gap + 6,
        6,
        &label,
        [22, 14, 10, 255],
        [255, 229, 0, 255],
    );

    let (bytes, mime_type) = encode_bgra_jpeg_parallel(Arc::new(canvas), out_w, out_h, quality)?;
    Ok(RenderedObservation {
        width: out_w,
        height: out_h,
        mime_type,
        bytes,
        foveal_crop_rect: Some(crop_rect),
    })
}

fn select_delta_patch_rect(latest: &FrameSlot, cursor: (i32, i32)) -> Rect {
    if let Some(bbox) = latest.diff.dirty_bbox {
        let w = bbox.w.clamp(160, 640);
        let h = bbox.h.clamp(120, 480);
        let cx = bbox.x + bbox.w as i32 / 2;
        let cy = bbox.y + bbox.h as i32 / 2;
        return Rect::new(cx - w as i32 / 2, cy - h as i32 / 2, w, h)
            .clamp_to(latest.width, latest.height);
    }
    let inside = cursor.0 >= 0
        && cursor.0 < latest.width as i32
        && cursor.1 >= 0
        && cursor.1 < latest.height as i32;
    let cx = if inside {
        cursor.0
    } else {
        latest.width as i32 / 2
    };
    let cy = if inside {
        cursor.1
    } else {
        latest.height as i32 / 2
    };
    Rect::new(cx - 160, cy - 110, 320, 220).clamp_to(latest.width, latest.height)
}

fn select_foveal_rect(latest: &FrameSlot, cursor: (i32, i32)) -> Rect {
    if let Some(bbox) = latest.diff.dirty_bbox {
        // Keep foveal crop crisp and bounded (max 760x540)
        if bbox.w <= 760 && bbox.h <= 540 {
            let min_w = bbox.w.max(360);
            let min_h = bbox.h.max(260);
            let cx = bbox.x + bbox.w as i32 / 2;
            let cy = bbox.y + bbox.h as i32 / 2;
            return Rect::new(cx - min_w as i32 / 2, cy - min_h as i32 / 2, min_w, min_h)
                .clamp_to(latest.width, latest.height);
        }
        return Rect::new(bbox.x, bbox.y, bbox.w.min(760), bbox.h.min(540))
            .clamp_to(latest.width, latest.height);
    }

    // No dirty bbox (idle): focus 560x400 around cursor (if inside this monitor) or screen center
    let inside = cursor.0 >= 0
        && cursor.0 < latest.width as i32
        && cursor.1 >= 0
        && cursor.1 < latest.height as i32;
    let cx = if inside {
        cursor.0
    } else {
        latest.width as i32 / 2
    };
    let cy = if inside {
        cursor.1
    } else {
        latest.height as i32 / 2
    };
    Rect::new(cx - 280, cy - 200, 560, 400).clamp_to(latest.width, latest.height)
}

pub fn encode_rgb(
    img: &RgbImage,
    format: ImageFormat,
    quality: u8,
) -> Result<(Vec<u8>, String), String> {
    match format {
        ImageFormat::Jpeg => {
            let mut buf = Vec::with_capacity(64 * 1024);
            let encoder = jpeg_encoder::Encoder::new(&mut buf, quality.clamp(35, 95));
            let w16 = checked_u16_dim(img.width(), "JPEG width")?;
            let h16 = checked_u16_dim(img.height(), "JPEG height")?;
            encoder
                .encode(
                    img.as_raw(),
                    w16,
                    h16,
                    jpeg_encoder::ColorType::Rgb,
                )
                .map_err(|e| format!("jpeg encode failed: {e}"))?;
            Ok((buf, "image/jpeg".to_string()))
        }
        ImageFormat::Png => {
            let mut cursor = Cursor::new(Vec::with_capacity(64 * 1024));
            let encoder = PngEncoder::new(&mut cursor);
            encoder
                .write_image(
                    img.as_raw(),
                    img.width(),
                    img.height(),
                    ColorType::Rgb8.into(),
                )
                .map_err(|e| format!("png encode failed: {e}"))?;
            Ok((cursor.into_inner(), "image/png".to_string()))
        }
    }
}

fn blit_rgb(dst: &mut RgbImage, src: &RgbImage, ox: u32, oy: u32) {
    let dst_w = dst.width() as usize;
    let dst_h = dst.height() as usize;
    let src_w = src.width() as usize;
    let src_h = src.height() as usize;
    let ox = ox as usize;
    let oy = oy as usize;
    if ox >= dst_w || oy >= dst_h {
        return;
    }
    let copy_w = src_w.min(dst_w - ox);
    let copy_h = src_h.min(dst_h - oy);
    let row_bytes = copy_w * 3;
    let dst_stride = dst_w * 3;
    let src_stride = src_w * 3;
    let src_raw = src.as_raw();
    let dst_raw = dst.as_mut();
    for y in 0..copy_h {
        let s_off = y * src_stride;
        let d_off = (oy + y) * dst_stride + ox * 3;
        dst_raw[d_off..d_off + row_bytes].copy_from_slice(&src_raw[s_off..s_off + row_bytes]);
    }
}

fn draw_scaled_rect(
    img: &mut RgbImage,
    rect: Rect,
    screen_w: u32,
    screen_h: u32,
    color: Rgb<u8>,
    thickness: i32,
) {
    if screen_w == 0 || screen_h == 0 {
        return;
    }
    let sx = img.width() as f32 / screen_w as f32;
    let sy = img.height() as f32 / screen_h as f32;
    let x0 = (rect.x as f32 * sx).round() as i32;
    let y0 = (rect.y as f32 * sy).round() as i32;
    let x1 = ((rect.x + rect.w as i32) as f32 * sx).round() as i32;
    let y1 = ((rect.y + rect.h as i32) as f32 * sy).round() as i32;

    for t in 0..thickness {
        draw_rect_outline(img, x0 + t, y0 + t, x1 - t, y1 - t, color);
    }
}

fn draw_rect_outline(img: &mut RgbImage, x0: i32, y0: i32, x1: i32, y1: i32, color: Rgb<u8>) {
    let w = img.width() as i32;
    let h = img.height() as i32;
    for x in x0.max(0)..=x1.min(w - 1) {
        if y0 >= 0 && y0 < h {
            img.put_pixel(x as u32, y0 as u32, color);
        }
        if y1 >= 0 && y1 < h {
            img.put_pixel(x as u32, y1 as u32, color);
        }
    }
    for y in y0.max(0)..=y1.min(h - 1) {
        if x0 >= 0 && x0 < w {
            img.put_pixel(x0 as u32, y as u32, color);
        }
        if x1 >= 0 && x1 < w {
            img.put_pixel(x1 as u32, y as u32, color);
        }
    }
}

fn draw_cursor_crosshair(
    img: &mut RgbImage,
    cursor: (i32, i32),
    screen_w: u32,
    screen_h: u32,
    color: Rgb<u8>,
) {
    if screen_w == 0 || screen_h == 0 {
        return;
    }
    let cx = ((cursor.0 as f32 / screen_w as f32) * img.width() as f32).round() as i32;
    let cy = ((cursor.1 as f32 / screen_h as f32) * img.height() as f32).round() as i32;
    let w = img.width() as i32;
    let h = img.height() as i32;
    for d in -8..=8 {
        if cx + d >= 0 && cx + d < w && cy >= 0 && cy < h {
            img.put_pixel((cx + d) as u32, cy as u32, color);
        }
        if cy + d >= 0 && cy + d < h && cx >= 0 && cx < w {
            img.put_pixel(cx as u32, (cy + d) as u32, color);
        }
    }
}

fn draw_coord_grid(img: &mut RgbImage, screen_w: u32, screen_h: u32) {
    let w = img.width();
    let h = img.height();
    let grid_color = Rgb([45, 75, 95]);
    for step in 1..4 {
        let gx = (w * step) / 4;
        let gy = (h * step) / 4;
        for y in (0..h).step_by(4) {
            img.put_pixel(gx.min(w - 1), y, grid_color);
        }
        for x in (0..w).step_by(4) {
            img.put_pixel(x, gy.min(h - 1), grid_color);
        }
        let sx = (screen_w * step) / 4;
        let sy = (screen_h * step) / 4;
        draw_label_badge(
            img,
            gx.saturating_sub(14),
            2,
            &sx.to_string(),
            Rgb([14, 18, 26]),
            Rgb([140, 210, 255]),
        );
        draw_label_badge(
            img,
            2,
            gy.saturating_sub(6),
            &sy.to_string(),
            Rgb([14, 18, 26]),
            Rgb([140, 210, 255]),
        );
    }
}

fn draw_som_elements(img: &mut RgbImage, elements: &[UiElement], screen_w: u32, screen_h: u32) {
    if elements.is_empty() || screen_w == 0 || screen_h == 0 {
        return;
    }
    let sx = img.width() as f32 / screen_w as f32;
    let sy = img.height() as f32 / screen_h as f32;
    for el in elements.iter().take(40) {
        draw_scaled_rect(img, el.bounds, screen_w, screen_h, Rgb([255, 168, 0]), 1);
        let lx = ((el.bounds.x as f32 * sx).round() as i32).max(0) as u32;
        let ly = ((el.bounds.y as f32 * sy).round() as i32).max(0) as u32;
        draw_label_badge(
            img,
            lx,
            ly,
            &format!("[{}]", el.id),
            Rgb([24, 16, 4]),
            Rgb([255, 196, 64]),
        );
    }
}

/// Draws a compact bitmap-text badge using a built-in 3x5 ASCII pixel font.
pub fn draw_label_badge(img: &mut RgbImage, x: u32, y: u32, text: &str, bg: Rgb<u8>, fg: Rgb<u8>) {
    let chars: Vec<char> = text.chars().take(42).collect();
    let box_w = (chars.len() as u32 * 4) + 4;
    let box_h = 9u32;
    for dy in 0..box_h {
        if y + dy >= img.height() {
            break;
        }
        for dx in 0..box_w {
            if x + dx >= img.width() {
                break;
            }
            img.put_pixel(x + dx, y + dy, bg);
        }
    }
    for (ci, ch) in chars.iter().enumerate() {
        let glyph = glyph_3x5(*ch);
        let cx = x + 2 + ci as u32 * 4;
        let cy = y + 2;
        for (row, bits) in glyph.iter().enumerate() {
            for col in 0..3 {
                if (bits >> (2 - col)) & 1 == 1 {
                    let px = cx + col;
                    let py = cy + row as u32;
                    if px < img.width() && py < img.height() {
                        img.put_pixel(px, py, fg);
                    }
                }
            }
        }
    }
}

fn glyph_3x5(c: char) -> [u8; 5] {
    match c.to_ascii_uppercase() {
        '0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        '1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        '2' => [0b111, 0b001, 0b111, 0b100, 0b111],
        '3' => [0b111, 0b001, 0b111, 0b001, 0b111],
        '4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        '5' => [0b111, 0b100, 0b111, 0b001, 0b111],
        '6' => [0b111, 0b100, 0b111, 0b101, 0b111],
        '7' => [0b111, 0b001, 0b001, 0b010, 0b010],
        '8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        '9' => [0b111, 0b101, 0b111, 0b001, 0b111],
        'A' => [0b010, 0b101, 0b111, 0b101, 0b101],
        'B' => [0b110, 0b101, 0b110, 0b101, 0b110],
        'C' => [0b111, 0b100, 0b100, 0b100, 0b111],
        'D' => [0b110, 0b101, 0b101, 0b101, 0b110],
        'E' => [0b111, 0b100, 0b110, 0b100, 0b111],
        'F' => [0b111, 0b100, 0b110, 0b100, 0b100],
        'G' => [0b111, 0b100, 0b101, 0b101, 0b111],
        'H' => [0b101, 0b101, 0b111, 0b101, 0b101],
        'I' => [0b111, 0b010, 0b010, 0b010, 0b111],
        'L' => [0b100, 0b100, 0b100, 0b100, 0b111],
        'M' => [0b101, 0b111, 0b101, 0b101, 0b101],
        'N' => [0b101, 0b111, 0b111, 0b111, 0b101],
        'O' => [0b111, 0b101, 0b101, 0b101, 0b111],
        'P' => [0b111, 0b101, 0b111, 0b100, 0b100],
        'R' => [0b110, 0b101, 0b110, 0b101, 0b101],
        'S' => [0b111, 0b100, 0b111, 0b001, 0b111],
        'T' => [0b111, 0b010, 0b010, 0b010, 0b010],
        'U' => [0b101, 0b101, 0b101, 0b101, 0b111],
        'V' => [0b101, 0b101, 0b101, 0b101, 0b010],
        'W' => [0b101, 0b101, 0b111, 0b111, 0b101],
        'X' => [0b101, 0b101, 0b010, 0b101, 0b101],
        'Y' => [0b101, 0b101, 0b010, 0b010, 0b010],
        ':' => [0b000, 0b010, 0b000, 0b010, 0b000],
        '-' => [0b000, 0b000, 0b111, 0b000, 0b000],
        ',' => [0b000, 0b000, 0b000, 0b010, 0b100],
        '[' => [0b110, 0b100, 0b100, 0b100, 0b110],
        ']' => [0b011, 0b001, 0b001, 0b001, 0b011],
        '(' => [0b010, 0b100, 0b100, 0b100, 0b010],
        ')' => [0b010, 0b001, 0b001, 0b001, 0b010],
        '#' => [0b101, 0b111, 0b101, 0b111, 0b101],
        _ => [0b000, 0b000, 0b000, 0b000, 0b000],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{TileDiff, TileGrid, TOTAL_TILES};
    use crate::protocol::MotionState;
    use std::sync::Arc;

    #[test]
    fn privacy_mask_zeroes_sensitive_pixels() {
        let w = 100u32;
        let h = 100u32;
        let mut bgra = vec![255u8; (w * h * 4) as usize];
        apply_privacy_masks(&mut bgra, w, h, &[Rect::new(10, 10, 20, 20)]);
        let idx = (15 * w as usize + 15) * 4;
        assert_eq!(bgra[idx], 12);
        assert_eq!(bgra[idx + 1], 14);
        assert_eq!(bgra[idx + 2], 18);
    }

    #[test]
    fn allowlist_mask_preserves_only_allowed_rects() {
        let w = 100u32;
        let h = 100u32;
        let mut bgra = vec![255u8; (w * h * 4) as usize];
        apply_allowlist_mask(&mut bgra, w, h, &[Rect::new(20, 20, 30, 30)]);
        let outside = (5 * w as usize + 5) * 4;
        let inside = (30 * w as usize + 30) * 4;
        assert_eq!(
            (bgra[outside], bgra[outside + 1], bgra[outside + 2]),
            (12, 14, 18)
        );
        assert_eq!(
            (bgra[inside], bgra[inside + 1], bgra[inside + 2]),
            (255, 255, 255)
        );
    }

    #[test]
    fn multimonitor_blocklist_and_allowlist_align_all_origins() {
        let w = 200u32;
        let h = 100u32;
        let origins = [
            (1920, 0),  // right monitor
            (-1920, 0), // left monitor
            (0, -1080), // top monitor
            (0, 1080),  // bottom monitor
        ];

        for (ox, oy) in origins {
            // Window fully inside this secondary monitor at local (40, 20, 60, 40)
            let global_win = Rect::new(ox + 40, oy + 20, 60, 40);
            let mut bgra = vec![255u8; (w * h * 4) as usize];
            apply_privacy_masks_in_frame(&mut bgra, w, h, ox, oy, &[global_win]);

            let masked = (30 * w as usize + 60) * 4;
            let unmasked = (5 * w as usize + 5) * 4;
            assert_eq!(
                (bgra[masked], bgra[masked + 1], bgra[masked + 2]),
                (12, 14, 18),
                "blocklist mask failed for monitor origin ({ox}, {oy})"
            );
            assert_eq!(
                (bgra[unmasked], bgra[unmasked + 1], bgra[unmasked + 2]),
                (255, 255, 255),
                "unmasked pixel corrupted for monitor origin ({ox}, {oy})"
            );

            // Allowlist mode on same monitor: only local (40..100, 20..60) stays visible
            let mut allow_bgra = vec![255u8; (w * h * 4) as usize];
            apply_allowlist_mask_in_frame(&mut allow_bgra, w, h, ox, oy, &[global_win]);
            assert_eq!(
                (
                    allow_bgra[masked],
                    allow_bgra[masked + 1],
                    allow_bgra[masked + 2]
                ),
                (255, 255, 255),
                "allowlist kept wrong region for monitor origin ({ox}, {oy})"
            );
            assert_eq!(
                (
                    allow_bgra[unmasked],
                    allow_bgra[unmasked + 1],
                    allow_bgra[unmasked + 2]
                ),
                (12, 14, 18),
                "allowlist failed to mask outside for monitor origin ({ox}, {oy})"
            );

            // Verify masked pixels stored into ring buffer retain origin & redaction
            let ring = crate::ring_buffer::VideoRingBuffer::new(8);
            let slot = ring.push_redacted_frame_at(bgra, w, h, ox, oy, 1.0, 0.1, 1, "test");
            assert_eq!((slot.origin_x, slot.origin_y), (ox, oy));
            assert_eq!(
                (
                    slot.bgra[masked],
                    slot.bgra[masked + 1],
                    slot.bgra[masked + 2]
                ),
                (12, 14, 18)
            );
        }

        // Straddling window crossing the left edge of a right-hand monitor (1920, 0)
        let straddle = Rect::new(1880, 10, 80, 50); // overlaps local x in [0, 40)
        let mut bgra = vec![255u8; (w * h * 4) as usize];
        apply_privacy_masks_in_frame(&mut bgra, w, h, 1920, 0, &[straddle]);
        let inside_edge = (20 * w as usize + 10) * 4;
        let outside_edge = (20 * w as usize + 60) * 4;
        assert_eq!(
            (
                bgra[inside_edge],
                bgra[inside_edge + 1],
                bgra[inside_edge + 2]
            ),
            (12, 14, 18)
        );
        assert_eq!(
            (
                bgra[outside_edge],
                bgra[outside_edge + 1],
                bgra[outside_edge + 2]
            ),
            (255, 255, 255)
        );
    }

    #[test]
    fn foveal_and_filmstrip_render_valid_jpegs() {
        let w = 320u32;
        let h = 240u32;
        let bgra = vec![100u8; (w * h * 4) as usize];
        let slot = FrameSlot {
            seq: 1,
            timestamp_us: 1_000_000,
            width: w,
            height: h,
            origin_x: 0,
            origin_y: 0,
            bgra: Arc::new(bgra.clone()),
            tile_grid: TileGrid::from_bgra(&bgra, w, h),
            diff: TileDiff {
                dirty_mask: [false; TOTAL_TILES],
                dirty_tiles: 1,
                changed_ratio: 0.01,
                dirty_bbox: Some(Rect::new(50, 50, 120, 90)),
                motion_state: MotionState::Animating,
            },
            capture_ms: 1.0,
            diff_ms: 0.2,
            processing_ms: 0.2,
            redacted_windows: 0,
            policy_epoch: 1,
            backend: "test".to_string(),
        };

        let fov = render_observation(
            &slot,
            &[],
            ObserveMode::Foveal,
            0.5,
            75,
            ImageFormat::Jpeg,
            (80, 80),
            &[],
            true,
            &[],
        )
        .unwrap();
        assert!(!fov.bytes.is_empty());
        assert_eq!(&fov.bytes[0..2], &[0xFF, 0xD8]);

        let strip = render_observation(
            &slot,
            &[slot.clone(), slot.clone()],
            ObserveMode::Filmstrip,
            0.5,
            75,
            ImageFormat::Jpeg,
            (80, 80),
            &[],
            false,
            &[],
        )
        .unwrap();
        assert!(!strip.bytes.is_empty());
        assert!(strip.width > 160);

        let patch = render_observation(
            &slot,
            &[],
            ObserveMode::DeltaPatch,
            0.5,
            75,
            ImageFormat::Jpeg,
            (80, 80),
            &[],
            false,
            &[],
        )
        .unwrap();
        assert!(!patch.bytes.is_empty());
        assert!(patch.width <= 320 && patch.height <= 240);
    }

    #[test]
    fn mixed_dpi_multimonitor_physical_coords_and_uia_localization() {
        use crate::protocol::{UiElement, WindowInfo};
        use crate::safety::SafetyGuard;

        // 3-monitor physical-pixel layout:
        // Primary:   1920x1080 @ 100% origin (0, 0)
        // Secondary: 2560x1440 @ 125% origin (1920, 0)
        // Tertiary:  3840x2160 @ 150% origin (-3840, 0)
        let monitors = [
            (0i32, 0i32, 320u32, 180u32),
            (1920i32, 0i32, 320u32, 180u32),
            (-3840i32, 0i32, 320u32, 180u32),
        ];

        for (ox, oy, w, h) in monitors {
            let win_global = Rect::new(ox + 60, oy + 40, 100, 60);
            let mut bgra = vec![240u8; (w * h * 4) as usize];
            apply_privacy_masks_in_frame(&mut bgra, w, h, ox, oy, &[win_global]);

            let inside = (70 * w as usize + 100) * 4;
            let outside = (10 * w as usize + 10) * 4;
            assert_eq!(
                (bgra[inside], bgra[inside + 1], bgra[inside + 2]),
                (12, 14, 18)
            );
            assert_eq!(
                (bgra[outside], bgra[outside + 1], bgra[outside + 2]),
                (240, 240, 240)
            );

            // Allowlist mode on same mixed-DPI monitor origin
            let mut allow_bgra = vec![240u8; (w * h * 4) as usize];
            apply_allowlist_mask_in_frame(&mut allow_bgra, w, h, ox, oy, &[win_global]);
            assert_eq!(
                (
                    allow_bgra[inside],
                    allow_bgra[inside + 1],
                    allow_bgra[inside + 2]
                ),
                (240, 240, 240)
            );
            assert_eq!(
                (
                    allow_bgra[outside],
                    allow_bgra[outside + 1],
                    allow_bgra[outside + 2]
                ),
                (12, 14, 18)
            );

            // Verify cursor & UIA element localization in render_observation
            let slot = FrameSlot {
                seq: 1,
                timestamp_us: 1_000_000,
                width: w,
                height: h,
                origin_x: ox,
                origin_y: oy,
                bgra: Arc::new(bgra.clone()),
                tile_grid: TileGrid::from_bgra(&bgra, w, h),
                diff: TileDiff {
                    dirty_mask: [false; TOTAL_TILES],
                    dirty_tiles: 0,
                    changed_ratio: 0.0,
                    dirty_bbox: None,
                    motion_state: MotionState::Idle,
                },
                capture_ms: 1.0,
                diff_ms: 0.1,
                processing_ms: 0.1,
                redacted_windows: 1,
                policy_epoch: 1,
                backend: "test".to_string(),
            };
            let el = UiElement {
                id: 1,
                name: "Submit".to_string(),
                role: "Button".to_string(),
                bounds: Rect::new(ox + 20, oy + 20, 40, 20),
                center: (ox + 40, oy + 30),
                is_focused: false,
                is_enabled: true,
            };
            let obs = render_observation(
                &slot,
                &[],
                ObserveMode::Annotated,
                1.0,
                80,
                ImageFormat::Png,
                (ox + 40, oy + 30),
                &[el],
                false,
                &[],
            )
            .unwrap();
            assert!(!obs.bytes.is_empty());

            // Also confirm SafetyGuard recognizes sensitive window on secondary monitor
            let guard = SafetyGuard::new();
            let win = WindowInfo {
                id: 99,
                title: "1Password Vault".to_string(),
                process_name: "1password.exe".to_string(),
                pid: 4242,
                bounds: win_global,
                is_foreground: true,
                is_minimized: false,
            };
            assert!(!guard.privacy_masks_for_windows(&[win]).is_empty());
        }
    }

    #[test]
    fn dynamic_monitor_layout_shift_realigns_masks_between_frames() {
        let w = 200u32;
        let h = 120u32;
        // Frame 1: monitor at (+1920, 0), sensitive window at global (1950, 20, 60, 40) -> local (30, 20)
        let win_f1 = Rect::new(1950, 20, 60, 40);
        let mut bgra1 = vec![200u8; (w * h * 4) as usize];
        apply_privacy_masks_in_frame(&mut bgra1, w, h, 1920, 0, &[win_f1]);
        let px_local_30_30 = (30 * w as usize + 40) * 4;
        assert_eq!(
            (
                bgra1[px_local_30_30],
                bgra1[px_local_30_30 + 1],
                bgra1[px_local_30_30 + 2]
            ),
            (12, 14, 18)
        );

        // Frame 2: monitor dynamically moved to (-1920, 0), window moved to global (-1820, 40, 60, 40) -> local (100, 40)
        let win_f2 = Rect::new(-1820, 40, 60, 40);
        let mut bgra2 = vec![200u8; (w * h * 4) as usize];
        apply_privacy_masks_in_frame(&mut bgra2, w, h, -1920, 0, &[win_f2]);
        let px_new = (55 * w as usize + 120) * 4;
        assert_eq!(
            (bgra2[px_new], bgra2[px_new + 1], bgra2[px_new + 2]),
            (12, 14, 18)
        );
        // Old local spot must remain unmasked (no stale coordinate carryover)
        assert_eq!(
            (
                bgra2[px_local_30_30],
                bgra2[px_local_30_30 + 1],
                bgra2[px_local_30_30 + 2]
            ),
            (200, 200, 200)
        );
    }

    #[test]
    fn moving_sensitive_window_drag_trail_redacts_on_secondary_monitor() {
        use crate::protocol::WindowInfo;
        use crate::safety::SafetyGuard;

        let guard = SafetyGuard::new();
        let ox = 1920i32;
        let oy = 0i32;
        let w = 400u32;
        let h = 240u32;

        // Initial position on secondary monitor: local (40, 40, 80, 60)
        let w1 = WindowInfo {
            id: 7,
            title: "Bitwarden".to_string(),
            process_name: "bitwarden.exe".to_string(),
            pid: 700,
            bounds: Rect::new(ox + 40, oy + 40, 80, 60),
            is_foreground: true,
            is_minimized: false,
        };
        let _ = guard.privacy_masks_for_windows(&[w1]);

        // Dragged to local (220, 100, 80, 60) within 250ms drag trail window
        let w2 = WindowInfo {
            id: 7,
            title: "Bitwarden".to_string(),
            process_name: "bitwarden.exe".to_string(),
            pid: 700,
            bounds: Rect::new(ox + 220, oy + 100, 80, 60),
            is_foreground: true,
            is_minimized: false,
        };
        let masks = guard.privacy_masks_for_windows(&[w2]);
        let mut bgra = vec![255u8; (w * h * 4) as usize];
        apply_privacy_masks_in_frame(&mut bgra, w, h, ox, oy, &masks);

        let old_pos = (70 * w as usize + 80) * 4;
        let new_pos = (130 * w as usize + 260) * 4;
        let pad_pos = (92 * w as usize + 212) * 4; // 8px into the 16px drag-padding margin
        let safe_pos = (10 * w as usize + 380) * 4;

        assert_eq!(
            (bgra[old_pos], bgra[old_pos + 1], bgra[old_pos + 2]),
            (12, 14, 18)
        );
        assert_eq!(
            (bgra[new_pos], bgra[new_pos + 1], bgra[new_pos + 2]),
            (12, 14, 18)
        );
        assert_eq!(
            (bgra[pad_pos], bgra[pad_pos + 1], bgra[pad_pos + 2]),
            (12, 14, 18)
        );
        assert_eq!(
            (bgra[safe_pos], bgra[safe_pos + 1], bgra[safe_pos + 2]),
            (255, 255, 255)
        );
    }

    fn make_gradient_bgra(w: u32, h: u32) -> Vec<u8> {
        let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let i = (y * w as usize + x) * 4;
                buf[i] = ((x * 255) / w.max(1) as usize) as u8;
                buf[i + 1] = ((y * 255) / h.max(1) as usize) as u8;
                buf[i + 2] = (((x ^ y) * 3) & 0xFF) as u8;
                buf[i + 3] = 255;
            }
        }
        buf
    }

    #[test]
    fn parallel_dri_jpeg_decodes_bit_exact_against_single_threaded() {
        for (w, h) in [(960u32, 540u32), (1432, 486), (1001, 503), (320, 220)] {
            let bgra = make_gradient_bgra(w, h);
            let bgra_arc = Arc::new(bgra.clone());
            for q in [68u8, 78, 81, 92] {
                let (single, _) = encode_bgra_jpeg_direct(&bgra, w, h, q).unwrap();
                let (parallel, _) =
                    encode_bgra_jpeg_parallel(Arc::clone(&bgra_arc), w, h, q).unwrap();
                let img_s = image::load_from_memory_with_format(&single, image::ImageFormat::Jpeg)
                    .expect("single JPEG decode")
                    .to_rgb8();
                let img_p =
                    image::load_from_memory_with_format(&parallel, image::ImageFormat::Jpeg)
                        .expect("parallel DRI JPEG decode")
                        .to_rgb8();
                assert_eq!(img_s.dimensions(), (w, h));
                assert_eq!(img_p.dimensions(), (w, h));
                let max_diff = img_s
                    .as_raw()
                    .iter()
                    .zip(img_p.as_raw().iter())
                    .map(|(a, b)| a.abs_diff(*b))
                    .max()
                    .unwrap_or(0);
                assert_eq!(
                    max_diff, 0,
                    "parallel DRI mismatch for {w}x{h} q={q}: max_diff={max_diff}"
                );
            }
        }
    }

    #[test]
    fn parallel_scaled_bgra_jpeg_matches_direct_encode() {
        let src_w = 1920u32;
        let src_h = 1080u32;
        let bgra = make_gradient_bgra(src_w, src_h);
        let (scaled, sw, sh) = bgra_to_bgra_scaled(&bgra, src_w, src_h, 0.5);
        let (single, _) = encode_bgra_jpeg_direct(&scaled, sw, sh, 68).unwrap();
        let (parallel, _, pw, ph) =
            encode_bgra_scaled_jpeg_parallel(Arc::new(bgra), src_w, src_h, 0.5, 68).unwrap();
        assert_eq!((pw, ph), (sw, sh));
        let img_s = image::load_from_memory_with_format(&single, image::ImageFormat::Jpeg)
            .unwrap()
            .to_rgb8();
        let img_p = image::load_from_memory_with_format(&parallel, image::ImageFormat::Jpeg)
            .unwrap()
            .to_rgb8();
        let max_diff = img_s
            .as_raw()
            .iter()
            .zip(img_p.as_raw().iter())
            .map(|(a, b)| a.abs_diff(*b))
            .max()
            .unwrap_or(0);
        assert_eq!(max_diff, 0, "scaled parallel DRI max_diff={max_diff}");
    }

    #[test]
    fn foveal_bgra_fast_decodes_cleanly() {
        let w = 1920u32;
        let h = 1080u32;
        let bgra = make_gradient_bgra(w, h);
        let slot = FrameSlot {
            seq: 1,
            timestamp_us: 1_000_000,
            width: w,
            height: h,
            origin_x: 0,
            origin_y: 0,
            bgra: Arc::new(bgra.clone()),
            tile_grid: TileGrid::from_bgra(&bgra, w, h),
            diff: TileDiff {
                dirty_mask: [false; TOTAL_TILES],
                dirty_tiles: 2,
                changed_ratio: 0.02,
                dirty_bbox: Some(Rect::new(400, 300, 200, 150)),
                motion_state: MotionState::Animating,
            },
            capture_ms: 1.0,
            diff_ms: 0.2,
            processing_ms: 0.2,
            redacted_windows: 0,
            policy_epoch: 1,
            backend: "test".to_string(),
        };
        let fov = render_observation(
            &slot,
            &[],
            ObserveMode::Foveal,
            0.55,
            81,
            ImageFormat::Jpeg,
            (500, 375),
            &[],
            true,
            &[],
        )
        .unwrap();
        assert!(fov.foveal_crop_rect.is_some());
        let decoded = image::load_from_memory_with_format(&fov.bytes, image::ImageFormat::Jpeg)
            .expect("foveal fast BGRA JPEG decode");
        assert_eq!(decoded.width(), fov.width);
        assert_eq!(decoded.height(), fov.height);
    }

    #[test]
    fn render_region_fast_bgra_jpeg_produces_valid_jpeg() {
        let w = 1920u32;
        let h = 1080u32;
        let bgra = make_gradient_bgra(w, h);
        let slot = FrameSlot {
            seq: 2,
            timestamp_us: 2_000_000,
            width: w,
            height: h,
            origin_x: 0,
            origin_y: 0,
            bgra: Arc::new(bgra.clone()),
            tile_grid: TileGrid::from_bgra(&bgra, w, h),
            diff: TileDiff {
                dirty_mask: [false; TOTAL_TILES],
                dirty_tiles: 0,
                changed_ratio: 0.0,
                dirty_bbox: None,
                motion_state: MotionState::Idle,
            },
            capture_ms: 1.0,
            diff_ms: 0.2,
            processing_ms: 0.2,
            redacted_windows: 0,
            policy_epoch: 1,
            backend: "test".to_string(),
        };
        let roi = Rect::new(200, 150, 640, 480);
        // Cursor outside ROI triggers zero-swizzle packed BGRA + parallel SIMD JPEG path.
        let rendered =
            render_region_observation(&slot, roi, 1.0, 82, ImageFormat::Jpeg, (0, 0), false)
                .unwrap();
        assert_eq!(rendered.width, 640);
        assert_eq!(rendered.height, 480);
        assert_eq!(rendered.mime_type, "image/jpeg");
        assert!(rendered.bytes.len() > 2 && rendered.bytes[0] == 0xFF && rendered.bytes[1] == 0xD8);
        let decoded =
            image::load_from_memory_with_format(&rendered.bytes, image::ImageFormat::Jpeg)
                .expect("ROI fast BGRA JPEG decode");
        assert_eq!((decoded.width(), decoded.height()), (640, 480));

        // Downscaled path verifies direct crop_bgra_to_rgb_scaled dimensions.
        let scaled =
            render_region_observation(&slot, roi, 0.5, 80, ImageFormat::Jpeg, (0, 0), false)
                .unwrap();
        assert_eq!((scaled.width, scaled.height), (320, 240));
    }

    #[test]
    fn parallel_jpeg_rejects_truncated_buffers_and_survives_worker_panic() {
        let short_bgra = Arc::new(vec![0u8; 64]);
        assert!(encode_bgra_jpeg_parallel(short_bgra, 640, 480, 78).is_err());

        let short_rgb = Arc::new(vec![0u8; 64]);
        assert!(encode_rgb_jpeg_parallel(short_rgb, 640, 480, 78).is_err());

        // Forced worker panic must return Err without deadlocking and leave the pool usable.
        let panic_res: Result<Vec<usize>, String> = run_parallel_strips(4, |idx| {
            if idx == 2 {
                panic!("simulated strip panic");
            }
            idx
        });
        assert!(panic_res.is_err());

        let ok_res = run_parallel_strips(4, |idx| idx * 10).unwrap();
        assert_eq!(ok_res, vec![0, 10, 20, 30]);
    }

    #[test]
    fn m2_parallel_jpeg_falls_back_on_stitch_failure_and_rejects_u16_overflow() {
        // 1. Dimensions > 65535 MUST return Err instead of truncating via `as u16`.
        assert!(checked_u16_dim(65536, "test width").is_err());
        assert!(encode_bgra_jpeg_parallel(Arc::new(vec![]), 65536, 16, 78).is_err());
        assert!(encode_rgb_jpeg_parallel(Arc::new(vec![]), 16, 65536, 78).is_err());
        assert!(encode_bgra_scaled_jpeg_parallel(Arc::new(vec![]), 65536, 16, 1.0, 78).is_err());

        // 2. Injected stitch failure falls back to direct JPEG encoding and increments counter.
        let (w, h) = (320u32, 240u32);
        let bgra = Arc::new(vec![128u8; (w * h * 4) as usize]);
        let rgb = Arc::new(vec![128u8; (w * h * 3) as usize]);
        let before = jpeg_parallel_fallbacks();
        INJECT_STITCH_FAILURE.store(true, std::sync::atomic::Ordering::Release);
        let r1 = encode_bgra_jpeg_parallel(bgra.clone(), w, h, 78);
        let r2 = encode_rgb_jpeg_parallel(rgb, w, h, 78);
        let r3 = encode_bgra_scaled_jpeg_parallel(bgra, w, h, 1.0, 78);
        INJECT_STITCH_FAILURE.store(false, std::sync::atomic::Ordering::Release);
        let after = jpeg_parallel_fallbacks();

        assert!(r1.is_ok(), "BGRA parallel fallback failed: {r1:?}");
        assert!(r2.is_ok(), "RGB parallel fallback failed: {r2:?}");
        assert!(r3.is_ok(), "Scaled BGRA parallel fallback failed: {r3:?}");
        assert!(
            after >= before + 3,
            "expected >= 3 fallbacks, before={before} after={after}"
        );
        for bytes in [r1.unwrap().0, r2.unwrap().0, r3.unwrap().0] {
            let dec = image::load_from_memory_with_format(&bytes, image::ImageFormat::Jpeg)
                .expect("fallback JPEG must decode");
            assert_eq!((dec.width(), dec.height()), (w, h));
        }
    }
}
