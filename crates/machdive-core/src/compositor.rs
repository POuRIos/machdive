use crate::protocol::{ImageFormat, ObserveMode, Rect, UiElement};
use crate::ring_buffer::FrameSlot;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder, Rgb, RgbImage};
use std::io::Cursor;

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
            let row = y * stride;
            for x in x0..x1 {
                let idx = row + x * 4;
                if idx + 3 < bgra.len() {
                    bgra[idx] = 12;
                    bgra[idx + 1] = 14;
                    bgra[idx + 2] = 18;
                    bgra[idx + 3] = 255;
                }
            }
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
        for y in 0..h_usize {
            let row = y * stride;
            for x in 0..w_usize {
                let idx = row + x * 4;
                if idx + 3 < bgra.len() {
                    bgra[idx] = 12;
                    bgra[idx + 1] = 14;
                    bgra[idx + 2] = 18;
                    bgra[idx + 3] = 255;
                }
            }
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
            for x in 0..w_usize {
                let idx = row + x * 4;
                if idx + 3 < bgra.len() {
                    bgra[idx] = 12;
                    bgra[idx + 1] = 14;
                    bgra[idx + 2] = 18;
                    bgra[idx + 3] = 255;
                }
            }
            continue;
        }
        spans.sort_unstable_by_key(|s| s.0);
        let mut cursor_x = 0usize;
        for (sx0, sx1) in spans.iter().copied() {
            if sx0 > cursor_x {
                for x in cursor_x..sx0.min(w_usize) {
                    let idx = row + x * 4;
                    if idx + 3 < bgra.len() {
                        bgra[idx] = 12;
                        bgra[idx + 1] = 14;
                        bgra[idx + 2] = 18;
                        bgra[idx + 3] = 255;
                    }
                }
            }
            if sx1 > cursor_x {
                cursor_x = sx1;
            }
        }
        if cursor_x < w_usize {
            for x in cursor_x..w_usize {
                let idx = row + x * 4;
                if idx + 3 < bgra.len() {
                    bgra[idx] = 12;
                    bgra[idx + 1] = 14;
                    bgra[idx + 2] = 18;
                    bgra[idx + 3] = 255;
                }
            }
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

/// Converts BGRA buffer to an `RgbImage` scaled by `scale` (using fast nearest/box sampling).
pub fn bgra_to_rgb_scaled(bgra: &[u8], src_w: u32, src_h: u32, scale: f32) -> RgbImage {
    let s = scale.clamp(0.1, 1.0);
    let dst_w = ((src_w as f32 * s).round() as u32).max(16);
    let dst_h = ((src_h as f32 * s).round() as u32).max(16);
    let mut out = RgbImage::new(dst_w, dst_h);

    if src_w == 0 || src_h == 0 || bgra.len() < (src_w as usize * src_h as usize * 4) {
        return out;
    }

    let stride = src_w as usize * 4;
    for dy in 0..dst_h {
        let sy = ((dy as u64 * src_h as u64) / dst_h as u64).min(src_h as u64 - 1) as usize;
        let row_off = sy * stride;
        for dx in 0..dst_w {
            let sx = ((dx as u64 * src_w as u64) / dst_w as u64).min(src_w as u64 - 1) as usize;
            let idx = row_off + sx * 4;
            out.put_pixel(dx, dy, Rgb([bgra[idx + 2], bgra[idx + 1], bgra[idx]]));
        }
    }
    out
}

/// Extracts a 1:1 native-resolution RGB crop from a BGRA buffer.
pub fn crop_bgra_to_rgb(bgra: &[u8], src_w: u32, src_h: u32, rect: Rect) -> RgbImage {
    let r = rect.clamp_to(src_w, src_h);
    let cw = r.w.max(1);
    let ch = r.h.max(1);
    let mut out = RgbImage::new(cw, ch);
    if bgra.len() < (src_w as usize * src_h as usize * 4) {
        return out;
    }
    let stride = src_w as usize * 4;
    for dy in 0..ch {
        let sy = (r.y as usize + dy as usize).min(src_h as usize - 1);
        let row_off = sy * stride;
        for dx in 0..cw {
            let sx = (r.x as usize + dx as usize).min(src_w as usize - 1);
            let idx = row_off + sx * 4;
            out.put_pixel(dx, dy, Rgb([bgra[idx + 2], bgra[idx + 1], bgra[idx]]));
        }
    }
    out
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
    let (bytes, mime_type) = encode_rgb(&canvas, format, quality)?;
    Ok(RenderedObservation {
        width,
        height,
        mime_type,
        bytes,
        foveal_crop_rect,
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
    let mut cursor = Cursor::new(Vec::with_capacity(64 * 1024));
    match format {
        ImageFormat::Jpeg => {
            let encoder = JpegEncoder::new_with_quality(&mut cursor, quality.clamp(35, 95));
            encoder
                .write_image(
                    img.as_raw(),
                    img.width(),
                    img.height(),
                    ColorType::Rgb8.into(),
                )
                .map_err(|e| format!("jpeg encode failed: {e}"))?;
            Ok((cursor.into_inner(), "image/jpeg".to_string()))
        }
        ImageFormat::Png => {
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
    for y in 0..src.height() {
        if oy + y >= dst.height() {
            break;
        }
        for x in 0..src.width() {
            if ox + x >= dst.width() {
                break;
            }
            dst.put_pixel(ox + x, oy + y, *src.get_pixel(x, y));
        }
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
}
