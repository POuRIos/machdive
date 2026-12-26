use crate::protocol::{MotionState, Rect};

/// Tile grid dimensions: 16x16 = 256 tiles across the display.
pub const GRID_COLS: usize = 16;
pub const GRID_ROWS: usize = 16;
pub const TOTAL_TILES: usize = GRID_COLS * GRID_ROWS;

/// Per-tile compact luminance & structural signature.
#[derive(Debug, Clone)]
pub struct TileGrid {
    pub width: u32,
    pub height: u32,
    pub mean_luma: [u8; TOTAL_TILES],
    pub edge_hash: [u16; TOTAL_TILES],
}

/// Result of comparing two consecutive TileGrids.
#[derive(Debug, Clone)]
pub struct TileDiff {
    pub dirty_mask: [bool; TOTAL_TILES],
    pub dirty_tiles: usize,
    pub changed_ratio: f32,
    pub dirty_bbox: Option<Rect>,
    pub motion_state: MotionState,
}

impl TileGrid {
    /// Computes a 16x16 luminance + sampled edge-hash grid directly from BGRA pixels.
    /// Uses a fast stride-4 sample inside each tile so 1920x1080 completes in < 0.4 ms.
    pub fn from_bgra(bgra: &[u8], width: u32, height: u32) -> Self {
        let mut mean_luma = [0u8; TOTAL_TILES];
        let mut edge_hash = [0u16; TOTAL_TILES];

        if width == 0 || height == 0 || bgra.len() < (width as usize * height as usize * 4) {
            return Self {
                width,
                height,
                mean_luma,
                edge_hash,
            };
        }

        let tile_w = (width as usize / GRID_COLS).max(1);
        let tile_h = (height as usize / GRID_ROWS).max(1);
        let stride_bytes = width as usize * 4;
        let sample_step_x = (tile_w / 12).max(2);
        let sample_step_y = (tile_h / 12).max(2);

        let mut col_x0 = [0usize; GRID_COLS];
        let mut col_x1 = [0usize; GRID_COLS];
        for tx in 0..GRID_COLS {
            col_x0[tx] = tx * tile_w;
            col_x1[tx] = if tx + 1 == GRID_COLS {
                width as usize
            } else {
                ((tx + 1) * tile_w).min(width as usize)
            };
        }

        // Row-major band scan keeps memory reads strictly sequential across CPU cache lines.
        for ty in 0..GRID_ROWS {
            let y0 = ty * tile_h;
            let y1 = if ty + 1 == GRID_ROWS {
                height as usize
            } else {
                ((ty + 1) * tile_h).min(height as usize)
            };

            let mut sums = [0u32; GRID_COLS];
            let mut counts = [0u32; GRID_COLS];
            let mut hashes = [2166136261u32; GRID_COLS];

            let mut y = y0;
            while y < y1 {
                let row_off = y * stride_bytes;
                for tx in 0..GRID_COLS {
                    let mut x = col_x0[tx];
                    let x1 = col_x1[tx];
                    let mut sum = sums[tx];
                    let mut count = counts[tx];
                    let mut hash = hashes[tx];
                    while x < x1 {
                        let idx = row_off + x * 4;
                        let b = bgra[idx] as u32;
                        let g = bgra[idx + 1] as u32;
                        let r = bgra[idx + 2] as u32;
                        // Fast integer Rec.601 luminance approximation: (r*77 + g*150 + b*29) >> 8
                        let luma = (r * 77 + g * 150 + b * 29) >> 8;
                        sum += luma;
                        count += 1;
                        hash = (hash ^ (luma >> 2)).wrapping_mul(16777619);
                        x += sample_step_x;
                    }
                    sums[tx] = sum;
                    counts[tx] = count;
                    hashes[tx] = hash;
                }
                y += sample_step_y;
            }

            let row_base = ty * GRID_COLS;
            for tx in 0..GRID_COLS {
                let tile_idx = row_base + tx;
                mean_luma[tile_idx] = sums[tx].checked_div(counts[tx]).unwrap_or(0) as u8;
                let h = hashes[tx];
                edge_hash[tile_idx] = ((h >> 16) ^ h) as u16;
            }
        }

        Self {
            width,
            height,
            mean_luma,
            edge_hash,
        }
    }
}

/// Computes dirty tiles, tight padded bounding box, and motion state between `prev` and `curr`.
pub fn diff_frames(
    prev: &TileGrid,
    curr: &TileGrid,
    luma_threshold: u8,
    prev_quiet_ms: u64,
) -> TileDiff {
    let mut dirty_mask = [false; TOTAL_TILES];
    if prev.width != curr.width || prev.height != curr.height || curr.width == 0 || curr.height == 0
    {
        return TileDiff {
            dirty_mask: [true; TOTAL_TILES],
            dirty_tiles: TOTAL_TILES,
            changed_ratio: 1.0,
            dirty_bbox: Some(Rect::new(0, 0, curr.width, curr.height)),
            motion_state: MotionState::Animating,
        };
    }

    let tile_w = (curr.width as i32 / GRID_COLS as i32).max(1);
    let tile_h = (curr.height as i32 / GRID_ROWS as i32).max(1);

    let mut dirty_tiles = 0usize;
    let mut min_tx = GRID_COLS;
    let mut min_ty = GRID_ROWS;
    let mut max_tx = 0usize;
    let mut max_ty = 0usize;

    for ty in 0..GRID_ROWS {
        for tx in 0..GRID_COLS {
            let idx = ty * GRID_COLS + tx;
            let dl = prev.mean_luma[idx].abs_diff(curr.mean_luma[idx]);
            let changed = dl >= luma_threshold || prev.edge_hash[idx] != curr.edge_hash[idx];
            if changed {
                dirty_mask[idx] = true;
                dirty_tiles += 1;
                min_tx = min_tx.min(tx);
                min_ty = min_ty.min(ty);
                max_tx = max_tx.max(tx);
                max_ty = max_ty.max(ty);
            }
        }
    }

    let changed_ratio = dirty_tiles as f32 / TOTAL_TILES as f32;
    let dirty_bbox = if dirty_tiles > 0 {
        let pad = 24i32;
        let x0 = (min_tx as i32 * tile_w) - pad;
        let y0 = (min_ty as i32 * tile_h) - pad;
        let x1 = ((max_tx as i32 + 1) * tile_w) + pad;
        let y1 = ((max_ty as i32 + 1) * tile_h) + pad;
        Some(
            Rect::new(x0, y0, (x1 - x0).max(1) as u32, (y1 - y0).max(1) as u32)
                .clamp_to(curr.width, curr.height),
        )
    } else {
        None
    };

    let motion_state = if dirty_tiles == 0 {
        if prev_quiet_ms < 250 {
            MotionState::Settled
        } else {
            MotionState::Idle
        }
    } else if changed_ratio >= 0.18 && dirty_tiles >= 32 {
        MotionState::PopupDetected
    } else {
        MotionState::Animating
    };

    TileDiff {
        dirty_mask,
        dirty_tiles,
        changed_ratio,
        dirty_bbox,
        motion_state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_frames_produce_zero_dirty_tiles() {
        let w = 640u32;
        let h = 480u32;
        let buf = vec![120u8; (w * h * 4) as usize];
        let g1 = TileGrid::from_bgra(&buf, w, h);
        let g2 = TileGrid::from_bgra(&buf, w, h);
        let d = diff_frames(&g1, &g2, 3, 500);
        assert_eq!(d.dirty_tiles, 0);
        assert_eq!(d.changed_ratio, 0.0);
        assert!(d.dirty_bbox.is_none());
        assert_eq!(d.motion_state, MotionState::Idle);
    }

    #[test]
    fn localized_mutation_produces_tight_dirty_bbox() {
        let w = 640u32;
        let h = 480u32;
        let buf1 = vec![40u8; (w * h * 4) as usize];
        let mut buf2 = buf1.clone();
        // Mutate a 40x40 box around (320, 240)
        for y in 230..270 {
            for x in 310..350 {
                let idx = (y * w as usize + x) * 4;
                buf2[idx] = 240;
                buf2[idx + 1] = 240;
                buf2[idx + 2] = 240;
            }
        }
        let g1 = TileGrid::from_bgra(&buf1, w, h);
        let g2 = TileGrid::from_bgra(&buf2, w, h);
        let d = diff_frames(&g1, &g2, 3, 0);
        assert!(d.dirty_tiles >= 1 && d.dirty_tiles <= 9);
        let bbox = d.dirty_bbox.expect("expected dirty bbox");
        assert!(bbox.w < 200 && bbox.h < 180);
        assert_eq!(d.motion_state, MotionState::Animating);
    }
}
