use crate::diff::{diff_frames, TileDiff, TileGrid, TOTAL_TILES};
use crate::protocol::{MotionMetrics, MotionState, Rect};
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A single captured frame stored in the rolling RAM ring buffer.
#[derive(Clone)]
pub struct FrameSlot {
    pub seq: u64,
    pub timestamp_us: u64,
    pub width: u32,
    pub height: u32,
    pub bgra: Arc<Vec<u8>>,
    pub tile_grid: TileGrid,
    pub diff: TileDiff,
    pub capture_ms: f32,
    pub diff_ms: f32,
    pub backend: String,
}

struct RingInner {
    capacity: usize,
    frames: VecDeque<FrameSlot>,
    next_seq: u64,
    last_change_instant: Instant,
    fps_ema: f32,
    last_push_instant: Option<Instant>,
}

/// Thread-safe 60 FPS rolling video ring buffer with zero disk I/O.
pub struct VideoRingBuffer {
    inner: RwLock<RingInner>,
}

impl VideoRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: RwLock::new(RingInner {
                capacity: capacity.max(8),
                frames: VecDeque::with_capacity(capacity.max(8)),
                next_seq: 1,
                last_change_instant: Instant::now(),
                fps_ema: 0.0,
                last_push_instant: None,
            }),
        }
    }

    pub fn capacity(&self) -> usize {
        self.inner.read().capacity
    }

    pub fn len(&self) -> usize {
        self.inner.read().frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().frames.is_empty()
    }

    /// Pushes a new raw BGRA frame, computes 16x16 tile diff against the previous frame,
    /// and updates FPS & motion quietness telemetry.
    pub fn push_frame(
        &self,
        bgra: Vec<u8>,
        width: u32,
        height: u32,
        capture_ms: f32,
        backend: impl Into<String>,
    ) -> FrameSlot {
        let t_diff = Instant::now();
        let grid = TileGrid::from_bgra(&bgra, width, height);

        let now = Instant::now();
        let timestamp_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);

        let mut inner = self.inner.write();
        let prev_quiet_ms = inner.last_change_instant.elapsed().as_millis() as u64;

        let diff = if let Some(prev) = inner.frames.back() {
            diff_frames(&prev.tile_grid, &grid, 3, prev_quiet_ms)
        } else {
            TileDiff {
                dirty_mask: [false; TOTAL_TILES],
                dirty_tiles: 0,
                changed_ratio: 0.0,
                dirty_bbox: None,
                motion_state: MotionState::Idle,
            }
        };

        if diff.dirty_tiles > 0 {
            inner.last_change_instant = now;
        }

        if let Some(prev_push) = inner.last_push_instant {
            let dt = now.duration_since(prev_push).as_secs_f32();
            if dt > 0.0001 {
                let inst_fps = (1.0 / dt).min(240.0);
                inner.fps_ema = if inner.fps_ema == 0.0 {
                    inst_fps
                } else {
                    inner.fps_ema * 0.85 + inst_fps * 0.15
                };
            }
        }
        inner.last_push_instant = Some(now);

        let diff_ms = t_diff.elapsed().as_secs_f32() * 1000.0;
        let seq = inner.next_seq;
        inner.next_seq += 1;

        let slot = FrameSlot {
            seq,
            timestamp_us,
            width,
            height,
            bgra: Arc::new(bgra),
            tile_grid: grid,
            diff,
            capture_ms,
            diff_ms,
            backend: backend.into(),
        };

        if inner.frames.len() >= inner.capacity {
            inner.frames.pop_front();
        }
        inner.frames.push_back(slot.clone());
        slot
    }

    /// Touches the ring buffer when DXGI reports no screen change (`WAIT_TIMEOUT`),
    /// updating FPS/quietness without re-allocating or copying pixels.
    pub fn mark_unchanged(&self) -> Option<FrameSlot> {
        let now = Instant::now();
        let mut inner = self.inner.write();
        if let Some(prev_push) = inner.last_push_instant {
            let dt = now.duration_since(prev_push).as_secs_f32();
            if dt > 0.0001 {
                let inst_fps = (1.0 / dt).min(240.0);
                inner.fps_ema = if inner.fps_ema == 0.0 {
                    inst_fps
                } else {
                    inner.fps_ema * 0.85 + inst_fps * 0.15
                };
            }
        }
        inner.last_push_instant = Some(now);
        inner.frames.back().cloned()
    }

    pub fn latest(&self) -> Option<(FrameSlot, MotionMetrics)> {
        let inner = self.inner.read();
        let slot = inner.frames.back()?.clone();
        let quiet_ms = inner.last_change_instant.elapsed().as_millis() as u64;
        let metrics = self.build_metrics(&slot, quiet_ms, inner.fps_ema);
        Some((slot, metrics))
    }

    pub fn metrics_only(&self) -> Option<MotionMetrics> {
        self.latest().map(|(_, m)| m)
    }

    pub fn quiet_ms(&self) -> u64 {
        self.inner.read().last_change_instant.elapsed().as_millis() as u64
    }

    /// Returns frames from the last `seconds` (up to all buffered frames).
    pub fn window_seconds(&self, seconds: f32) -> Vec<FrameSlot> {
        let inner = self.inner.read();
        let Some(latest) = inner.frames.back() else {
            return Vec::new();
        };
        let span_us = (seconds.max(0.1) * 1_000_000.0) as u64;
        let cutoff = latest.timestamp_us.saturating_sub(span_us);
        inner
            .frames
            .iter()
            .filter(|f| f.timestamp_us >= cutoff)
            .cloned()
            .collect()
    }

    /// Selects `count` evenly-spaced keyframes across the last `seconds` for a temporal filmstrip.
    pub fn keyframes_for_filmstrip(&self, count: usize, seconds: f32) -> Vec<FrameSlot> {
        let count = count.clamp(2, 6);
        let window = self.window_seconds(seconds);
        if window.is_empty() {
            return Vec::new();
        }
        if window.len() <= count {
            return window;
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let idx = (i * (window.len() - 1)) / (count - 1);
            out.push(window[idx].clone());
        }
        out
    }

    /// Checks whether any frame since `seq` had dirty pixels inside `region`.
    pub fn region_changed_since(&self, since_seq: u64, region: Rect) -> bool {
        let inner = self.inner.read();
        for f in inner.frames.iter().rev() {
            if f.seq <= since_seq {
                break;
            }
            if let Some(bbox) = f.diff.dirty_bbox {
                let x_overlap = bbox.x < (region.x + region.w as i32)
                    && (bbox.x + bbox.w as i32) > region.x;
                let y_overlap = bbox.y < (region.y + region.h as i32)
                    && (bbox.y + bbox.h as i32) > region.y;
                if x_overlap && y_overlap {
                    return true;
                }
            }
        }
        false
    }

    fn build_metrics(&self, slot: &FrameSlot, quiet_ms: u64, fps: f32) -> MotionMetrics {
        let motion_state = if slot.diff.dirty_tiles == 0 {
            if quiet_ms < 250 {
                MotionState::Settled
            } else {
                MotionState::Idle
            }
        } else {
            slot.diff.motion_state
        };

        MotionMetrics {
            seq: slot.seq,
            timestamp_us: slot.timestamp_us,
            changed_ratio: slot.diff.changed_ratio,
            dirty_tiles: slot.diff.dirty_tiles,
            total_tiles: TOTAL_TILES,
            dirty_bbox: slot.diff.dirty_bbox,
            motion_state,
            quiet_ms,
            fps,
            capture_ms: slot.capture_ms,
            diff_ms: slot.diff_ms,
            backend: slot.backend.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_and_tracks_seq() {
        let rb = VideoRingBuffer::new(8);
        for i in 0..12u8 {
            let buf = vec![i.wrapping_mul(20); 64 * 64 * 4];
            rb.push_frame(buf, 64, 64, 1.0, "test");
        }
        assert_eq!(rb.len(), 8);
        let (latest, metrics) = rb.latest().unwrap();
        assert_eq!(latest.seq, 12);
        assert_eq!(metrics.seq, 12);
    }

    #[test]
    fn filmstrip_selects_requested_keyframe_count() {
        let rb = VideoRingBuffer::new(32);
        for i in 0..20u8 {
            rb.push_frame(vec![i; 64 * 64 * 4], 64, 64, 0.5, "test");
        }
        let kf = rb.keyframes_for_filmstrip(4, 5.0);
        assert_eq!(kf.len(), 4);
        assert_eq!(kf.first().unwrap().seq, 1);
        assert_eq!(kf.last().unwrap().seq, 20);
    }
}
