use crate::diff::{diff_frames, TileDiff, TileGrid, TOTAL_TILES};
use crate::protocol::{MotionMetrics, MotionState, Rect};
use crate::security::zeroize_bytes;
use parking_lot::{Mutex, RwLock};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_POOLED_BUFFERS: usize = 6;

/// Bounded recycled BGRA buffer pool. Every returned buffer is securely zeroized
/// before reuse or drop so redacted/old frame pixels never persist in allocator memory.
pub struct BufferPool {
    buffers: Mutex<Vec<Vec<u8>>>,
}

impl BufferPool {
    pub fn new() -> Self {
        Self {
            buffers: Mutex::new(Vec::with_capacity(MAX_POOLED_BUFFERS)),
        }
    }

    pub fn acquire(&self, byte_len: usize) -> Vec<u8> {
        let mut pool = self.buffers.lock();
        if let Some(pos) = pool.iter().position(|b| b.len() == byte_len) {
            return pool.swap_remove(pos);
        }
        vec![0u8; byte_len]
    }

    pub fn release(&self, mut buf: Vec<u8>) {
        if buf.is_empty() {
            return;
        }
        zeroize_bytes(&mut buf);
        let mut pool = self.buffers.lock();
        if pool.len() < MAX_POOLED_BUFFERS {
            pool.push(buf);
        }
    }

    pub fn pooled_count(&self) -> usize {
        self.buffers.lock().len()
    }

    /// Zeroizes and drops all pooled buffers to release RAM during idle periods.
    pub fn clear(&self) {
        let mut pool = self.buffers.lock();
        for mut buf in pool.drain(..) {
            zeroize_bytes(&mut buf);
        }
    }
}

impl Default for BufferPool {
    fn default() -> Self {
        Self::new()
    }
}

/// A single captured (and already ingress-redacted) frame stored in the rolling RAM ring buffer.
#[derive(Clone)]
pub struct FrameSlot {
    pub seq: u64,
    pub timestamp_us: u64,
    pub width: u32,
    pub height: u32,
    /// Virtual-desktop origin of the captured monitor/frame (used to align window/cursor coords).
    pub origin_x: i32,
    pub origin_y: i32,
    pub bgra: Arc<Vec<u8>>,
    pub tile_grid: TileGrid,
    pub diff: TileDiff,
    pub capture_ms: f32,
    pub diff_ms: f32,
    pub processing_ms: f32,
    pub redacted_windows: usize,
    /// Privacy policy epoch active when this frame was captured & redacted.
    pub policy_epoch: u64,
    pub backend: String,
}

struct RingInner {
    max_frames: usize,
    max_memory_bytes: usize,
    effective_capacity: usize,
    frames: VecDeque<FrameSlot>,
    next_seq: u64,
    last_change_instant: Instant,
    fps_ema: f32,
    last_push_instant: Option<Instant>,
}

/// Thread-safe bounded rolling video ring buffer with zero disk I/O,
/// dynamic RAM budget enforcement, and zeroized buffer recycling.
pub struct VideoRingBuffer {
    inner: RwLock<RingInner>,
    pool: Arc<BufferPool>,
}

impl VideoRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self::new_with_memory_budget(capacity, 512)
    }

    pub fn new_with_memory_budget(max_frames: usize, max_memory_mb: usize) -> Self {
        let cap = max_frames.max(4);
        let budget_bytes = max_memory_mb.max(32) * 1024 * 1024;
        Self {
            inner: RwLock::new(RingInner {
                max_frames: cap,
                max_memory_bytes: budget_bytes,
                effective_capacity: cap,
                frames: VecDeque::with_capacity(cap.min(64)),
                next_seq: 1,
                last_change_instant: Instant::now(),
                fps_ema: 0.0,
                last_push_instant: None,
            }),
            pool: Arc::new(BufferPool::new()),
        }
    }

    pub fn pool(&self) -> Arc<BufferPool> {
        self.pool.clone()
    }

    pub fn capacity(&self) -> usize {
        self.inner.read().effective_capacity
    }

    pub fn effective_capacity(&self) -> usize {
        self.inner.read().effective_capacity
    }

    pub fn len(&self) -> usize {
        self.inner.read().frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().frames.is_empty()
    }

    pub fn memory_bytes(&self) -> usize {
        self.inner.read().frames.iter().map(|f| f.bgra.len()).sum()
    }

    /// Drops all stored frames, zeroizes uniquely-owned pixel buffers, resets FPS EMA,
    /// and clears the recycled buffer pool so idle memory drops to zero.
    pub fn clear_and_zeroize(&self) {
        let drained: Vec<Arc<Vec<u8>>> = {
            let mut inner = self.inner.write();
            inner.fps_ema = 0.0;
            inner.last_push_instant = None;
            inner.frames.drain(..).map(|f| f.bgra).collect()
        };
        for arc_buf in drained {
            if let Ok(mut raw) = Arc::try_unwrap(arc_buf) {
                zeroize_bytes(&mut raw);
            }
        }
        self.pool.clear();
    }

    pub fn frame_age_ms(&self, frame_ts_us: u64) -> u64 {
        let now_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        now_us.saturating_sub(frame_ts_us) / 1000
    }

    /// Pushes a raw BGRA frame with zero prior redactions (convenience wrapper).
    pub fn push_frame(
        &self,
        bgra: Vec<u8>,
        width: u32,
        height: u32,
        capture_ms: f32,
        backend: impl Into<String>,
    ) -> FrameSlot {
        self.push_redacted_frame(bgra, width, height, capture_ms, 0.0, 0, backend)
    }

    /// Pushes an already privacy-redacted BGRA frame assumed to originate at `(0, 0)`.
    #[allow(clippy::too_many_arguments)]
    pub fn push_redacted_frame(
        &self,
        bgra: Vec<u8>,
        width: u32,
        height: u32,
        capture_ms: f32,
        redact_ms: f32,
        redacted_windows: usize,
        backend: impl Into<String>,
    ) -> FrameSlot {
        self.push_redacted_frame_at(
            bgra,
            width,
            height,
            0,
            0,
            capture_ms,
            redact_ms,
            redacted_windows,
            backend,
        )
    }

    /// Pushes an already privacy-redacted BGRA frame together with its virtual-desktop monitor
    /// origin `(origin_x, origin_y)`, computes 16x16 tile diff on the masked pixels, enforces the
    /// dynamic RAM budget, and recycles evicted buffers through `BufferPool`.
    #[allow(clippy::too_many_arguments)]
    pub fn push_redacted_frame_at(
        &self,
        bgra: Vec<u8>,
        width: u32,
        height: u32,
        origin_x: i32,
        origin_y: i32,
        capture_ms: f32,
        redact_ms: f32,
        redacted_windows: usize,
        backend: impl Into<String>,
    ) -> FrameSlot {
        self.push_redacted_frame_with_epoch(
            bgra,
            width,
            height,
            origin_x,
            origin_y,
            capture_ms,
            redact_ms,
            redacted_windows,
            0,
            backend,
        )
    }

    /// Pushes an already privacy-redacted BGRA frame tagged with its monitor origin and
    /// active `policy_epoch`, enforcing the RAM budget and zeroizing evicted buffers.
    #[allow(clippy::too_many_arguments)]
    pub fn push_redacted_frame_with_epoch(
        &self,
        bgra: Vec<u8>,
        width: u32,
        height: u32,
        origin_x: i32,
        origin_y: i32,
        capture_ms: f32,
        redact_ms: f32,
        redacted_windows: usize,
        policy_epoch: u64,
        backend: impl Into<String>,
    ) -> FrameSlot {
        let t_diff = Instant::now();
        let grid = TileGrid::from_bgra(&bgra, width, height);

        let now = Instant::now();
        let timestamp_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);

        let frame_bytes = bgra.len().max(1);
        let mut evicted_buffers: Vec<Arc<Vec<u8>>> = Vec::new();

        let slot = {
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

            let budget_cap = (inner.max_memory_bytes / frame_bytes).max(4);
            inner.effective_capacity = inner.max_frames.min(budget_cap).max(4);

            let diff_ms = t_diff.elapsed().as_secs_f32() * 1000.0;
            let seq = inner.next_seq;
            inner.next_seq += 1;

            let slot = FrameSlot {
                seq,
                timestamp_us,
                width,
                height,
                origin_x,
                origin_y,
                bgra: Arc::new(bgra),
                tile_grid: grid,
                diff,
                capture_ms,
                diff_ms,
                processing_ms: redact_ms + diff_ms,
                redacted_windows,
                policy_epoch,
                backend: backend.into(),
            };

            while inner.frames.len() >= inner.effective_capacity {
                if let Some(old) = inner.frames.pop_front() {
                    evicted_buffers.push(old.bgra);
                }
            }
            inner.frames.push_back(slot.clone());
            slot
        };

        // Recycle evicted buffers outside the ring lock (zeroized before reuse/drop).
        for arc_buf in evicted_buffers {
            if let Ok(raw) = Arc::try_unwrap(arc_buf) {
                self.pool.release(raw);
            }
        }

        slot
    }

    /// Touches the ring buffer when capture reports no screen change (`WAIT_TIMEOUT`),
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

    /// Returns the latest frame ONLY if it was captured under `expected_epoch`.
    pub fn latest_for_epoch(&self, expected_epoch: u64) -> Option<(FrameSlot, MotionMetrics)> {
        let inner = self.inner.read();
        let slot = inner.frames.back()?.clone();
        if slot.policy_epoch != expected_epoch {
            return None;
        }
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

    /// Returns frames from the last `seconds` captured strictly under `expected_epoch`.
    pub fn window_seconds_for_epoch(&self, seconds: f32, expected_epoch: u64) -> Vec<FrameSlot> {
        let inner = self.inner.read();
        let Some(latest) = inner.frames.back() else {
            return Vec::new();
        };
        let span_us = (seconds.max(0.1) * 1_000_000.0) as u64;
        let cutoff = latest.timestamp_us.saturating_sub(span_us);
        inner
            .frames
            .iter()
            .filter(|f| f.timestamp_us >= cutoff && f.policy_epoch == expected_epoch)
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
                let x_overlap =
                    bbox.x < (region.x + region.w as i32) && (bbox.x + bbox.w as i32) > region.x;
                let y_overlap =
                    bbox.y < (region.y + region.h as i32) && (bbox.y + bbox.h as i32) > region.y;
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
    use crate::compositor::apply_privacy_masks;

    #[test]
    fn ring_buffer_evicts_oldest_and_recycles_zeroized_buffers() {
        let rb = VideoRingBuffer::new_with_memory_budget(8, 32);
        for i in 0..12u8 {
            let mut buf = rb.pool().acquire(64 * 64 * 4);
            buf.fill(i.wrapping_mul(20).max(1));
            rb.push_redacted_frame(buf, 64, 64, 1.0, 0.2, 1, "test");
        }
        assert_eq!(rb.len(), 8);
        assert!(rb.pool().pooled_count() >= 1);
        let recycled = rb.pool().acquire(64 * 64 * 4);
        assert!(recycled.iter().all(|&b| b == 0));

        let (latest, metrics) = rb.latest().unwrap();
        assert_eq!(latest.seq, 12);
        assert_eq!(latest.redacted_windows, 1);
        assert_eq!(metrics.seq, 12);
    }

    #[test]
    fn ring_buffer_enforces_memory_budget() {
        // 32 MB budget / (1024 * 1024 * 4 = 4 MB per frame) => 8 frames max even if max_frames=60
        let rb = VideoRingBuffer::new_with_memory_budget(60, 32);
        for i in 0..12u8 {
            rb.push_frame(vec![i; 1024 * 1024 * 4], 1024, 1024, 1.0, "test");
        }
        assert_eq!(rb.effective_capacity(), 8);
        assert_eq!(rb.len(), 8);
        assert!(rb.memory_bytes() <= 32 * 1024 * 1024);
    }

    #[test]
    fn ingress_redaction_prevents_dirty_tiles_in_masked_region() {
        let rb = VideoRingBuffer::new(8);
        let mask = [Rect::new(0, 0, 128, 128)];
        let mut f1 = vec![20u8; 256 * 256 * 4];
        apply_privacy_masks(&mut f1, 256, 256, &mask);
        rb.push_redacted_frame(f1, 256, 256, 1.0, 0.1, 1, "test");

        let mut f2 = vec![20u8; 256 * 256 * 4];
        // Mutate pixels strictly inside the masked region
        for y in 10..100 {
            for x in 10..100 {
                let idx = (y * 256 + x) * 4;
                f2[idx] = 250;
                f2[idx + 1] = 250;
                f2[idx + 2] = 250;
            }
        }
        apply_privacy_masks(&mut f2, 256, 256, &mask);
        let slot2 = rb.push_redacted_frame(f2, 256, 256, 1.0, 0.1, 1, "test");
        assert_eq!(slot2.diff.dirty_tiles, 0);
    }

    #[test]
    fn clear_and_zeroize_empties_buffer_and_pool() {
        let rb = VideoRingBuffer::new_with_memory_budget(8, 32);
        for i in 0..10u8 {
            let mut buf = rb.pool().acquire(64 * 64 * 4);
            buf.fill(i.max(1));
            rb.push_redacted_frame(buf, 64, 64, 1.0, 0.1, 0, "test");
        }
        assert!(!rb.is_empty());
        assert!(rb.memory_bytes() > 0);
        rb.clear_and_zeroize();
        assert_eq!(rb.len(), 0);
        assert_eq!(rb.memory_bytes(), 0);
        assert_eq!(rb.pool().pooled_count(), 0);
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
