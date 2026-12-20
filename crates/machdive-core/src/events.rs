use crate::protocol::Rect;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Semantic optical event emitted continuously by FoveaStream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisualEventKind {
    WindowFocusChanged,
    PopupAppeared,
    RegionMutated,
    MotionStarted,
    UiSettled,
    ReflexFired,
}

/// A single timestamped visual event in the live optical timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualEvent {
    pub id: u64,
    pub timestamp_us: u64,
    pub kind: VisualEventKind,
    pub seq: u64,
    pub dirty_bbox: Option<Rect>,
    pub changed_ratio: f32,
    pub detail: Option<String>,
}

struct TimelineInner {
    capacity: usize,
    next_id: u64,
    events: VecDeque<VisualEvent>,
}

/// Thread-safe 256-entry ring buffer tracking live desktop visual events.
pub struct EventTimeline {
    inner: RwLock<TimelineInner>,
}

impl EventTimeline {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            inner: RwLock::new(TimelineInner {
                capacity: cap,
                next_id: 1,
                events: VecDeque::with_capacity(cap),
            }),
        }
    }

    pub fn push(
        &self,
        kind: VisualEventKind,
        seq: u64,
        dirty_bbox: Option<Rect>,
        changed_ratio: f32,
        detail: Option<String>,
    ) -> VisualEvent {
        let timestamp_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);

        let mut inner = self.inner.write();
        let id = inner.next_id;
        inner.next_id += 1;

        let ev = VisualEvent {
            id,
            timestamp_us,
            kind,
            seq,
            dirty_bbox,
            changed_ratio,
            detail,
        };
        if inner.events.len() >= inner.capacity {
            inner.events.pop_front();
        }
        inner.events.push_back(ev.clone());
        ev
    }

    pub fn since(&self, since_id: u64, limit: usize) -> Vec<VisualEvent> {
        let inner = self.inner.read();
        let cap = limit.clamp(1, inner.capacity);
        inner
            .events
            .iter()
            .filter(|e| e.id > since_id)
            .rev()
            .take(cap)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn recent(&self, limit: usize) -> Vec<VisualEvent> {
        let inner = self.inner.read();
        let cap = limit.clamp(1, inner.capacity);
        inner
            .events
            .iter()
            .rev()
            .take(cap)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn latest_id(&self) -> u64 {
        self.inner.read().next_id.saturating_sub(1)
    }
}

impl Default for EventTimeline {
    fn default() -> Self {
        Self::new(256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_timeline_filters_since_id_and_evicts() {
        let tl = EventTimeline::new(16);
        for i in 0..20u64 {
            tl.push(VisualEventKind::RegionMutated, i + 1, None, 0.05, None);
        }
        assert_eq!(tl.latest_id(), 20);
        let after = tl.since(17, 10);
        assert_eq!(after.len(), 3);
        assert_eq!(after[0].id, 18);
        assert_eq!(after[2].id, 20);
        let recent = tl.recent(5);
        assert_eq!(recent.len(), 5);
        assert_eq!(recent.last().unwrap().id, 20);
    }
}
