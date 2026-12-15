use crate::protocol::{Rect, SafetyState, WindowInfo};
use parking_lot::RwLock;

/// Human-first safety controller: cursor-takeover preemption, destructive hotkey guard,
/// and sensitive-window RAM privacy redaction.
pub struct SafetyGuard {
    inner: RwLock<SafetyInner>,
}

struct SafetyInner {
    paused_by_human: bool,
    manual_pause: bool,
    human_deadzone_px: i32,
    last_synthetic_cursor: Option<(i32, i32)>,
    privacy_blocklist: Vec<String>,
    last_takeover_reason: Option<String>,
}

impl SafetyGuard {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(SafetyInner {
                paused_by_human: false,
                manual_pause: false,
                human_deadzone_px: 28,
                last_synthetic_cursor: None,
                privacy_blocklist: vec![
                    "1password".to_string(),
                    "bitwarden".to_string(),
                    "keepass".to_string(),
                    "lastpass".to_string(),
                    "dashlane".to_string(),
                    "keychain".to_string(),
                ],
                last_takeover_reason: None,
            }),
        }
    }

    pub fn record_synthetic_cursor(&self, x: i32, y: i32) {
        self.inner.write().last_synthetic_cursor = Some((x, y));
    }

    pub fn clear_synthetic_cursor(&self) {
        self.inner.write().last_synthetic_cursor = None;
    }

    pub fn set_manual_pause(&self, paused: bool) {
        let mut inner = self.inner.write();
        inner.manual_pause = paused;
        if !paused {
            inner.paused_by_human = false;
            inner.last_takeover_reason = None;
            inner.last_synthetic_cursor = None;
        }
    }

    pub fn resume(&self) {
        self.set_manual_pause(false);
    }

    pub fn update_blocklist(&self, list: Vec<String>) {
        self.inner.write().privacy_blocklist =
            list.into_iter().map(|s| s.to_lowercase()).collect();
    }

    pub fn state(&self) -> SafetyState {
        let inner = self.inner.read();
        SafetyState {
            paused_by_human: inner.paused_by_human,
            manual_pause: inner.manual_pause,
            human_deadzone_px: inner.human_deadzone_px,
            privacy_blocklist: inner.privacy_blocklist.clone(),
            last_takeover_reason: inner.last_takeover_reason.clone(),
        }
    }

    /// Checks if human input should preempt the active batch:
    /// 1. Manual pause or prior human-takeover pause
    /// 2. Escape key pressed physically
    /// 3. Physical cursor moved further than `human_deadzone_px` from last synthetic position
    pub fn check_takeover(&self, actual_cursor: (i32, i32), esc_pressed: bool) -> Option<String> {
        let mut inner = self.inner.write();
        if inner.manual_pause {
            return Some("Paused manually via MachDive safety control".to_string());
        }
        if inner.paused_by_human {
            return inner
                .last_takeover_reason
                .clone()
                .or_else(|| Some("Paused by human takeover".to_string()));
        }
        if esc_pressed {
            let reason = "Hardware ESC key pressed — human takeover activated".to_string();
            inner.paused_by_human = true;
            inner.last_takeover_reason = Some(reason.clone());
            return Some(reason);
        }
        if let Some((sx, sy)) = inner.last_synthetic_cursor {
            let dx = (actual_cursor.0 - sx).abs();
            let dy = (actual_cursor.1 - sy).abs();
            if dx > inner.human_deadzone_px || dy > inner.human_deadzone_px {
                let reason = format!(
                    "Human mouse movement detected ({dx}px, {dy}px divergence from synthetic cursor)"
                );
                inner.paused_by_human = true;
                inner.last_takeover_reason = Some(reason.clone());
                return Some(reason);
            }
        }
        None
    }

    /// Returns rectangles of visible windows matching the privacy blocklist so they can be
    /// redacted in RAM before any image encoding or streaming.
    pub fn privacy_masks_for_windows(&self, windows: &[WindowInfo]) -> Vec<Rect> {
        let inner = self.inner.read();
        if inner.privacy_blocklist.is_empty() {
            return Vec::new();
        }
        windows
            .iter()
            .filter(|w| !w.is_minimized)
            .filter(|w| {
                let title = w.title.to_lowercase();
                let proc_name = w.process_name.to_lowercase();
                inner
                    .privacy_blocklist
                    .iter()
                    .any(|kw| title.contains(kw) || proc_name.contains(kw))
            })
            .map(|w| w.bounds)
            .collect()
    }

    /// Blocks high-consequence system combos unless `allow_destructive` is explicitly true.
    pub fn is_destructive_combo(combo: &str) -> bool {
        let norm = combo.to_lowercase().replace(' ', "");
        matches!(
            norm.as_str(),
            "alt+f4" | "shift+delete" | "shift+del" | "win+r" | "ctrl+alt+delete" | "ctrl+alt+del"
        )
    }
}

impl Default for SafetyGuard {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_divergence_triggers_human_takeover() {
        let guard = SafetyGuard::new();
        guard.record_synthetic_cursor(500, 500);
        assert!(guard.check_takeover((505, 504), false).is_none());
        let reason = guard.check_takeover((650, 500), false);
        assert!(reason.is_some());
        assert!(guard.state().paused_by_human);
        guard.resume();
        assert!(!guard.state().paused_by_human);
    }

    #[test]
    fn privacy_masks_match_sensitive_windows() {
        let guard = SafetyGuard::new();
        let wins = vec![
            WindowInfo {
                id: 1,
                title: "1Password Vault".into(),
                process_name: "1Password.exe".into(),
                pid: 100,
                bounds: Rect::new(10, 20, 400, 300),
                is_foreground: false,
                is_minimized: false,
            },
            WindowInfo {
                id: 2,
                title: "Notepad".into(),
                process_name: "notepad.exe".into(),
                pid: 101,
                bounds: Rect::new(500, 20, 400, 300),
                is_foreground: true,
                is_minimized: false,
            },
        ];
        let masks = guard.privacy_masks_for_windows(&wins);
        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0], Rect::new(10, 20, 400, 300));
    }

    #[test]
    fn destructive_combos_are_flagged() {
        assert!(SafetyGuard::is_destructive_combo("Alt + F4"));
        assert!(SafetyGuard::is_destructive_combo("shift+delete"));
        assert!(!SafetyGuard::is_destructive_combo("ctrl+s"));
    }
}
