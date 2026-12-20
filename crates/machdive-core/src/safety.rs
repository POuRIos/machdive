use crate::protocol::{Rect, SafetyState, WindowInfo};
use crate::security::Role;
use parking_lot::RwLock;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

/// Human-first safety controller: lock-free emergency stop, hardware cursor-takeover preemption,
/// canonical destructive-combo guard (including multi-step held-key tracking), and RBAC-protected
/// sensitive-window privacy redaction.
pub struct SafetyGuard {
    emergency_stop: AtomicBool,
    batch_active: AtomicBool,
    inner: RwLock<SafetyInner>,
}

struct SafetyInner {
    paused_by_human: bool,
    manual_pause: bool,
    human_deadzone_px: i32,
    last_synthetic_cursor: Option<(i32, i32)>,
    privacy_blocklist: Vec<String>,
    last_takeover_reason: Option<String>,
    launch_allowlist: Vec<String>,
}

impl SafetyGuard {
    pub fn new() -> Self {
        Self::new_with_allowlist(Vec::new())
    }

    pub fn new_with_allowlist(launch_allowlist: Vec<String>) -> Self {
        Self {
            emergency_stop: AtomicBool::new(false),
            batch_active: AtomicBool::new(false),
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
                launch_allowlist,
            }),
        }
    }

    /// Lock-free emergency stop check safe to call at 200 Hz or inside input loops.
    pub fn is_stopped(&self) -> bool {
        self.emergency_stop.load(Ordering::Acquire)
    }

    pub fn set_batch_active(&self, active: bool) {
        self.batch_active.store(active, Ordering::Release);
    }

    pub fn is_batch_active(&self) -> bool {
        self.batch_active.load(Ordering::Acquire)
    }

    pub fn record_synthetic_cursor(&self, x: i32, y: i32) {
        self.inner.write().last_synthetic_cursor = Some((x, y));
    }

    pub fn clear_synthetic_cursor(&self) {
        self.inner.write().last_synthetic_cursor = None;
    }

    /// Immediately engages manual emergency pause (allowed for Operator/Admin).
    pub fn set_manual_pause(&self, paused: bool) {
        let mut inner = self.inner.write();
        inner.manual_pause = paused;
        if paused {
            self.emergency_stop.store(true, Ordering::Release);
        } else {
            inner.paused_by_human = false;
            inner.last_takeover_reason = None;
            inner.last_synthetic_cursor = None;
            self.emergency_stop.store(false, Ordering::Release);
        }
    }

    /// Directly records a hardware takeover event (ESC or mouse divergence).
    pub fn record_takeover(&self, reason: String) {
        let mut inner = self.inner.write();
        if !inner.paused_by_human {
            inner.paused_by_human = true;
            inner.last_takeover_reason = Some(reason);
        }
        self.emergency_stop.store(true, Ordering::Release);
    }

    /// Clears pause state. Requires `Role::Admin` so an unprivileged agent cannot override a
    /// human emergency stop or manual pause.
    pub fn resume_with_role(&self, role: Role) -> Result<(), String> {
        if !role.satisfies(Role::Admin) {
            return Err("Resuming from pause or human emergency stop requires admin role".to_string());
        }
        self.set_manual_pause(false);
        Ok(())
    }

    /// Unconditional internal resume helper (for unit tests and admin-gated callers).
    pub fn resume(&self) {
        self.set_manual_pause(false);
    }

    /// Append-only privacy blocklist update (safe for Operator and Admin).
    pub fn add_blocklist(&self, extra: Vec<String>) {
        let mut inner = self.inner.write();
        for kw in extra {
            let norm = kw.trim().to_lowercase();
            if !norm.is_empty() && !inner.privacy_blocklist.contains(&norm) {
                inner.privacy_blocklist.push(norm);
            }
        }
    }

    /// Full replacement of privacy blocklist — restricted to `Role::Admin` so an Operator
    /// cannot weaken or wipe privacy protections.
    pub fn set_blocklist_with_role(&self, list: Vec<String>, role: Role) -> Result<(), String> {
        if !role.satisfies(Role::Admin) {
            return Err("Replacing privacy_blocklist requires admin role (operators may use add_blocklist)".to_string());
        }
        self.update_blocklist(list);
        Ok(())
    }

    pub fn update_blocklist(&self, list: Vec<String>) {
        self.inner.write().privacy_blocklist = list
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }

    pub fn state(&self) -> SafetyState {
        let inner = self.inner.read();
        SafetyState {
            paused_by_human: inner.paused_by_human,
            manual_pause: inner.manual_pause,
            human_deadzone_px: inner.human_deadzone_px,
            privacy_blocklist: inner.privacy_blocklist.clone(),
            last_takeover_reason: inner.last_takeover_reason.clone(),
            emergency_stop_active: self.is_stopped(),
            launch_allowlist: inner.launch_allowlist.clone(),
        }
    }

    /// Checks if human input should preempt the active batch:
    /// 1. Manual pause or prior human-takeover pause
    /// 2. Escape key pressed physically (or latched since last check)
    /// 3. Physical cursor moved further than `human_deadzone_px` from last synthetic position
    pub fn check_takeover(&self, actual_cursor: (i32, i32), esc_pressed: bool) -> Option<String> {
        let mut inner = self.inner.write();
        if inner.manual_pause {
            self.emergency_stop.store(true, Ordering::Release);
            return Some("Paused manually via MachDive safety control".to_string());
        }
        if inner.paused_by_human {
            self.emergency_stop.store(true, Ordering::Release);
            return inner
                .last_takeover_reason
                .clone()
                .or_else(|| Some("Paused by human takeover".to_string()));
        }
        if esc_pressed {
            let reason = "Hardware ESC key pressed — human takeover activated".to_string();
            inner.paused_by_human = true;
            inner.last_takeover_reason = Some(reason.clone());
            self.emergency_stop.store(true, Ordering::Release);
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
                self.emergency_stop.store(true, Ordering::Release);
                return Some(reason);
            }
        }
        None
    }

    /// Returns true if a window's title or process name matches any keyword in the blocklist.
    pub fn is_window_blocked(&self, w: &WindowInfo) -> bool {
        let inner = self.inner.read();
        if inner.privacy_blocklist.is_empty() {
            return false;
        }
        let title = w.title.to_lowercase();
        let proc_name = w.process_name.to_lowercase();
        inner
            .privacy_blocklist
            .iter()
            .any(|kw| title.contains(kw) || proc_name.contains(kw))
    }

    /// Returns rectangles of visible windows matching the privacy blocklist so they can be
    /// redacted in RAM at capture ingress before entering the ring buffer, diff engine, cache,
    /// WebSocket stream, or MP4 clip encoder.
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

    /// Redacts window titles and process names for blocklisted windows before returning metadata.
    pub fn redact_windows(&self, windows: &[WindowInfo]) -> Vec<WindowInfo> {
        let inner = self.inner.read();
        if inner.privacy_blocklist.is_empty() {
            return windows.to_vec();
        }
        windows
            .iter()
            .map(|w| {
                let title = w.title.to_lowercase();
                let proc_name = w.process_name.to_lowercase();
                let blocked = inner
                    .privacy_blocklist
                    .iter()
                    .any(|kw| title.contains(kw) || proc_name.contains(kw));
                if blocked {
                    let mut redacted = w.clone();
                    redacted.title = "[REDACTED]".to_string();
                    redacted.process_name = "[REDACTED]".to_string();
                    redacted
                } else {
                    w.clone()
                }
            })
            .collect()
    }

    /// Returns true if an accessibility element query would inspect a blocklisted window.
    pub fn should_block_elements(&self, windows: &[WindowInfo], app_filter: Option<&str>) -> bool {
        let inner = self.inner.read();
        if inner.privacy_blocklist.is_empty() {
            return false;
        }
        let matches_blocklist = |w: &WindowInfo| {
            let title = w.title.to_lowercase();
            let proc_name = w.process_name.to_lowercase();
            inner
                .privacy_blocklist
                .iter()
                .any(|kw| title.contains(kw) || proc_name.contains(kw))
        };

        if let Some(app) = app_filter {
            let needle = app.to_lowercase();
            if inner.privacy_blocklist.iter().any(|kw| needle.contains(kw)) {
                return true;
            }
            if let Some(target) = windows.iter().find(|w| {
                w.title.to_lowercase().contains(&needle)
                    || w.process_name.to_lowercase().contains(&needle)
            }) {
                return matches_blocklist(target);
            }
            return false;
        }

        windows.iter().any(|w| w.is_foreground && matches_blocklist(w))
    }

    /// Canonicalizes a key name (aliases like `lalt`, `menu`, `super`, `del` -> standard token).
    pub fn canonical_key(token: &str) -> String {
        match token.trim().to_ascii_lowercase().as_str() {
            "ctrl" | "control" | "lctrl" | "rctrl" => "ctrl".to_string(),
            "alt" | "menu" | "lalt" | "ralt" => "alt".to_string(),
            "shift" | "lshift" | "rshift" => "shift".to_string(),
            "win" | "super" | "meta" | "lwin" | "rwin" => "win".to_string(),
            "del" | "delete" => "delete".to_string(),
            "esc" | "escape" => "escape".to_string(),
            "return" | "enter" => "enter".to_string(),
            other => other.to_string(),
        }
    }

    fn key_set(combo: &str) -> BTreeSet<String> {
        combo
            .split('+')
            .map(Self::canonical_key)
            .filter(|k| !k.is_empty())
            .collect()
    }

    fn is_destructive_key_set(keys: &BTreeSet<String>) -> bool {
        const BLOCKED_SETS: &[&[&str]] = &[
            &["alt", "f4"],
            &["shift", "delete"],
            &["win", "r"],
            &["ctrl", "alt", "delete"],
            &["ctrl", "shift", "escape"],
            &["win", "l"],
            &["win", "x"],
            &["ctrl", "alt", "end"],
        ];
        BLOCKED_SETS
            .iter()
            .any(|blocked| blocked.iter().all(|k| keys.contains(*k)))
    }

    /// Blocks high-consequence system combos regardless of key order or modifier aliases.
    pub fn is_destructive_combo(combo: &str) -> bool {
        let keys = Self::key_set(combo);
        Self::is_destructive_key_set(&keys)
    }

    /// Detects multi-step destructive sequences (e.g., `KeyDown("alt")` followed by `Press("f4")`).
    pub fn is_destructive_with_held(held_keys: &[String], next_combo_or_key: &str) -> bool {
        let mut combined = Self::key_set(next_combo_or_key);
        for h in held_keys {
            let ck = Self::canonical_key(h);
            if !ck.is_empty() {
                combined.insert(ck);
            }
        }
        Self::is_destructive_key_set(&combined)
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
    fn cursor_divergence_triggers_human_takeover_and_requires_admin_resume() {
        let guard = SafetyGuard::new();
        guard.record_synthetic_cursor(500, 500);
        assert!(guard.check_takeover((505, 504), false).is_none());
        let reason = guard.check_takeover((650, 500), false);
        assert!(reason.is_some());
        assert!(guard.state().paused_by_human);
        assert!(guard.is_stopped());

        assert!(guard.resume_with_role(Role::Operator).is_err());
        assert!(guard.is_stopped());
        assert!(guard.resume_with_role(Role::Admin).is_ok());
        assert!(!guard.is_stopped());
        assert!(!guard.state().paused_by_human);
    }

    #[test]
    fn blocklist_rbac_and_metadata_redaction() {
        let guard = SafetyGuard::new();
        assert!(guard.set_blocklist_with_role(vec![], Role::Operator).is_err());
        guard.add_blocklist(vec!["keepassxc".into(), "vault".into()]);
        assert!(guard.state().privacy_blocklist.contains(&"keepassxc".to_string()));

        let wins = vec![
            WindowInfo {
                id: 1,
                title: "1Password Vault".into(),
                process_name: "1Password.exe".into(),
                pid: 100,
                bounds: Rect::new(10, 20, 400, 300),
                is_foreground: true,
                is_minimized: false,
            },
            WindowInfo {
                id: 2,
                title: "Notepad".into(),
                process_name: "notepad.exe".into(),
                pid: 101,
                bounds: Rect::new(500, 20, 400, 300),
                is_foreground: false,
                is_minimized: false,
            },
        ];
        let masks = guard.privacy_masks_for_windows(&wins);
        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0], Rect::new(10, 20, 400, 300));

        let redacted = guard.redact_windows(&wins);
        assert_eq!(redacted[0].title, "[REDACTED]");
        assert_eq!(redacted[0].process_name, "[REDACTED]");
        assert_eq!(redacted[1].title, "Notepad");

        assert!(guard.should_block_elements(&wins, None));
        assert!(guard.should_block_elements(&wins, Some("1password")));
        assert!(!guard.should_block_elements(&wins, Some("notepad")));
    }

    #[test]
    fn canonical_destructive_combos_and_held_key_bypass_are_blocked() {
        assert!(SafetyGuard::is_destructive_combo("Alt + F4"));
        assert!(SafetyGuard::is_destructive_combo("f4+lalt"));
        assert!(SafetyGuard::is_destructive_combo("super+r"));
        assert!(SafetyGuard::is_destructive_combo("del+shift"));
        assert!(SafetyGuard::is_destructive_combo("ctrl+alt+del"));
        assert!(SafetyGuard::is_destructive_combo("ctrl+shift+esc"));
        assert!(!SafetyGuard::is_destructive_combo("ctrl+s"));

        // Multi-step bypass check
        assert!(SafetyGuard::is_destructive_with_held(&["lalt".into()], "f4"));
        assert!(SafetyGuard::is_destructive_with_held(
            &["ctrl".into(), "alt".into()],
            "delete"
        ));
        assert!(!SafetyGuard::is_destructive_with_held(&["ctrl".into()], "c"));
    }
}
