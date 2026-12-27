use crate::protocol::{Rect, SafetyState, WindowInfo};
use crate::security::Role;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const PRIVACY_MASK_PAD_PX: i32 = 16;
const RECENT_MASK_HOLD: Duration = Duration::from_millis(250);

/// Expanded default privacy categories covering password managers, banking/crypto,
/// 2FA authenticators, private browsing, and common secret/key titles.
pub const DEFAULT_PRIVACY_BLOCKLIST: &[&str] = &[
    "1password",
    "bitwarden",
    "keepass",
    "lastpass",
    "dashlane",
    "keychain",
    "enpass",
    "nordpass",
    "proton pass",
    "roboform",
    "authenticator",
    "authy",
    "metamask",
    "ledger live",
    "trezor",
    "exodus",
    "phantom",
    "online banking",
    "netbanking",
    "incognito",
    "inprivate",
    "private browsing",
    "credential manager",
    ".env",
    "id_rsa",
    "private key",
    "secret",
];

/// Sensitive terminals, elevation prompts, credential UI, and system admin consoles (H4).
/// Keyboard input targeting these processes requires explicit single-use approval (and physical
/// confirmation per H5) even for Admin unless `--allow-terminal-input` is set.
pub const SENSITIVE_KEYBOARD_TARGETS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "wt.exe",
    "conhost.exe",
    "consent.exe",
    "logonui.exe",
    "credentialuibroker.exe",
    "mmc.exe",
    "regedit.exe",
    "taskmgr.exe",
];

/// Controls whether capture redaction masks blocklisted windows (`blocklist`)
/// or everything EXCEPT explicitly allowlisted windows (`allowlist`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyMode {
    #[default]
    Blocklist,
    Allowlist,
}

impl PrivacyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PrivacyMode::Blocklist => "blocklist",
            PrivacyMode::Allowlist => "allowlist",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blocklist" => Some(PrivacyMode::Blocklist),
            "allowlist" => Some(PrivacyMode::Allowlist),
            _ => None,
        }
    }
}

/// Human-first safety controller: lock-free emergency stop, hardware cursor-takeover preemption,
/// canonical destructive-combo guard (including multi-step held-key tracking), and RBAC-protected
/// sensitive-window privacy redaction with drag-safe mask padding.
pub struct SafetyGuard {
    emergency_stop: AtomicBool,
    batch_active: AtomicBool,
    hardware_hooks_active: AtomicBool,
    hardware_hooks_degraded: AtomicBool,
    workstation_locked: AtomicBool,
    audit_degraded: AtomicBool,
    ipc_available: AtomicBool,
    allow_untargeted_input: AtomicBool,
    allow_terminal_input: AtomicBool,
    policy_epoch: AtomicU64,
    inner: RwLock<SafetyInner>,
}

struct SafetyInner {
    paused_by_human: bool,
    manual_pause: bool,
    human_deadzone_px: i32,
    last_synthetic_cursor: Option<(i32, i32)>,
    privacy_mode: PrivacyMode,
    privacy_blocklist: Vec<String>,
    privacy_allowlist: Vec<String>,
    recent_masks: Vec<(Rect, Instant)>,
    last_takeover_reason: Option<String>,
    hardware_hooks_error: Option<String>,
    hook_heartbeat_age_ms: Option<u64>,
    hardware_hooks_last_probe_ok_ms: Option<u64>,
    workstation_lock_state: String,
    audit_write_errors: u64,
    ipc_error: Option<String>,
    launch_allowlist: Vec<String>,
}

fn pad_rect(r: Rect, pad: i32) -> Rect {
    Rect::new(
        r.x.saturating_sub(pad),
        r.y.saturating_sub(pad),
        r.w.saturating_add((pad * 2) as u32),
        r.h.saturating_add((pad * 2) as u32),
    )
}

impl SafetyGuard {
    pub fn new() -> Self {
        Self::new_with_config(Vec::new(), PrivacyMode::Blocklist, Vec::new())
    }

    pub fn new_with_allowlist(launch_allowlist: Vec<String>) -> Self {
        Self::new_with_config(launch_allowlist, PrivacyMode::Blocklist, Vec::new())
    }

    pub fn new_with_config(
        launch_allowlist: Vec<String>,
        privacy_mode: PrivacyMode,
        privacy_allowlist: Vec<String>,
    ) -> Self {
        let blocklist = DEFAULT_PRIVACY_BLOCKLIST
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let allowlist = privacy_allowlist
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            emergency_stop: AtomicBool::new(false),
            batch_active: AtomicBool::new(false),
            hardware_hooks_active: AtomicBool::new(false),
            hardware_hooks_degraded: AtomicBool::new(false),
            workstation_locked: AtomicBool::new(false),
            audit_degraded: AtomicBool::new(false),
            ipc_available: AtomicBool::new(true),
            allow_untargeted_input: AtomicBool::new(false),
            allow_terminal_input: AtomicBool::new(false),
            policy_epoch: AtomicU64::new(1),
            inner: RwLock::new(SafetyInner {
                paused_by_human: false,
                manual_pause: false,
                human_deadzone_px: 28,
                last_synthetic_cursor: None,
                privacy_mode,
                privacy_blocklist: blocklist,
                privacy_allowlist: allowlist,
                recent_masks: Vec::new(),
                last_takeover_reason: None,
                hardware_hooks_error: None,
                hook_heartbeat_age_ms: None,
                hardware_hooks_last_probe_ok_ms: None,
                workstation_lock_state: "unknown".to_string(),
                audit_write_errors: 0,
                ipc_error: None,
                launch_allowlist,
            }),
        }
    }

    pub fn privacy_mode(&self) -> PrivacyMode {
        self.inner.read().privacy_mode
    }

    /// Monotonically increasing epoch bumped on every privacy policy transition.
    /// Consumers reject frames stamped with any older epoch.
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    pub fn bump_policy_epoch(&self) -> u64 {
        self.policy_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn set_hardware_hooks_active(&self, active: bool) {
        self.hardware_hooks_active.store(active, Ordering::Release);
    }

    pub fn set_hardware_hooks_status(&self, active: bool, degraded: bool, error: Option<String>) {
        self.hardware_hooks_active.store(active, Ordering::Release);
        self.hardware_hooks_degraded
            .store(degraded, Ordering::Release);
        self.inner.write().hardware_hooks_error = error;
    }

    pub fn set_hook_heartbeat_age_ms(&self, age_ms: Option<u64>) {
        self.inner.write().hook_heartbeat_age_ms = age_ms;
    }

    pub fn set_hardware_hooks_last_probe_ok_ms(&self, ts_ms: Option<u64>) {
        self.inner.write().hardware_hooks_last_probe_ok_ms = ts_ms;
    }

    pub fn hardware_hooks_last_probe_ok_ms(&self) -> Option<u64> {
        self.inner.read().hardware_hooks_last_probe_ok_ms
    }

    pub fn hook_heartbeat_age_ms(&self) -> Option<u64> {
        self.inner.read().hook_heartbeat_age_ms
    }

    pub fn is_hardware_hooks_degraded(&self) -> bool {
        self.hardware_hooks_degraded.load(Ordering::Acquire)
    }

    pub fn set_workstation_locked(&self, locked: bool) {
        self.workstation_locked.store(locked, Ordering::Release);
        self.inner.write().workstation_lock_state = if locked {
            "locked".to_string()
        } else {
            "unlocked".to_string()
        };
    }

    pub fn set_workstation_lock_state(&self, state: &str, locked: bool) {
        self.workstation_locked.store(locked, Ordering::Release);
        self.inner.write().workstation_lock_state = state.to_string();
    }

    pub fn set_audit_sink_health(&self, degraded: bool, write_errors: u64) {
        self.audit_degraded.store(degraded, Ordering::Release);
        self.inner.write().audit_write_errors = write_errors;
    }

    pub fn set_ipc_status(&self, available: bool, error: Option<String>) {
        self.ipc_available.store(available, Ordering::Release);
        self.inner.write().ipc_error = error;
    }

    pub fn set_allow_untargeted_input(&self, allow: bool) {
        self.allow_untargeted_input.store(allow, Ordering::Release);
    }

    pub fn allow_untargeted_input(&self) -> bool {
        self.allow_untargeted_input.load(Ordering::Acquire)
    }

    pub fn set_allow_terminal_input(&self, allow: bool) {
        self.allow_terminal_input.store(allow, Ordering::Release);
    }

    pub fn allow_terminal_input(&self) -> bool {
        self.allow_terminal_input.load(Ordering::Acquire)
    }

    /// Returns true if `process_name` is a terminal, elevation, credential, or admin console (H4).
    pub fn is_sensitive_keyboard_target(process_name: &str) -> bool {
        let norm = process_name.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        SENSITIVE_KEYBOARD_TARGETS.iter().any(|t| *t == norm)
    }

    pub fn is_workstation_locked(&self) -> bool {
        self.workstation_locked.load(Ordering::Acquire)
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

    /// Directly records a hardware takeover event (physical ESC or mouse divergence).
    pub fn record_takeover(&self, reason: String) {
        let mut inner = self.inner.write();
        if !inner.paused_by_human {
            inner.paused_by_human = true;
            inner.last_takeover_reason = Some(reason);
        }
        self.emergency_stop.store(true, Ordering::Release);
    }

    /// Resumes from emergency stop when triggered by the genuine physical hardware hotkey
    /// (`Ctrl+Alt+Shift+R`) via low-level OS hook.
    pub fn resume_by_hardware(&self) {
        self.set_manual_pause(false);
    }

    /// Clears pause state. Requires `Role::Admin` so an unprivileged agent cannot override a
    /// human emergency stop or manual pause.
    pub fn resume_with_role(&self, role: Role) -> Result<(), String> {
        if !role.satisfies(Role::Admin) {
            return Err(
                "Resuming from pause or human emergency stop requires out-of-band admin role or physical Ctrl+Alt+Shift+R"
                    .to_string(),
            );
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
        let mut changed = false;
        for kw in extra {
            let norm = kw.trim().to_lowercase();
            if !norm.is_empty() && !inner.privacy_blocklist.contains(&norm) {
                inner.privacy_blocklist.push(norm);
                changed = true;
            }
        }
        if changed {
            inner.recent_masks.clear();
            self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Full replacement of privacy blocklist — restricted to `Role::Admin`.
    pub fn set_blocklist_with_role(&self, list: Vec<String>, role: Role) -> Result<(), String> {
        if !role.satisfies(Role::Admin) {
            return Err(
                "Replacing privacy_blocklist requires admin role (operators may use add_blocklist)"
                    .to_string(),
            );
        }
        self.update_blocklist(list);
        Ok(())
    }

    pub fn update_blocklist(&self, list: Vec<String>) {
        let mut inner = self.inner.write();
        inner.privacy_blocklist = list
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        inner.recent_masks.clear();
        self.policy_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Replaces the privacy allowlist and bumps `policy_epoch` — restricted to `Role::Admin`.
    pub fn set_allowlist_with_role(&self, list: Vec<String>, role: Role) -> Result<(), String> {
        if !role.satisfies(Role::Admin) {
            return Err("Replacing privacy_allowlist requires admin role".to_string());
        }
        let mut inner = self.inner.write();
        inner.privacy_allowlist = list
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        inner.recent_masks.clear();
        self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Switches privacy mode (`blocklist` / `allowlist`) and bumps `policy_epoch` — restricted to `Role::Admin`.
    pub fn set_privacy_mode_with_role(&self, mode: PrivacyMode, role: Role) -> Result<(), String> {
        if !role.satisfies(Role::Admin) {
            return Err("Changing privacy_mode requires admin role".to_string());
        }
        let mut inner = self.inner.write();
        inner.privacy_mode = mode;
        inner.recent_masks.clear();
        self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn state(&self) -> SafetyState {
        self.state_with_approvals(0)
    }

    pub fn state_with_approvals(&self, pending_approvals: usize) -> SafetyState {
        let inner = self.inner.read();
        let hooks_active = self.hardware_hooks_active.load(Ordering::Acquire);
        let hooks_degraded = self.hardware_hooks_degraded.load(Ordering::Acquire);
        let audit_degraded = self.audit_degraded.load(Ordering::Acquire);
        let lock_unknown = inner.workstation_lock_state == "unknown";
        let security_posture = if hooks_degraded || audit_degraded || lock_unknown {
            "degraded"
        } else {
            "hardened"
        };
        SafetyState {
            paused_by_human: inner.paused_by_human,
            manual_pause: inner.manual_pause,
            human_deadzone_px: inner.human_deadzone_px,
            privacy_blocklist: inner.privacy_blocklist.clone(),
            privacy_mode: inner.privacy_mode.as_str().to_string(),
            privacy_allowlist: inner.privacy_allowlist.clone(),
            last_takeover_reason: inner.last_takeover_reason.clone(),
            emergency_stop_active: self.is_stopped(),
            launch_allowlist: inner.launch_allowlist.clone(),
            hardware_hooks_active: hooks_active,
            hardware_hooks_degraded: hooks_degraded,
            hardware_hooks_error: inner.hardware_hooks_error.clone(),
            workstation_locked: self.workstation_locked.load(Ordering::Acquire),
            workstation_lock_state: inner.workstation_lock_state.clone(),
            audit_degraded,
            audit_write_errors: inner.audit_write_errors,
            security_posture: security_posture.to_string(),
            pending_approvals,
            hook_heartbeat_age_ms: inner.hook_heartbeat_age_ms,
            require_physical_approval: false,
            approval_pubkey_configured: false,
            ipc_available: self.ipc_available.load(Ordering::Acquire),
            ipc_error: inner.ipc_error.clone(),
            allow_untargeted_input: self.allow_untargeted_input.load(Ordering::Acquire),
            allow_terminal_input: self.allow_terminal_input.load(Ordering::Acquire),
            physical_approval_mode: String::new(),
            hardware_hooks_last_probe_ok_ms: inner.hardware_hooks_last_probe_ok_ms,
        }
    }

    /// Checks if human input should preempt the active batch.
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
            let reason = "Physical ESC key pressed — human takeover activated".to_string();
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

    fn matches_keywords(w: &WindowInfo, keywords: &[String]) -> bool {
        if keywords.is_empty() {
            return false;
        }
        let title = w.title.to_lowercase();
        let proc_name = w.process_name.to_lowercase();
        keywords
            .iter()
            .any(|kw| title.contains(kw) || proc_name.contains(kw))
    }

    /// Returns true if a window should be hidden under the active privacy mode.
    pub fn is_window_blocked(&self, w: &WindowInfo) -> bool {
        let inner = self.inner.read();
        match inner.privacy_mode {
            PrivacyMode::Blocklist => Self::matches_keywords(w, &inner.privacy_blocklist),
            PrivacyMode::Allowlist => !Self::matches_keywords(w, &inner.privacy_allowlist),
        }
    }

    /// Returns rectangles of visible allowlisted windows (used when `privacy_mode == Allowlist`).
    pub fn allowlisted_window_rects(&self, windows: &[WindowInfo]) -> Vec<Rect> {
        let inner = self.inner.read();
        windows
            .iter()
            .filter(|w| !w.is_minimized)
            .filter(|w| Self::matches_keywords(w, &inner.privacy_allowlist))
            .map(|w| w.bounds)
            .collect()
    }

    /// Returns drag-padded rectangles of visible blocked windows unioned with recently masked
    /// rectangles (250 ms hold) so dragging a sensitive window minimizes edge leakage.
    pub fn privacy_masks_for_windows(&self, windows: &[WindowInfo]) -> Vec<Rect> {
        let mut inner = self.inner.write();
        let now = Instant::now();
        inner
            .recent_masks
            .retain(|(_, ts)| now.duration_since(*ts) <= RECENT_MASK_HOLD);

        let mut current: Vec<Rect> = Vec::new();
        for w in windows.iter().filter(|w| !w.is_minimized) {
            let blocked = match inner.privacy_mode {
                PrivacyMode::Blocklist => Self::matches_keywords(w, &inner.privacy_blocklist),
                PrivacyMode::Allowlist => !Self::matches_keywords(w, &inner.privacy_allowlist),
            };
            if blocked {
                let padded = pad_rect(w.bounds, PRIVACY_MASK_PAD_PX);
                current.push(padded);
                inner.recent_masks.push((padded, now));
            }
        }

        // Bound history size while keeping recent drag trail covered.
        if inner.recent_masks.len() > 64 {
            let drain = inner.recent_masks.len() - 64;
            inner.recent_masks.drain(0..drain);
        }

        let mut out = current;
        for (r, _) in &inner.recent_masks {
            if !out.contains(r) {
                out.push(*r);
            }
        }
        out
    }

    /// Redacts window titles and process names for blocked windows before returning metadata.
    pub fn redact_windows(&self, windows: &[WindowInfo]) -> Vec<WindowInfo> {
        let inner = self.inner.read();
        windows
            .iter()
            .map(|w| {
                let blocked = match inner.privacy_mode {
                    PrivacyMode::Blocklist => Self::matches_keywords(w, &inner.privacy_blocklist),
                    PrivacyMode::Allowlist => !Self::matches_keywords(w, &inner.privacy_allowlist),
                };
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

    /// Returns true if an accessibility element query would inspect a blocked window.
    pub fn should_block_elements(&self, windows: &[WindowInfo], app_filter: Option<&str>) -> bool {
        let inner = self.inner.read();
        let is_blocked = |w: &WindowInfo| match inner.privacy_mode {
            PrivacyMode::Blocklist => Self::matches_keywords(w, &inner.privacy_blocklist),
            PrivacyMode::Allowlist => !Self::matches_keywords(w, &inner.privacy_allowlist),
        };

        if let Some(app) = app_filter {
            let needle = app.to_lowercase();
            if inner.privacy_mode == PrivacyMode::Blocklist
                && inner.privacy_blocklist.iter().any(|kw| needle.contains(kw))
            {
                return true;
            }
            if let Some(target) = windows.iter().find(|w| {
                w.title.to_lowercase().contains(&needle)
                    || w.process_name.to_lowercase().contains(&needle)
            }) {
                return is_blocked(target);
            }
            return inner.privacy_mode == PrivacyMode::Allowlist;
        }

        windows.iter().any(|w| w.is_foreground && is_blocked(w))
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

    fn is_system_shell_key_set(keys: &BTreeSet<String>) -> bool {
        // Any combo containing the Win/Meta/Super key targets the OS shell (H4).
        if keys.contains("win") {
            return true;
        }
        const SHELL_SETS: &[&[&str]] = &[
            &["alt", "tab"],
            &["alt", "escape"],
            &["ctrl", "escape"],
            &["ctrl", "alt", "delete"],
            &["alt", "f4"],
            &["ctrl", "shift", "escape"],
            &["alt", "space"],
        ];
        SHELL_SETS
            .iter()
            .any(|blocked| blocked.iter().all(|k| keys.contains(*k)))
    }

    /// Returns true if `combo` targets the OS shell rather than the focused application (H4).
    pub fn is_system_shell_combo(combo: &str) -> bool {
        let keys = Self::key_set(combo);
        Self::is_system_shell_key_set(&keys)
    }

    /// Detects multi-step shell combos (e.g., `KeyDown("win")` followed by `Press("r")`).
    pub fn is_system_shell_with_held(held_keys: &[String], next_combo_or_key: &str) -> bool {
        let mut combined = Self::key_set(next_combo_or_key);
        for h in held_keys {
            let ck = Self::canonical_key(h);
            if !ck.is_empty() {
                combined.insert(ck);
            }
        }
        Self::is_system_shell_key_set(&combined)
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
    fn cursor_divergence_triggers_human_takeover_and_requires_admin_or_hw_resume() {
        let guard = SafetyGuard::new();
        guard.record_synthetic_cursor(500, 500);
        assert!(guard.check_takeover((505, 504), false).is_none());
        let reason = guard.check_takeover((650, 500), false);
        assert!(reason.is_some());
        assert!(guard.state().paused_by_human);
        assert!(guard.is_stopped());

        assert!(guard.resume_with_role(Role::Operator).is_err());
        assert!(guard.is_stopped());
        guard.resume_by_hardware();
        assert!(!guard.is_stopped());
        assert!(!guard.state().paused_by_human);
    }

    #[test]
    fn blocklist_rbac_drag_padding_and_allowlist_mode() {
        let guard = SafetyGuard::new();
        assert!(guard
            .set_blocklist_with_role(vec![], Role::Operator)
            .is_err());
        guard.add_blocklist(vec!["keepassxc".into(), "vault".into()]);
        assert!(guard
            .state()
            .privacy_blocklist
            .contains(&"keepassxc".to_string()));
        // Expanded defaults present
        assert!(guard
            .state()
            .privacy_blocklist
            .contains(&"metamask".to_string()));

        let wins = vec![
            WindowInfo {
                id: 1,
                title: "1Password Vault".into(),
                process_name: "1Password.exe".into(),
                pid: 100,
                bounds: Rect::new(20, 20, 400, 300),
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
        // Drag-padded by PRIVACY_MASK_PAD_PX
        assert_eq!(
            masks[0],
            Rect::new(
                20 - PRIVACY_MASK_PAD_PX,
                20 - PRIVACY_MASK_PAD_PX,
                400 + (PRIVACY_MASK_PAD_PX * 2) as u32,
                300 + (PRIVACY_MASK_PAD_PX * 2) as u32,
            )
        );

        let redacted = guard.redact_windows(&wins);
        assert_eq!(redacted[0].title, "[REDACTED]");
        assert_eq!(redacted[0].process_name, "[REDACTED]");
        assert_eq!(redacted[1].title, "Notepad");

        // Allowlist mode blocks everything except explicit allowlist
        let allow_guard =
            SafetyGuard::new_with_config(vec![], PrivacyMode::Allowlist, vec!["notepad".into()]);
        assert!(allow_guard.is_window_blocked(&wins[0]));
        assert!(!allow_guard.is_window_blocked(&wins[1]));
        assert_eq!(allow_guard.allowlisted_window_rects(&wins).len(), 1);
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

        assert!(SafetyGuard::is_destructive_with_held(
            &["lalt".into()],
            "f4"
        ));
        assert!(SafetyGuard::is_destructive_with_held(
            &["ctrl".into(), "alt".into()],
            "delete"
        ));
        assert!(!SafetyGuard::is_destructive_with_held(
            &["ctrl".into()],
            "c"
        ));
    }
}
