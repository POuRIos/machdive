use crate::protocol::ActionStep;
use crate::safety::SafetyGuard;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CONVERSATION_TURNS: usize = 200;

/// Unified interaction mode sharing the exact same MachDive session, permissions, and safety controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InteractionMode {
    #[default]
    Typed,
    Voice,
}

impl InteractionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            InteractionMode::Typed => "typed",
            InteractionMode::Voice => "voice",
        }
    }
}

/// Live conversational voice loop state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VoiceSessionState {
    #[default]
    Idle,
    Listening,
    Thinking,
    Speaking,
    AwaitingApproval,
    Paused,
}

/// Voice runtime configuration shared between Cockpit UI, HTTP/WS, and Python voice companion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceConfig {
    #[serde(default = "default_true")]
    pub tts_enabled: bool,
    #[serde(default = "default_true")]
    pub barge_in_enabled: bool,
    #[serde(default = "default_lang")]
    pub language: String,
    #[serde(default = "default_speech_rate")]
    pub speech_rate: f32,
}

fn default_true() -> bool {
    true
}
fn default_lang() -> String {
    "en-US".to_string()
}
fn default_speech_rate() -> f32 {
    1.0
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            tts_enabled: true,
            barge_in_enabled: true,
            language: default_lang(),
            speech_rate: 1.0,
        }
    }
}

/// Single turn in the unified typed + voice conversation log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationTurn {
    pub id: u64,
    pub timestamp_ms: u64,
    pub speaker: String,
    pub mode: InteractionMode,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_steps: Option<usize>,
}

/// Snapshot returned by `GET /voice/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceStatus {
    pub ok: bool,
    pub state: VoiceSessionState,
    pub active_mode: InteractionMode,
    pub turn_count: usize,
    pub barge_in_count: u64,
    pub config: VoiceConfig,
    pub active_subscribers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reply_text: Option<String>,
}

/// Request payload for `POST /interact` and `machdive_interact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractRequest {
    pub text: String,
    #[serde(default)]
    pub mode: InteractionMode,
    #[serde(default = "default_true")]
    pub execute: bool,
    #[serde(default = "default_true")]
    pub observe_context: bool,
    #[serde(default)]
    pub approval_token: Option<String>,
}

/// Response payload for `POST /interact` and `machdive_interact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InteractResponse {
    pub ok: bool,
    pub mode: InteractionMode,
    pub intent: String,
    pub reply_text: String,
    pub speak: bool,
    pub voice_state: VoiceSessionState,
    pub requires_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_request: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_steps: Option<Vec<ActionStep>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_steps: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_window_title: Option<String>,
    pub user_turn_id: u64,
    pub assistant_turn_id: u64,
}

/// Thread-safe shared conversation & live voice state store.
pub struct ConversationStore {
    inner: RwLock<ConversationInner>,
}

struct ConversationInner {
    next_id: u64,
    turns: VecDeque<ConversationTurn>,
    state: VoiceSessionState,
    active_mode: InteractionMode,
    config: VoiceConfig,
    barge_in_count: u64,
    last_reply_text: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ConversationStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(ConversationInner {
                next_id: 1,
                turns: VecDeque::with_capacity(64),
                state: VoiceSessionState::Idle,
                active_mode: InteractionMode::Typed,
                config: VoiceConfig::default(),
                barge_in_count: 0,
                last_reply_text: None,
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_turn(
        &self,
        speaker: &str,
        mode: InteractionMode,
        text: impl Into<String>,
        intent: Option<String>,
        requires_approval: bool,
        approval_request_id: Option<String>,
        executed_steps: Option<usize>,
    ) -> ConversationTurn {
        let mut inner = self.inner.write();
        let id = inner.next_id;
        inner.next_id += 1;
        let clean: String = text.into().chars().take(4096).collect();
        if speaker == "assistant" {
            inner.last_reply_text = Some(clean.clone());
        } else {
            inner.active_mode = mode;
        }
        let turn = ConversationTurn {
            id,
            timestamp_ms: now_ms(),
            speaker: speaker.to_string(),
            mode,
            text: clean,
            intent,
            requires_approval,
            approval_request_id,
            executed_steps,
        };
        while inner.turns.len() >= MAX_CONVERSATION_TURNS {
            inner.turns.pop_front();
        }
        inner.turns.push_back(turn.clone());
        turn
    }

    pub fn since(&self, since_id: u64, limit: usize) -> Vec<ConversationTurn> {
        let cap = limit.clamp(1, MAX_CONVERSATION_TURNS);
        let inner = self.inner.read();
        inner
            .turns
            .iter()
            .filter(|t| t.id > since_id)
            .rev()
            .take(cap)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn set_state(&self, state: VoiceSessionState) {
        self.inner.write().state = state;
    }

    pub fn record_barge_in(&self) -> u64 {
        let mut inner = self.inner.write();
        inner.barge_in_count = inner.barge_in_count.saturating_add(1);
        inner.state = VoiceSessionState::Listening;
        inner.barge_in_count
    }

    pub fn update_config(
        &self,
        tts_enabled: Option<bool>,
        barge_in_enabled: Option<bool>,
        language: Option<String>,
        speech_rate: Option<f32>,
    ) -> VoiceConfig {
        let mut inner = self.inner.write();
        if let Some(v) = tts_enabled {
            inner.config.tts_enabled = v;
        }
        if let Some(v) = barge_in_enabled {
            inner.config.barge_in_enabled = v;
        }
        if let Some(lang) = language {
            let trimmed = lang.trim();
            if !trimmed.is_empty() && trimmed.len() <= 16 {
                inner.config.language = trimmed.to_string();
            }
        }
        if let Some(rate) = speech_rate {
            inner.config.speech_rate = rate.clamp(0.5, 2.0);
        }
        inner.config.clone()
    }

    pub fn status(&self, active_subscribers: usize) -> VoiceStatus {
        let inner = self.inner.read();
        VoiceStatus {
            ok: true,
            state: inner.state,
            active_mode: inner.active_mode,
            turn_count: inner.turns.len(),
            barge_in_count: inner.barge_in_count,
            config: inner.config.clone(),
            active_subscribers,
            last_reply_text: inner.last_reply_text.clone(),
        }
    }
}

impl Default for ConversationStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic desktop intent parsed identically from voice transcripts and typed messages.
#[derive(Debug, Clone)]
pub enum ParsedIntent {
    EmergencyPause,
    RefuseSelfApproval,
    ReportStatus,
    DescribeScreen,
    ListWindows,
    ListAudit,
    ListApprovals,
    HudToggle(bool),
    RecordClip(f32),
    PlannedBatch {
        label: String,
        steps: Vec<ActionStep>,
        destructive: bool,
    },
    ConversationalQuery,
}

impl ParsedIntent {
    pub fn name(&self) -> &'static str {
        match self {
            ParsedIntent::EmergencyPause => "emergency_pause",
            ParsedIntent::RefuseSelfApproval => "refuse_self_approval",
            ParsedIntent::ReportStatus => "report_status",
            ParsedIntent::DescribeScreen => "describe_screen",
            ParsedIntent::ListWindows => "list_windows",
            ParsedIntent::ListAudit => "list_audit",
            ParsedIntent::ListApprovals => "list_approvals",
            ParsedIntent::HudToggle(true) => "hud_on",
            ParsedIntent::HudToggle(false) => "hud_off",
            ParsedIntent::RecordClip(_) => "record_clip",
            ParsedIntent::PlannedBatch {
                destructive: true, ..
            } => "destructive_action_request",
            ParsedIntent::PlannedBatch {
                destructive: false, ..
            } => "desktop_action",
            ParsedIntent::ConversationalQuery => "conversation",
        }
    }
}

fn parse_two_coords(s: &str) -> Option<(i32, i32)> {
    let cleaned = s.replace(',', " ");
    let nums: Vec<i32> = cleaned
        .split_whitespace()
        .filter_map(|tok| tok.parse::<i32>().ok())
        .collect();
    if nums.len() >= 2 {
        Some((nums[0], nums[1]))
    } else {
        None
    }
}

/// Parses a voice transcript or typed command into a safe structured desktop intent.
/// Destructive operations are always marked `destructive: true` so they route through
/// out-of-band human approval; self-approval attempts via voice/text are explicitly refused.
pub fn parse_utterance(raw: &str) -> ParsedIntent {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let norm = lower.trim_end_matches(['.', '!', '?']).trim();

    if matches!(
        norm,
        "stop" | "pause" | "freeze" | "halt" | "emergency stop" | "pause everything" | "stop now"
    ) {
        return ParsedIntent::EmergencyPause;
    }

    if norm.starts_with("approve ")
        || norm == "approve"
        || norm.starts_with("self approve")
        || norm.starts_with("grant approval")
        || norm.starts_with("override safety")
    {
        return ParsedIntent::RefuseSelfApproval;
    }

    if matches!(
        norm,
        "status" | "system status" | "health" | "are you ready" | "check status"
    ) {
        return ParsedIntent::ReportStatus;
    }

    if norm.contains("what is on my screen")
        || norm.contains("what's on my screen")
        || norm.contains("describe screen")
        || norm.contains("describe my screen")
        || norm.contains("what do you see")
    {
        return ParsedIntent::DescribeScreen;
    }

    if norm.contains("list windows")
        || norm.contains("open windows")
        || norm.contains("what windows")
        || norm.contains("show windows")
    {
        return ParsedIntent::ListWindows;
    }

    if norm.contains("pending approval") || norm.contains("show approval") {
        return ParsedIntent::ListApprovals;
    }

    if norm.contains("audit log") || norm == "audit" || norm.contains("security log") {
        return ParsedIntent::ListAudit;
    }

    if norm == "hud on" || norm == "show hud" || norm == "enable hud" {
        return ParsedIntent::HudToggle(true);
    }
    if norm == "hud off" || norm == "hide hud" || norm == "disable hud" {
        return ParsedIntent::HudToggle(false);
    }

    if norm.contains("record clip") || norm.contains("save clip") || norm == "clip" {
        return ParsedIntent::RecordClip(2.0);
    }

    for prefix in ["focus ", "switch to ", "bring up "] {
        if let Some(rest) = norm.strip_prefix(prefix) {
            let app = trimmed[trimmed.len() - rest.len()..]
                .trim_end_matches(['.', '!', '?'])
                .trim()
                .to_string();
            if !app.is_empty() {
                return ParsedIntent::PlannedBatch {
                    label: format!("focus {app}"),
                    steps: vec![ActionStep::Focus { app }],
                    destructive: false,
                };
            }
        }
    }

    if let Some(rest) = norm.strip_prefix("minimize ") {
        let app = rest.trim().to_string();
        if !app.is_empty() {
            return ParsedIntent::PlannedBatch {
                label: format!("minimize {app}"),
                steps: vec![ActionStep::Minimize { app }],
                destructive: false,
            };
        }
    }
    if let Some(rest) = norm.strip_prefix("maximize ") {
        let app = rest.trim().to_string();
        if !app.is_empty() {
            return ParsedIntent::PlannedBatch {
                label: format!("maximize {app}"),
                steps: vec![ActionStep::Maximize { app }],
                destructive: false,
            };
        }
    }
    if let Some(rest) = norm.strip_prefix("restore ") {
        let app = rest.trim().to_string();
        if !app.is_empty() {
            return ParsedIntent::PlannedBatch {
                label: format!("restore {app}"),
                steps: vec![ActionStep::Restore { app }],
                destructive: false,
            };
        }
    }

    for prefix in ["close window ", "close "] {
        if let Some(rest) = norm.strip_prefix(prefix) {
            let app = trimmed[trimmed.len() - rest.len()..]
                .trim_end_matches(['.', '!', '?'])
                .trim()
                .to_string();
            if !app.is_empty() {
                return ParsedIntent::PlannedBatch {
                    label: format!("close_window {app}"),
                    steps: vec![ActionStep::CloseWindow { app }],
                    destructive: true,
                };
            }
        }
    }

    if let Some(rest) = lower
        .strip_prefix("type ")
        .or_else(|| lower.strip_prefix("write "))
    {
        let text = trimmed[trimmed.len() - rest.len()..].to_string();
        if !text.is_empty() {
            return ParsedIntent::PlannedBatch {
                label: "type text".to_string(),
                steps: vec![ActionStep::Type { text, enter: false }],
                destructive: false,
            };
        }
    }

    if let Some(rest) = lower.strip_prefix("paste ") {
        let text = trimmed[trimmed.len() - rest.len()..].to_string();
        if !text.is_empty() {
            return ParsedIntent::PlannedBatch {
                label: "paste text".to_string(),
                steps: vec![ActionStep::Paste {
                    text,
                    enter: false,
                    restore_clipboard: true,
                }],
                destructive: false,
            };
        }
    }

    if let Some(combo_raw) = norm.strip_prefix("press ") {
        let combo = combo_raw.trim().replace(' ', "+");
        if !combo.is_empty() {
            let destructive = SafetyGuard::is_destructive_combo(&combo);
            return ParsedIntent::PlannedBatch {
                label: format!("press {combo}"),
                steps: vec![ActionStep::Press { combo }],
                destructive,
            };
        }
    }

    if let Some(rest) = norm
        .strip_prefix("click at ")
        .or_else(|| norm.strip_prefix("click "))
    {
        if let Some((x, y)) = parse_two_coords(rest) {
            return ParsedIntent::PlannedBatch {
                label: format!("click ({x}, {y})"),
                steps: vec![ActionStep::Click { x, y }],
                destructive: false,
            };
        }
    }

    if let Some(rest) = norm
        .strip_prefix("move to ")
        .or_else(|| norm.strip_prefix("move mouse to "))
    {
        if let Some((x, y)) = parse_two_coords(rest) {
            return ParsedIntent::PlannedBatch {
                label: format!("move ({x}, {y})"),
                steps: vec![ActionStep::Move {
                    x,
                    y,
                    smooth_ms: 80,
                }],
                destructive: false,
            };
        }
    }

    if norm.contains("scroll down") {
        return ParsedIntent::PlannedBatch {
            label: "scroll down".to_string(),
            steps: vec![ActionStep::Scroll {
                x: 960,
                y: 540,
                delta: -5,
            }],
            destructive: false,
        };
    }
    if norm.contains("scroll up") {
        return ParsedIntent::PlannedBatch {
            label: "scroll up".to_string(),
            steps: vec![ActionStep::Scroll {
                x: 960,
                y: 540,
                delta: 5,
            }],
            destructive: false,
        };
    }

    ParsedIntent::ConversationalQuery
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversation_store_unifies_typed_and_voice_turns() {
        let store = ConversationStore::new();
        let t1 = store.push_turn(
            "user",
            InteractionMode::Typed,
            "status",
            Some("report_status".into()),
            false,
            None,
            None,
        );
        let t2 = store.push_turn(
            "assistant",
            InteractionMode::Typed,
            "All systems hardened.",
            Some("report_status".into()),
            false,
            None,
            None,
        );
        let t3 = store.push_turn(
            "user",
            InteractionMode::Voice,
            "close Notepad",
            Some("destructive_action_request".into()),
            true,
            Some("req_1".into()),
            None,
        );
        assert_eq!(t1.id, 1);
        assert_eq!(t2.id, 2);
        assert_eq!(t3.id, 3);
        let hist = store.since(0, 10);
        assert_eq!(hist.len(), 3);
        assert_eq!(hist[0].mode, InteractionMode::Typed);
        assert_eq!(hist[2].mode, InteractionMode::Voice);
        assert!(hist[2].requires_approval);

        let b = store.record_barge_in();
        assert_eq!(b, 1);
        let st = store.status(2);
        assert_eq!(st.state, VoiceSessionState::Listening);
        assert_eq!(st.barge_in_count, 1);
        assert_eq!(st.active_subscribers, 2);
    }

    #[test]
    fn intent_parser_enforces_safety_and_routes_destructive_actions() {
        assert!(matches!(
            parse_utterance("Stop!"),
            ParsedIntent::EmergencyPause
        ));
        assert!(matches!(
            parse_utterance("approve request 123"),
            ParsedIntent::RefuseSelfApproval
        ));
        assert!(matches!(
            parse_utterance("what is on my screen?"),
            ParsedIntent::DescribeScreen
        ));

        match parse_utterance("close Notepad") {
            ParsedIntent::PlannedBatch {
                destructive, steps, ..
            } => {
                assert!(destructive);
                assert!(matches!(steps[0], ActionStep::CloseWindow { .. }));
            }
            other => panic!("Expected destructive PlannedBatch, got {other:?}"),
        }

        match parse_utterance("press alt+f4") {
            ParsedIntent::PlannedBatch { destructive, .. } => assert!(destructive),
            other => panic!("Expected destructive press batch, got {other:?}"),
        }

        match parse_utterance("click at 120, 340") {
            ParsedIntent::PlannedBatch {
                destructive, steps, ..
            } => {
                assert!(!destructive);
                assert!(matches!(steps[0], ActionStep::Click { x: 120, y: 340 }));
            }
            other => panic!("Expected click batch, got {other:?}"),
        }
    }
}
