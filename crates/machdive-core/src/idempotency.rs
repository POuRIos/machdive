//! Idempotency tracking and explicit action transaction lifecycle state (F-07, F-13).
//!
//! Tracks every action batch and stateful voice tool call from `prepared` through
//! `executing`, `committed`, `finalization_failed`, `failed`, and `result_delivered`.
//! Concurrent or repeated retries bearing the same `(role_scope, idempotency_key)`
//! never execute the underlying desktop action twice.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_IDEMPOTENCY_TTL_MS: u64 = 10 * 60 * 1000;
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Explicit lifecycle state of an action or stateful tool transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTxLifecycle {
    Prepared,
    Executing,
    Committed,
    FinalizationFailed,
    Failed,
    ResultDelivered,
}

impl ActionTxLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionTxLifecycle::Prepared => "prepared",
            ActionTxLifecycle::Executing => "executing",
            ActionTxLifecycle::Committed => "committed",
            ActionTxLifecycle::FinalizationFailed => "finalization_failed",
            ActionTxLifecycle::Failed => "failed",
            ActionTxLifecycle::ResultDelivered => "result_delivered",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ActionTxLifecycle::Committed
                | ActionTxLifecycle::FinalizationFailed
                | ActionTxLifecycle::Failed
                | ActionTxLifecycle::ResultDelivered
        )
    }
}

/// Sanitized transaction record retrievable via `GET /tx/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionTransactionRecord {
    pub tx_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_hash: Option<String>,
    pub role_scope: String,
    pub operation: String,
    pub state: ActionTxLifecycle,
    pub action_executed: bool,
    pub executed_steps: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_tx_id: Option<String>,
    pub http_status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub duplicate_hits: u64,
    #[serde(default)]
    pub created_epoch: u64,
}

/// Result of attempting to start a transaction with an optional idempotency key.
#[derive(Debug, Clone)]
pub enum BeginOutcome {
    Started(String),
    InFlight(String),
    Completed(Box<ActionTransactionRecord>),
    Conflict(String),
    StaleEpoch(String),
}

struct StoreInner {
    by_tx_id: HashMap<String, ActionTransactionRecord>,
    by_key: HashMap<String, String>,
    max_entries: usize,
    ttl_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn scoped_key(role_scope: &str, key: &str) -> String {
    format!("{role_scope}:{key}")
}

/// Normalizes and validates a caller-supplied idempotency key.
pub fn normalize_idempotency_key(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '\r' || c == '\n')
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Bounded in-memory idempotency and transaction status store with WAL seed recovery.
pub struct IdempotencyStore {
    inner: Mutex<StoreInner>,
}

impl IdempotencyStore {
    pub fn new(max_entries: usize, ttl_ms: u64) -> Self {
        Self {
            inner: Mutex::new(StoreInner {
                by_tx_id: HashMap::new(),
                by_key: HashMap::new(),
                max_entries: max_entries.clamp(32, 8192),
                ttl_ms: ttl_ms.max(1_000),
            }),
        }
    }

    fn prune_locked(inner: &mut StoreInner, now: u64) {
        let ttl = inner.ttl_ms;
        let expired: Vec<String> = inner
            .by_tx_id
            .iter()
            .filter(|(_, rec)| {
                rec.state.is_terminal() && now.saturating_sub(rec.updated_at_ms) >= ttl
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(rec) = inner.by_tx_id.remove(&id) {
                if let Some(ref k) = rec.idempotency_key {
                    let sk = scoped_key(&rec.role_scope, k);
                    if inner.by_key.get(&sk).map(String::as_str) == Some(id.as_str()) {
                        inner.by_key.remove(&sk);
                    }
                }
            }
        }
        while inner.by_tx_id.len() >= inner.max_entries {
            let oldest = inner
                .by_tx_id
                .iter()
                .filter(|(_, r)| r.state.is_terminal())
                .min_by_key(|(_, r)| r.updated_at_ms)
                .map(|(id, _)| id.clone())
                .or_else(|| {
                    // Safety valve: evict abandoned non-terminal entries older than 2x TTL
                    // so leaked callers cannot bypass max_entries.
                    let stale_cutoff = ttl.saturating_mul(2);
                    inner
                        .by_tx_id
                        .iter()
                        .filter(|(_, r)| now.saturating_sub(r.updated_at_ms) >= stale_cutoff)
                        .min_by_key(|(_, r)| r.updated_at_ms)
                        .map(|(id, _)| id.clone())
                });
            let Some(id) = oldest else {
                break;
            };
            if let Some(rec) = inner.by_tx_id.remove(&id) {
                if let Some(ref k) = rec.idempotency_key {
                    let sk = scoped_key(&rec.role_scope, k);
                    if inner.by_key.get(&sk).map(String::as_str) == Some(id.as_str()) {
                        inner.by_key.remove(&sk);
                    }
                }
            }
        }
    }

    /// Registers a new transaction (or returns the existing in-flight/completed record if deduplicated).
    /// Returns `BeginOutcome::Conflict(existing_tx_id)` if the same `(role_scope, idempotency_key)`
    /// is reused with a different `request_hash`.
    pub fn try_begin(
        &self,
        role_scope: &str,
        idempotency_key: Option<&str>,
        tx_id: String,
        operation: &str,
        request_hash: Option<&str>,
    ) -> BeginOutcome {
        self.try_begin_in_epoch(role_scope, idempotency_key, tx_id, operation, request_hash, 0)
    }

    pub fn try_begin_in_epoch(
        &self,
        role_scope: &str,
        idempotency_key: Option<&str>,
        tx_id: String,
        operation: &str,
        request_hash: Option<&str>,
        current_epoch: u64,
    ) -> BeginOutcome {
        let now = now_ms();
        let mut inner = self.inner.lock();
        Self::prune_locked(&mut inner, now);

        if let Some(key) = idempotency_key {
            let sk = scoped_key(role_scope, key);
            if let Some(existing_tx_id) = inner.by_key.get(&sk).cloned() {
                if let Some(rec) = inner.by_tx_id.get_mut(&existing_tx_id) {
                    if current_epoch > 0
                        && rec.created_epoch > 0
                        && rec.created_epoch != current_epoch
                    {
                        return BeginOutcome::StaleEpoch(existing_tx_id);
                    }
                    if let (Some(prev_h), Some(cur_h)) = (rec.request_hash.as_deref(), request_hash)
                    {
                        if prev_h != cur_h {
                            return BeginOutcome::Conflict(existing_tx_id);
                        }
                    }
                    rec.duplicate_hits = rec.duplicate_hits.saturating_add(1);
                    rec.updated_at_ms = now;
                    return if rec.state.is_terminal() {
                        BeginOutcome::Completed(Box::new(rec.clone()))
                    } else {
                        BeginOutcome::InFlight(existing_tx_id)
                    };
                }
            }
            inner.by_key.insert(sk, tx_id.clone());
        }

        let rec = ActionTransactionRecord {
            tx_id: tx_id.clone(),
            idempotency_key: idempotency_key.map(ToOwned::to_owned),
            request_hash: request_hash.map(ToOwned::to_owned),
            role_scope: role_scope.to_string(),
            operation: operation.to_string(),
            state: ActionTxLifecycle::Prepared,
            action_executed: false,
            executed_steps: 0,
            wal_tx_id: None,
            http_status: 0,
            result: None,
            error: None,
            created_at_ms: now,
            updated_at_ms: now,
            duplicate_hits: 0,
            created_epoch: current_epoch,
        };
        inner.by_tx_id.insert(tx_id.clone(), rec);
        BeginOutcome::Started(tx_id)
    }

    /// Marks all non-terminal transactions belonging to `old_epoch` (or all if `old_epoch == 0`)
    /// as `Failed` with `reason` (H2). Returns the count of aborted transactions.
    pub fn abort_all_in_flight_for_epoch(&self, old_epoch: u64, reason: &str) -> usize {
        let now = now_ms();
        let mut inner = self.inner.lock();
        let mut aborted = 0usize;
        for rec in inner.by_tx_id.values_mut() {
            if !rec.state.is_terminal() && (old_epoch == 0 || rec.created_epoch == old_epoch) {
                rec.state = ActionTxLifecycle::Failed;
                rec.http_status = 401;
                rec.error = Some(reason.to_string());
                rec.updated_at_ms = now;
                aborted = aborted.saturating_add(1);
            }
        }
        aborted
    }

    /// Transitions a non-terminal transaction to `Failed` when aborted or cancelled before completion.
    pub fn abort_if_non_terminal(&self, tx_id: &str, http_status: u16, error: &str) {
        let mut inner = self.inner.lock();
        if let Some(rec) = inner.by_tx_id.get_mut(tx_id) {
            if !rec.state.is_terminal() {
                rec.state = ActionTxLifecycle::Failed;
                rec.action_executed = false;
                rec.http_status = http_status;
                rec.error = Some(error.to_string());
                rec.updated_at_ms = now_ms();
            }
        }
    }

    /// Transitions a transaction to `Executing` immediately before running mutating steps.
    pub fn mark_executing(&self, tx_id: &str, wal_tx_id: Option<&str>) {
        let mut inner = self.inner.lock();
        if let Some(rec) = inner.by_tx_id.get_mut(tx_id) {
            rec.state = ActionTxLifecycle::Executing;
            if let Some(wid) = wal_tx_id {
                rec.wal_tx_id = Some(wid.to_string());
            }
            rec.updated_at_ms = now_ms();
        }
    }

    /// Records a terminal outcome for `tx_id` so subsequent duplicate retries return the same result.
    #[allow(clippy::too_many_arguments)]
    pub fn complete(
        &self,
        tx_id: &str,
        state: ActionTxLifecycle,
        action_executed: bool,
        executed_steps: usize,
        wal_tx_id: Option<String>,
        http_status: u16,
        result: Option<serde_json::Value>,
        error: Option<String>,
    ) {
        let mut inner = self.inner.lock();
        if let Some(rec) = inner.by_tx_id.get_mut(tx_id) {
            rec.state = state;
            rec.action_executed = action_executed;
            rec.executed_steps = executed_steps;
            if wal_tx_id.is_some() {
                rec.wal_tx_id = wal_tx_id;
            }
            rec.http_status = http_status;
            rec.result = result;
            rec.error = error;
            rec.updated_at_ms = now_ms();
        }
    }

    /// Marks a committed transaction as having had its response delivered.
    pub fn mark_delivered(&self, tx_id: &str) {
        let mut inner = self.inner.lock();
        if let Some(rec) = inner.by_tx_id.get_mut(tx_id) {
            if rec.state == ActionTxLifecycle::Committed {
                rec.state = ActionTxLifecycle::ResultDelivered;
                rec.updated_at_ms = now_ms();
            }
        }
    }

    pub fn get_by_tx_id(&self, tx_id: &str) -> Option<ActionTransactionRecord> {
        let inner = self.inner.lock();
        inner.by_tx_id.get(tx_id).cloned()
    }

    pub fn get_by_key(&self, role_scope: &str, key: &str) -> Option<ActionTransactionRecord> {
        let sk = scoped_key(role_scope, key);
        let inner = self.inner.lock();
        let tx_id = inner.by_key.get(&sk)?;
        inner.by_tx_id.get(tx_id).cloned()
    }

    /// Seeds a recovered idempotency key discovered in the durable WAL on startup.
    pub fn seed_recovered_key(
        &self,
        role_scope: &str,
        key: &str,
        wal_tx_id: &str,
        state: ActionTxLifecycle,
    ) {
        let now = now_ms();
        let mut inner = self.inner.lock();
        let sk = scoped_key(role_scope, key);
        if inner.by_key.contains_key(&sk) {
            return;
        }
        let rec = ActionTransactionRecord {
            tx_id: wal_tx_id.to_string(),
            idempotency_key: Some(key.to_string()),
            request_hash: None,
            role_scope: role_scope.to_string(),
            operation: "recovered_wal_tx".to_string(),
            state,
            action_executed: matches!(
                state,
                ActionTxLifecycle::Committed | ActionTxLifecycle::FinalizationFailed
            ),
            executed_steps: 0,
            wal_tx_id: Some(wal_tx_id.to_string()),
            http_status: if state == ActionTxLifecycle::Committed {
                200
            } else {
                503
            },
            result: None,
            error: if state == ActionTxLifecycle::FinalizationFailed {
                Some("Recovered unresolved WAL transaction for this idempotency key".to_string())
            } else {
                None
            },
            created_at_ms: now,
            updated_at_ms: now,
            duplicate_hits: 0,
            created_epoch: 0,
        };
        inner.by_key.insert(sk, wal_tx_id.to_string());
        inner.by_tx_id.insert(wal_tx_id.to_string(), rec);
    }
}

impl Default for IdempotencyStore {
    fn default() -> Self {
        Self::new(MAX_IDEMPOTENCY_ENTRIES, DEFAULT_IDEMPOTENCY_TTL_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_replays_and_preserves_finalization_failed() {
        let store = IdempotencyStore::new(64, 60_000);
        let b1 = store.try_begin(
            "operator",
            Some("call-1"),
            "tx-1".into(),
            "act_batch",
            Some("hash-a"),
        );
        assert!(matches!(b1, BeginOutcome::Started(ref id) if id == "tx-1"));

        // Mismatched payload hash with same key returns Conflict without touching duplicate_hits.
        let bc = store.try_begin(
            "operator",
            Some("call-1"),
            "tx-x".into(),
            "act_batch",
            Some("hash-b"),
        );
        assert!(matches!(bc, BeginOutcome::Conflict(ref id) if id == "tx-1"));

        // Concurrent replay sees InFlight
        let b2 = store.try_begin(
            "operator",
            Some("call-1"),
            "tx-2".into(),
            "act_batch",
            Some("hash-a"),
        );
        assert!(matches!(b2, BeginOutcome::InFlight(ref id) if id == "tx-1"));

        store.mark_executing("tx-1", Some("wal-1"));
        store.complete(
            "tx-1",
            ActionTxLifecycle::FinalizationFailed,
            true,
            1,
            Some("wal-1".into()),
            503,
            None,
            Some("disk full on finalize".into()),
        );

        let b3 = store.try_begin(
            "operator",
            Some("call-1"),
            "tx-3".into(),
            "act_batch",
            Some("hash-a"),
        );
        match b3 {
            BeginOutcome::Completed(rec) => {
                assert_eq!(rec.tx_id, "tx-1");
                assert_eq!(rec.state, ActionTxLifecycle::FinalizationFailed);
                assert!(rec.action_executed);
                assert_eq!(rec.duplicate_hits, 2);
                assert_eq!(rec.wal_tx_id.as_deref(), Some("wal-1"));
            }
            other => panic!("Expected Completed replay, got {other:?}"),
        }
    }

    #[test]
    fn abort_if_non_terminal_clears_inflight_and_evicts_stale_entries() {
        let store = IdempotencyStore::new(32, 1_000);
        let b = store.try_begin(
            "operator",
            Some("abort-key"),
            "tx-abort".into(),
            "act_batch",
            Some("h1"),
        );
        assert!(matches!(b, BeginOutcome::Started(_)));
        store.abort_if_non_terminal("tx-abort", 503, "cancelled");
        let rec = store.get_by_tx_id("tx-abort").unwrap();
        assert_eq!(rec.state, ActionTxLifecycle::Failed);
        assert_eq!(rec.http_status, 503);
        assert!(!rec.action_executed);

        // Calling abort on a terminal record must NOT overwrite it.
        store.complete(
            "tx-abort",
            ActionTxLifecycle::Committed,
            true,
            1,
            None,
            200,
            None,
            None,
        );
        store.abort_if_non_terminal("tx-abort", 500, "should not apply");
        let rec2 = store.get_by_tx_id("tx-abort").unwrap();
        assert_eq!(rec2.state, ActionTxLifecycle::Committed);
        assert!(rec2.action_executed);

        // Verify stale non-terminal entries older than 2x TTL can be evicted at capacity.
        let mut inner = store.inner.lock();
        for i in 0..32 {
            let tid = format!("tx-stale-{i}");
            inner.by_tx_id.insert(
                tid.clone(),
                ActionTransactionRecord {
                    tx_id: tid,
                    idempotency_key: None,
                    request_hash: None,
                    role_scope: "operator".into(),
                    operation: "stuck".into(),
                    state: ActionTxLifecycle::Executing,
                    action_executed: false,
                    executed_steps: 0,
                    wal_tx_id: None,
                    http_status: 0,
                    result: None,
                    error: None,
                    created_at_ms: 1,
                    updated_at_ms: 1,
                    duplicate_hits: 0,
                    created_epoch: 1,
                },
            );
        }
        IdempotencyStore::prune_locked(&mut inner, 10_000);
        assert!(inner.by_tx_id.len() < 32);
    }

    #[test]
    fn scopes_keys_by_role_and_supports_lookup_and_recovery() {
        let store = IdempotencyStore::new(32, 60_000);
        store.seed_recovered_key(
            "operator",
            "call-rec",
            "wal-99",
            ActionTxLifecycle::Committed,
        );
        let rec = store.get_by_key("operator", "call-rec").unwrap();
        assert_eq!(rec.tx_id, "wal-99");
        assert!(rec.action_executed);
        assert!(store.get_by_key("admin", "call-rec").is_none());
        assert!(store.get_by_tx_id("wal-99").is_some());
    }

    #[test]
    fn normalize_rejects_control_chars_and_oversized_keys() {
        assert_eq!(
            normalize_idempotency_key(Some("  call_abc-123  ")).as_deref(),
            Some("call_abc-123")
        );
        assert!(normalize_idempotency_key(Some("")).is_none());
        assert!(normalize_idempotency_key(Some("bad\nkey")).is_none());
        let big = "x".repeat(MAX_IDEMPOTENCY_KEY_LEN + 1);
        assert!(normalize_idempotency_key(Some(&big)).is_none());
    }

    #[test]
    fn h2_stale_epoch_blocks_replay_and_aborts_in_flight() {
        let store = IdempotencyStore::new(32, 60_000);
        let b1 = store.try_begin_in_epoch(
            "operator",
            Some("k-ep1"),
            "tx-ep1".into(),
            "act_batch",
            Some("h1"),
            1,
        );
        assert!(matches!(b1, BeginOutcome::Started(_)));
        let aborted = store.abort_all_in_flight_for_epoch(1, "session_epoch_changed");
        assert_eq!(aborted, 1);
        let rec = store.get_by_tx_id("tx-ep1").unwrap();
        assert_eq!(rec.state, ActionTxLifecycle::Failed);
        assert_eq!(rec.error.as_deref(), Some("session_epoch_changed"));

        let b2 = store.try_begin_in_epoch(
            "operator",
            Some("k-ep1"),
            "tx-ep2".into(),
            "act_batch",
            Some("h1"),
            2,
        );
        assert!(matches!(b2, BeginOutcome::StaleEpoch(ref id) if id == "tx-ep1"));
    }
}
