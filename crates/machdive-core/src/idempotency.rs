//! Idempotency tracking and explicit action transaction lifecycle state (F-07, F-13).
//!
//! Tracks every action batch and stateful voice tool call from `prepared` through
//! `executing`, `committed`, `finalization_failed`, `failed`, and `result_delivered`.
//! Concurrent or repeated retries bearing the same `(role_scope, idempotency_key)`
//! never execute the underlying desktop action twice.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_IDEMPOTENCY_TTL_MS: u64 = 10 * 60 * 1000;
pub const TOMBSTONE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;
pub const MAX_TOMBSTONES: usize = 8192;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Explicit lifecycle state of an action or stateful tool transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionTxLifecycle {
    Prepared,
    Executing,
    Committed,
    FinalizationFailed,
    OutcomeUnknown,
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
            ActionTxLifecycle::OutcomeUnknown => "outcome_unknown",
            ActionTxLifecycle::Failed => "failed",
            ActionTxLifecycle::ResultDelivered => "result_delivered",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ActionTxLifecycle::Committed
                | ActionTxLifecycle::FinalizationFailed
                | ActionTxLifecycle::OutcomeUnknown
                | ActionTxLifecycle::Failed
                | ActionTxLifecycle::ResultDelivered
        )
    }
}

/// Compact durable tombstone / in-flight marker retained for 24h (H3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyTombstone {
    pub role_scope: String,
    pub key_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
    pub state: ActionTxLifecycle,
    pub tx_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_tx_id: Option<String>,
    #[serde(default)]
    pub created_epoch: u64,
    #[serde(default)]
    pub timestamp_ms: u64,
    pub expires_at_ms: u64,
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
    Tombstoned(IdempotencyTombstone),
    OutcomeUnknown {
        tx_id: String,
        wal_tx_id: Option<String>,
    },
}

enum WriterCmd {
    AppendAsync(String),
    AppendSync(String, mpsc::SyncSender<Result<(), String>>),
    Flush(mpsc::SyncSender<()>),
    Shutdown(mpsc::SyncSender<()>),
}

struct IdempotencyWriter {
    tx: mpsc::Sender<WriterCmd>,
    join: Option<JoinHandle<()>>,
}

impl IdempotencyWriter {
    fn spawn(path: PathBuf) -> Self {
        let (tx, rx) = mpsc::channel::<WriterCmd>();
        let join = std::thread::Builder::new()
            .name("machdive-idem-writer".to_string())
            .spawn(move || {
                let mut writer: Option<BufWriter<File>> = None;
                fn ensure_open<'a>(
                    path: &Path,
                    w: &'a mut Option<BufWriter<File>>,
                ) -> Result<&'a mut BufWriter<File>, String> {
                    if w.is_none() {
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)
                                .map_err(|e| format!("idempotency dir create failed: {e}"))?;
                        }
                        let is_new = !path.exists();
                        let f = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(path)
                            .map_err(|e| format!("idempotency file open failed: {e}"))?;
                        if is_new {
                            let _ = crate::security::restrict_owner_only(path, false);
                        }
                        *w = Some(BufWriter::with_capacity(64 * 1024, f));
                    }
                    Ok(w.as_mut().expect("writer initialized"))
                }

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WriterCmd::AppendAsync(line) => {
                            if let Ok(bw) = ensure_open(&path, &mut writer) {
                                let _ = writeln!(bw, "{line}");
                                let _ = bw.flush();
                            }
                        }
                        WriterCmd::AppendSync(line, ack) => {
                            let res = ensure_open(&path, &mut writer).and_then(|bw| {
                                writeln!(bw, "{line}")
                                    .map_err(|e| format!("idempotency write failed: {e}"))?;
                                bw.flush()
                                    .map_err(|e| format!("idempotency flush failed: {e}"))?;
                                bw.get_ref()
                                    .sync_data()
                                    .map_err(|e| format!("idempotency sync_data failed: {e}"))?;
                                Ok(())
                            });
                            let _ = ack.send(res);
                        }
                        WriterCmd::Flush(ack) => {
                            if let Some(ref mut bw) = writer {
                                let _ = bw.flush();
                            }
                            let _ = ack.send(());
                        }
                        WriterCmd::Shutdown(ack) => {
                            if let Some(mut bw) = writer.take() {
                                let _ = bw.flush();
                            }
                            let _ = ack.send(());
                            break;
                        }
                    }
                }
                if let Some(mut bw) = writer.take() {
                    let _ = bw.flush();
                }
            })
            .ok();
        Self { tx, join }
    }

    fn append_async(&self, ts: &IdempotencyTombstone) {
        if let Ok(line) = serde_json::to_string(ts) {
            let _ = self.tx.send(WriterCmd::AppendAsync(line));
        }
    }

    fn append_sync(&self, ts: &IdempotencyTombstone) -> Result<(), String> {
        let line =
            serde_json::to_string(ts).map_err(|e| format!("idempotency serialize failed: {e}"))?;
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.tx
            .send(WriterCmd::AppendSync(line, ack_tx))
            .map_err(|_| "idempotency writer thread stopped".to_string())?;
        ack_rx
            .recv()
            .map_err(|_| "idempotency writer ack channel closed".to_string())?
    }

    fn flush_blocking(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(WriterCmd::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}

impl Drop for IdempotencyWriter {
    fn drop(&mut self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(WriterCmd::Shutdown(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct StoreInner {
    by_tx_id: HashMap<String, ActionTransactionRecord>,
    by_key: HashMap<String, String>,
    tombstones: HashMap<String, IdempotencyTombstone>,
    persist_path: Option<PathBuf>,
    writer: Option<Arc<IdempotencyWriter>>,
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

fn hash_key(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn scoped_hash_key(role_scope: &str, key_hash: &str) -> String {
    format!("{role_scope}:h:{key_hash}")
}

fn append_tombstone_file_durable(
    path: &Path,
    ts: &IdempotencyTombstone,
    sync: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("idempotency dir create failed: {e}"))?;
    }
    let is_new = !path.exists();
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("idempotency file open failed: {e}"))?;
    if is_new {
        let _ = crate::security::restrict_owner_only(path, false);
    }
    let line =
        serde_json::to_string(ts).map_err(|e| format!("idempotency serialize failed: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("idempotency write failed: {e}"))?;
    if sync {
        f.flush()
            .map_err(|e| format!("idempotency flush failed: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("idempotency sync_data failed: {e}"))?;
    }
    Ok(())
}

fn append_tombstone_file(path: &Path, ts: &IdempotencyTombstone) {
    let _ = append_tombstone_file_durable(path, ts, false);
}

fn load_tombstones_file(path: &Path, now: u64) -> HashMap<String, IdempotencyTombstone> {
    let mut map: HashMap<String, IdempotencyTombstone> = HashMap::new();
    let Ok(f) = File::open(path) else {
        return map;
    };
    let reader = BufReader::new(f);
    for line in reader.lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(ts) = serde_json::from_str::<IdempotencyTombstone>(&line) {
            if ts.expires_at_ms > now
                || ts.state == ActionTxLifecycle::Executing
                || ts.state == ActionTxLifecycle::OutcomeUnknown
            {
                let sk = scoped_hash_key(&ts.role_scope, &ts.key_hash);
                map.insert(sk, ts);
            }
        }
    }
    // H3 (3a): Any in-flight Executing marker left behind without a terminal record across restart
    // becomes OutcomeUnknown (HTTP 409) until explicitly reconciled by an Admin.
    for ts in map.values_mut() {
        if ts.state == ActionTxLifecycle::Executing {
            ts.state = ActionTxLifecycle::OutcomeUnknown;
        }
    }
    map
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
                tombstones: HashMap::new(),
                persist_path: None,
                writer: None,
                max_entries: max_entries.clamp(32, 8192),
                ttl_ms: ttl_ms.max(1_000),
            }),
        }
    }

    /// Creates a store backed by a compact owner-only JSONL tombstone file so even
    /// non-strict daemon restarts refuse duplicate idempotency-key replays for 24h (H3).
    pub fn with_persistence(max_entries: usize, ttl_ms: u64, persist_path: PathBuf) -> Self {
        let now = now_ms();
        let tombstones = load_tombstones_file(&persist_path, now);
        let writer = Some(Arc::new(IdempotencyWriter::spawn(persist_path.clone())));
        Self {
            inner: Mutex::new(StoreInner {
                by_tx_id: HashMap::new(),
                by_key: HashMap::new(),
                tombstones,
                persist_path: Some(persist_path),
                writer,
                max_entries: max_entries.clamp(32, 8192),
                ttl_ms: ttl_ms.max(1_000),
            }),
        }
    }

    /// Flushes all queued async writes to the backing file (used before restart simulation in tests).
    pub fn flush_persistence(&self) {
        let writer_opt = self.inner.lock().writer.clone();
        if let Some(w) = writer_opt {
            w.flush_blocking();
        }
    }

    fn record_tombstone_locked(inner: &mut StoreInner, rec: &ActionTransactionRecord, now: u64) {
        let Some(ref k) = rec.idempotency_key else {
            return;
        };
        let ts = IdempotencyTombstone {
            role_scope: rec.role_scope.clone(),
            key_hash: hash_key(k),
            payload_hash: rec.request_hash.clone(),
            state: rec.state,
            tx_id: rec.tx_id.clone(),
            wal_tx_id: rec.wal_tx_id.clone(),
            created_epoch: rec.created_epoch,
            timestamp_ms: now,
            expires_at_ms: now.saturating_add(TOMBSTONE_TTL_MS),
        };
        if inner.tombstones.len() >= MAX_TOMBSTONES {
            inner.tombstones.retain(|_, v| v.expires_at_ms > now);
            if inner.tombstones.len() >= MAX_TOMBSTONES {
                if let Some(oldest_k) = inner
                    .tombstones
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at_ms)
                    .map(|(k, _)| k.clone())
                {
                    inner.tombstones.remove(&oldest_k);
                }
            }
        }
        let sk = scoped_hash_key(&ts.role_scope, &ts.key_hash);
        // Item 12: Non-sensitive completion/eviction tombstones use the persistent write-behind
        // handle (no per-call create_dir_all / exists / open / close / fsync overhead).
        if let Some(ref w) = inner.writer {
            w.append_async(&ts);
        } else if let Some(ref p) = inner.persist_path {
            append_tombstone_file(p, &ts);
        }
        inner.tombstones.insert(sk, ts);
    }

    fn prune_locked(inner: &mut StoreInner, now: u64) {
        let ttl = inner.ttl_ms;
        inner.tombstones.retain(|_, v| v.expires_at_ms > now);
        let expired: Vec<String> = inner
            .by_tx_id
            .iter()
            .filter(|(_, rec)| {
                rec.state.is_terminal()
                    && rec.state != ActionTxLifecycle::OutcomeUnknown
                    && now.saturating_sub(rec.updated_at_ms) >= ttl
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
                    Self::record_tombstone_locked(inner, &rec, now);
                }
            }
        }
        while inner.by_tx_id.len() >= inner.max_entries {
            let oldest = inner
                .by_tx_id
                .iter()
                .filter(|(_, r)| {
                    r.state.is_terminal() && r.state != ActionTxLifecycle::OutcomeUnknown
                })
                .min_by_key(|(_, r)| r.updated_at_ms)
                .map(|(id, _)| id.clone())
                .or_else(|| {
                    // Safety valve: evict abandoned non-terminal entries older than 2x TTL
                    // so leaked callers cannot bypass max_entries.
                    let stale_cutoff = ttl.saturating_mul(2);
                    inner
                        .by_tx_id
                        .iter()
                        .filter(|(_, r)| {
                            r.state != ActionTxLifecycle::OutcomeUnknown
                                && now.saturating_sub(r.updated_at_ms) >= stale_cutoff
                        })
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
                    Self::record_tombstone_locked(inner, &rec, now);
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
        self.try_begin_in_epoch(
            role_scope,
            idempotency_key,
            tx_id,
            operation,
            request_hash,
            0,
        )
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
                    if rec.state == ActionTxLifecycle::OutcomeUnknown {
                        return BeginOutcome::OutcomeUnknown {
                            tx_id: rec.tx_id.clone(),
                            wal_tx_id: rec.wal_tx_id.clone(),
                        };
                    }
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
            // H3: Refuse replay of any evicted/expired/persisted key present in tombstones.
            // Surviving in-flight markers converted on startup MUST return OutcomeUnknown (409).
            let kh = hash_key(key);
            let tk = scoped_hash_key(role_scope, &kh);
            if let Some(ts) = inner.tombstones.get(&tk).cloned() {
                if ts.state == ActionTxLifecycle::OutcomeUnknown {
                    return BeginOutcome::OutcomeUnknown {
                        tx_id: ts.tx_id,
                        wal_tx_id: ts.wal_tx_id,
                    };
                }
                if ts.expires_at_ms > now {
                    return BeginOutcome::Tombstoned(ts);
                }
                inner.tombstones.remove(&tk);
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
        let _ = self.mark_executing_durable(tx_id, wal_tx_id, false);
    }

    /// Transitions a transaction to `Executing` and (when `durable_marker` is true) synchronously
    /// persists an fsynced in-flight marker to the idempotency JSONL store BEFORE the first
    /// injected effect so a mid-batch crash in non-strict mode becomes `outcome_unknown` (H3 3a).
    pub fn mark_executing_durable(
        &self,
        tx_id: &str,
        wal_tx_id: Option<&str>,
        durable_marker: bool,
    ) -> Result<(), String> {
        let now = now_ms();
        let (writer_opt, path_opt, marker_opt) = {
            let mut inner = self.inner.lock();
            let Some(rec) = inner.by_tx_id.get_mut(tx_id) else {
                return Ok(());
            };
            rec.state = ActionTxLifecycle::Executing;
            if let Some(wid) = wal_tx_id {
                rec.wal_tx_id = Some(wid.to_string());
            }
            rec.updated_at_ms = now;
            let m = if durable_marker {
                rec.idempotency_key.as_ref().map(|k| IdempotencyTombstone {
                    role_scope: rec.role_scope.clone(),
                    key_hash: hash_key(k),
                    payload_hash: rec.request_hash.clone(),
                    state: ActionTxLifecycle::Executing,
                    tx_id: rec.tx_id.clone(),
                    wal_tx_id: rec.wal_tx_id.clone(),
                    created_epoch: rec.created_epoch,
                    timestamp_ms: now,
                    expires_at_ms: now.saturating_add(TOMBSTONE_TTL_MS),
                })
            } else {
                None
            };
            (inner.writer.clone(), inner.persist_path.clone(), m)
        };
        if let Some(ts) = marker_opt {
            if let Some(ref w) = writer_opt {
                w.append_sync(&ts)?;
            } else if let Some(ref path) = path_opt {
                append_tombstone_file_durable(path, &ts, true)?;
            } else {
                return Ok(());
            }
            let mut inner = self.inner.lock();
            let sk = scoped_hash_key(&ts.role_scope, &ts.key_hash);
            let superseded = inner
                .tombstones
                .get(&sk)
                .map(|existing| existing.tx_id == ts.tx_id && existing.state.is_terminal())
                .unwrap_or(false);
            if !superseded {
                inner.tombstones.insert(sk, ts);
            }
        }
        Ok(())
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
        let now = now_ms();
        let mut to_persist: Option<ActionTransactionRecord> = None;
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
            rec.updated_at_ms = now;
            if state.is_terminal() && rec.idempotency_key.is_some() {
                to_persist = Some(rec.clone());
            }
        }
        if let Some(ref rec) = to_persist {
            if inner.persist_path.is_some() {
                Self::record_tombstone_locked(&mut inner, rec, now);
            }
        }
    }

    /// Transitions an `OutcomeUnknown` WAL-recovered transaction (and any matching persisted
    /// tombstone) to `ResultDelivered` once Admin reconciles it via `POST /audit/reconcile` (H3).
    pub fn mark_wal_reconciled(&self, wal_tx_id: &str) {
        let now = now_ms();
        let (writer_opt, persist_path, updated) = {
            let mut inner = self.inner.lock();
            for rec in inner.by_tx_id.values_mut() {
                if rec.wal_tx_id.as_deref() == Some(wal_tx_id)
                    && matches!(
                        rec.state,
                        ActionTxLifecycle::OutcomeUnknown | ActionTxLifecycle::FinalizationFailed
                    )
                {
                    rec.state = ActionTxLifecycle::ResultDelivered;
                    rec.error = None;
                    rec.updated_at_ms = now;
                }
            }
            let mut updated: Vec<IdempotencyTombstone> = Vec::new();
            for ts in inner.tombstones.values_mut() {
                if (ts.wal_tx_id.as_deref() == Some(wal_tx_id) || ts.tx_id == wal_tx_id)
                    && matches!(
                        ts.state,
                        ActionTxLifecycle::OutcomeUnknown | ActionTxLifecycle::FinalizationFailed
                    )
                {
                    ts.state = ActionTxLifecycle::ResultDelivered;
                    ts.timestamp_ms = now;
                    ts.expires_at_ms = now.saturating_add(TOMBSTONE_TTL_MS);
                    updated.push(ts.clone());
                }
            }
            (inner.writer.clone(), inner.persist_path.clone(), updated)
        };
        if let Some(ref w) = writer_opt {
            for ts in &updated {
                let _ = w.append_sync(ts);
            }
        } else if let Some(ref path) = persist_path {
            for ts in &updated {
                let _ = append_tombstone_file_durable(path, ts, true);
            }
        }
    }

    /// Reconciles a non-strict `OutcomeUnknown` transaction or persisted tombstone via
    /// `POST /audit/reconcile` (H3 3a). Persists the reconciled tombstone durably so a subsequent
    /// restart does not resurrect `OutcomeUnknown`.
    pub fn reconcile_outcome_unknown(
        &self,
        tx_id: &str,
        confirmed_outcome: &str,
    ) -> Result<bool, String> {
        let next_state = match confirmed_outcome {
            "committed" | "confirmed_committed" | "unknown_acknowledged" => {
                ActionTxLifecycle::ResultDelivered
            }
            _ => ActionTxLifecycle::Failed,
        };
        let now = now_ms();
        let (found, writer_opt, persist_path, updated_ts) = {
            let mut inner = self.inner.lock();
            let mut found = false;
            let mut updated_ts: Vec<IdempotencyTombstone> = Vec::new();

            for rec in inner.by_tx_id.values_mut() {
                if (rec.tx_id == tx_id || rec.wal_tx_id.as_deref() == Some(tx_id))
                    && matches!(
                        rec.state,
                        ActionTxLifecycle::OutcomeUnknown | ActionTxLifecycle::FinalizationFailed
                    )
                {
                    rec.state = next_state;
                    rec.error = None;
                    rec.http_status = if next_state == ActionTxLifecycle::ResultDelivered {
                        200
                    } else {
                        409
                    };
                    rec.updated_at_ms = now;
                    found = true;
                    if let Some(ref k) = rec.idempotency_key {
                        updated_ts.push(IdempotencyTombstone {
                            role_scope: rec.role_scope.clone(),
                            key_hash: hash_key(k),
                            payload_hash: rec.request_hash.clone(),
                            state: next_state,
                            tx_id: rec.tx_id.clone(),
                            wal_tx_id: rec.wal_tx_id.clone(),
                            created_epoch: rec.created_epoch,
                            timestamp_ms: now,
                            expires_at_ms: now.saturating_add(TOMBSTONE_TTL_MS),
                        });
                    }
                }
            }
            for ts in inner.tombstones.values_mut() {
                if (ts.tx_id == tx_id || ts.wal_tx_id.as_deref() == Some(tx_id))
                    && matches!(
                        ts.state,
                        ActionTxLifecycle::OutcomeUnknown | ActionTxLifecycle::FinalizationFailed
                    )
                {
                    ts.state = next_state;
                    ts.timestamp_ms = now;
                    ts.expires_at_ms = now.saturating_add(TOMBSTONE_TTL_MS);
                    updated_ts.push(ts.clone());
                    found = true;
                }
            }
            (
                found,
                inner.writer.clone(),
                inner.persist_path.clone(),
                updated_ts,
            )
        };
        if !updated_ts.is_empty() {
            if let Some(ref w) = writer_opt {
                for ts in &updated_ts {
                    w.append_sync(ts)?;
                }
            } else if let Some(ref path) = persist_path {
                for ts in &updated_ts {
                    append_tombstone_file_durable(path, ts, true)?;
                }
            }
            let mut inner = self.inner.lock();
            for ts in updated_ts {
                let sk = scoped_hash_key(&ts.role_scope, &ts.key_hash);
                inner.tombstones.insert(sk, ts);
            }
        }
        Ok(found)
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
        if let Some(rec) = inner.by_tx_id.get(tx_id) {
            return Some(rec.clone());
        }
        inner
            .tombstones
            .values()
            .find(|ts| ts.tx_id == tx_id)
            .map(record_from_tombstone)
    }

    pub fn get_by_key(&self, role_scope: &str, key: &str) -> Option<ActionTransactionRecord> {
        let sk = scoped_key(role_scope, key);
        let inner = self.inner.lock();
        if let Some(tx_id) = inner.by_key.get(&sk) {
            if let Some(rec) = inner.by_tx_id.get(tx_id) {
                return Some(rec.clone());
            }
        }
        let kh = hash_key(key);
        let tk = scoped_hash_key(role_scope, &kh);
        inner.tombstones.get(&tk).map(record_from_tombstone)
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

fn record_from_tombstone(ts: &IdempotencyTombstone) -> ActionTransactionRecord {
    ActionTransactionRecord {
        tx_id: ts.tx_id.clone(),
        idempotency_key: None,
        request_hash: ts.payload_hash.clone(),
        role_scope: ts.role_scope.clone(),
        operation: "persisted_tombstone".to_string(),
        state: ts.state,
        action_executed: matches!(
            ts.state,
            ActionTxLifecycle::Committed | ActionTxLifecycle::FinalizationFailed
        ),
        executed_steps: 0,
        wal_tx_id: ts.wal_tx_id.clone(),
        http_status: if ts.state == ActionTxLifecycle::OutcomeUnknown {
            409
        } else {
            200
        },
        result: None,
        error: if ts.state == ActionTxLifecycle::OutcomeUnknown {
            Some("outcome_unknown: in-flight marker survived daemon restart; admin reconcile required".to_string())
        } else {
            None
        },
        created_at_ms: ts.timestamp_ms,
        updated_at_ms: ts.timestamp_ms,
        duplicate_hits: 0,
        created_epoch: ts.created_epoch,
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

    #[test]
    fn h3_evicted_key_leaves_tombstone_and_persists_across_restart() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_h3_idem_{}_{}",
            std::process::id(),
            now_ms()
        ));
        let path = dir.join("idempotency.jsonl");
        let _ = std::fs::remove_dir_all(&dir);

        let store = IdempotencyStore::with_persistence(32, 1_000, path.clone());
        let b1 = store.try_begin_in_epoch(
            "operator",
            Some("k-evict"),
            "tx-ev1".into(),
            "act_batch",
            Some("h1"),
            1,
        );
        assert!(matches!(b1, BeginOutcome::Started(_)));
        store.complete(
            "tx-ev1",
            ActionTxLifecycle::Committed,
            true,
            1,
            None,
            200,
            None,
            None,
        );

        // Flush write-behind queue before simulating restart.
        store.flush_persistence();
        let restarted = IdempotencyStore::with_persistence(32, 1_000, path.clone());
        let b2 = restarted.try_begin_in_epoch(
            "operator",
            Some("k-evict"),
            "tx-ev2".into(),
            "act_batch",
            Some("h1"),
            1,
        );
        assert!(
            matches!(b2, BeginOutcome::Tombstoned(ref ts) if ts.tx_id == "tx-ev1"),
            "expected Tombstoned after restart, got {b2:?}"
        );

        // WAL INTENT recovered as OutcomeUnknown refuses replay until reconciled.
        restarted.seed_recovered_key(
            "operator",
            "k-wal",
            "wal-unk-1",
            ActionTxLifecycle::OutcomeUnknown,
        );
        let b3 = restarted.try_begin_in_epoch(
            "operator",
            Some("k-wal"),
            "tx-wal-2".into(),
            "act_batch",
            Some("h2"),
            1,
        );
        assert!(
            matches!(b3, BeginOutcome::OutcomeUnknown { ref tx_id, .. } if tx_id == "wal-unk-1")
        );
        restarted.mark_wal_reconciled("wal-unk-1");
        let rec = restarted.get_by_tx_id("wal-unk-1").unwrap();
        assert_eq!(rec.state, ActionTxLifecycle::ResultDelivered);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h3_3a_inflight_marker_survives_restart_as_outcome_unknown() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_h3_3a_crash_{}_{}",
            std::process::id(),
            now_ms()
        ));
        let path = dir.join("idempotency.jsonl");
        let _ = std::fs::remove_dir_all(&dir);

        let store = IdempotencyStore::with_persistence(32, 60_000, path.clone());
        let b1 = store.try_begin_in_epoch(
            "operator",
            Some("k-mid-batch-crash"),
            "tx-crash-1".into(),
            "act_batch",
            Some("h-crash"),
            1,
        );
        assert!(matches!(b1, BeginOutcome::Started(_)));
        // Write durable in-flight marker before first injected effect, then simulate crash (drop without complete).
        store
            .mark_executing_durable("tx-crash-1", None, true)
            .unwrap();
        drop(store);

        // Restart store from same JSONL file -> key MUST be OutcomeUnknown (409), NOT re-executable!
        // Simulate restart: flush write-behind queue and reload from disk.
        let restarted = IdempotencyStore::with_persistence(32, 60_000, path.clone());
        let b2 = restarted.try_begin_in_epoch(
            "operator",
            Some("k-mid-batch-crash"),
            "tx-crash-2".into(),
            "act_batch",
            Some("h-crash"),
            1,
        );
        assert!(
            matches!(b2, BeginOutcome::OutcomeUnknown { ref tx_id, .. } if tx_id == "tx-crash-1"),
            "expected OutcomeUnknown after mid-batch crash, got {b2:?}"
        );
        let status = restarted
            .get_by_key("operator", "k-mid-batch-crash")
            .expect("tx/status must surface persisted OutcomeUnknown");
        assert_eq!(status.state, ActionTxLifecycle::OutcomeUnknown);
        assert_eq!(status.http_status, 409);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
