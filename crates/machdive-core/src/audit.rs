use crate::security::{is_reparse_or_symlink, restrict_owner_only, verify_owner_only_acl};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_AUDIT_CAPACITY: usize = 512;

/// Security and control event category recorded in `AuditLog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Auth,
    Safety,
    Reflex,
    Approval,
    Launch,
    Destructive,
    Session,
    Idle,
    Voice,
}

/// Phase of a durable write-ahead audit transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditTxPhase {
    Intent,
    Committed,
    Failed,
}

/// Deterministic fault injection mode for regression tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditFaultMode {
    #[default]
    None,
    FailIntentWrite,
    FailIntentSync,
    FailFinalizeWrite,
    FailFinalizeSync,
    SimulateCrashAfterIntent,
}

/// Structured audit entry (never contains bearer tokens, approval tokens, or sensitive secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub category: AuditCategory,
    pub role: String,
    pub outcome: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_phase: Option<AuditTxPhase>,
    /// True ONLY when this entry was durably flushed (`sync_data`) to the configured sink.
    #[serde(default)]
    pub persisted: bool,
}

/// Unresolved write-ahead transaction discovered during startup crash recovery
/// or after a runtime finalization persistence failure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnresolvedAuditTx {
    pub tx_id: String,
    pub timestamp_ms: u64,
    pub category: AuditCategory,
    pub role: String,
    pub operation: String,
    pub detail: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_outcome: Option<String>,
}

/// Receipt returned after an `INTENT` record has been durably persisted to disk.
#[derive(Debug, Clone)]
pub struct AuditTxReceipt {
    pub tx_id: String,
    pub timestamp_ms: u64,
    pub category: AuditCategory,
    pub role: String,
    pub operation: String,
    pub detail: String,
}

/// Health status of the optional persistent JSONL / durable write-ahead audit sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSinkStatus {
    pub configured: bool,
    pub strict_mode: bool,
    pub durable_wal: bool,
    pub degraded: bool,
    pub write_errors: u64,
    pub last_error: Option<String>,
    pub unresolved_transactions: Vec<UnresolvedAuditTx>,
}

struct AuditInner {
    next_id: u64,
    next_tx_seq: u64,
    capacity: usize,
    entries: VecDeque<AuditEntry>,
    file_path: Option<PathBuf>,
    sink_configured: bool,
    strict_mode: bool,
    write_errors: u64,
    last_error: Option<String>,
    unresolved_transactions: Vec<UnresolvedAuditTx>,
    runtime_unresolved_count: usize,
    fault_mode: AuditFaultMode,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sanitize_detail(raw: &str) -> String {
    raw.chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .take(512)
        .collect()
}

fn ensure_secure_sink_path(path: &Path, strict: bool) -> Result<(), String> {
    if is_reparse_or_symlink(path) {
        return Err(format!(
            "Audit sink refuses symlink/reparse point: {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "Audit sink path must have a parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("audit dir create failed: {e}"))?;
    if is_reparse_or_symlink(parent) {
        return Err(format!(
            "Audit sink parent directory is a symlink/reparse point: {}",
            parent.display()
        ));
    }

    if strict {
        restrict_owner_only(parent, true)?;
        verify_owner_only_acl(parent)?;
    } else {
        let _ = restrict_owner_only(parent, true);
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() {
            return Err(format!(
                "Audit sink path is a directory, not a file: {}",
                path.display()
            ));
        }
        if strict {
            // Never silently auto-heal an insecure pre-existing strict-audit file; fail closed!
            verify_owner_only_acl(path)?;
        }
    } else {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("audit sink create failed: {e}"))?;
        drop(file);
        restrict_owner_only(path, false)?;
        if strict {
            verify_owner_only_acl(path)?;
        }
    }

    // Confirm file is openable and syncable before claiming sink healthy.
    let f = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|e| format!("audit sink open failed: {e}"))?;
    f.sync_data()
        .map_err(|e| format!("audit sink initial sync_data failed: {e}"))?;
    Ok(())
}

/// Scans an existing JSONL audit file for `INTENT` records lacking a matching
/// `COMMITTED` or `FAILED` completion record. Never silently marks them committed.
fn recover_unresolved_transactions(path: &Path) -> Vec<UnresolvedAuditTx> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut open: BTreeMap<String, UnresolvedAuditTx> = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed) else {
            continue;
        };
        let (Some(tx_id), Some(phase)) = (entry.tx_id, entry.tx_phase) else {
            continue;
        };
        match phase {
            AuditTxPhase::Intent => {
                open.insert(
                    tx_id.clone(),
                    UnresolvedAuditTx {
                        tx_id,
                        timestamp_ms: entry.timestamp_ms,
                        category: entry.category,
                        role: entry.role,
                        operation: entry.outcome,
                        detail: entry.detail,
                        source: "startup_recovery".to_string(),
                        mutation_outcome: None,
                    },
                );
            }
            AuditTxPhase::Committed | AuditTxPhase::Failed => {
                open.remove(&tx_id);
            }
        }
    }
    open.into_values().collect()
}

fn append_durable_line(
    path: &Path,
    entry: &AuditEntry,
    fail_write: bool,
    fail_sync: bool,
) -> Result<(), String> {
    if is_reparse_or_symlink(path) {
        return Err(format!(
            "Audit sink became a symlink/reparse point: {}",
            path.display()
        ));
    }
    verify_owner_only_acl(path)?;
    if fail_write {
        return Err("Injected audit disk write failure".to_string());
    }
    let mut line =
        serde_json::to_string(entry).map_err(|e| format!("audit serialize failed: {e}"))?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|e| format!("audit sink open failed: {e}"))?;
    file.write_all(line.as_bytes())
        .map_err(|e| format!("audit sink write failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("audit sink flush failed: {e}"))?;
    if fail_sync {
        return Err("Injected audit durable sync_data failure".to_string());
    }
    file.sync_data()
        .map_err(|e| format!("audit sink sync_data failed: {e}"))?;
    Ok(())
}

/// Bounded in-memory audit ring with optional persistent JSONL sink and
/// durable write-ahead transactional strict-audit mode (`sync_data` barrier + crash recovery).
///
/// NOTE: Local JSONL files (even strict WAL) are NOT tamper-evident against a compromised
/// same-user OS account. For tamper-evident logging, forward events to a remote append-only sink.
pub struct AuditLog {
    tx_lock: Mutex<()>,
    inner: RwLock<AuditInner>,
}

impl AuditLog {
    /// Creates a best-effort audit log (never aborts startup on sink errors,
    /// but surfaces `degraded: true` and recovers any unresolved `INTENT` records).
    pub fn new(capacity: usize, file_path: Option<PathBuf>) -> Self {
        let sink_configured = file_path.is_some();
        let mut init_err: Option<String> = None;
        let mut recovered = Vec::new();
        if let Some(ref p) = file_path {
            if let Err(e) = ensure_secure_sink_path(p, false) {
                init_err = Some(e);
            } else {
                recovered = recover_unresolved_transactions(p);
            }
        }
        let write_errors = if let Some(ref msg) = init_err {
            eprintln!("[machdive] warning: persistent audit sink degraded: {msg}");
            1
        } else {
            0
        };
        Self {
            tx_lock: Mutex::new(()),
            inner: RwLock::new(AuditInner {
                next_id: 1,
                next_tx_seq: 1,
                capacity: capacity.clamp(64, 4096),
                entries: VecDeque::with_capacity(capacity.min(512)),
                file_path,
                sink_configured,
                strict_mode: false,
                write_errors,
                last_error: init_err,
                unresolved_transactions: recovered,
                runtime_unresolved_count: 0,
                fault_mode: AuditFaultMode::None,
            }),
        }
    }

    /// Creates a strictly fail-closed durable write-ahead audit log.
    /// Fails startup immediately if parent/file ACLs cannot be enforced/verified,
    /// if a pre-existing audit file has insecure permissions, or if the file is unwritable.
    pub fn new_strict(capacity: usize, file_path: PathBuf) -> Result<Self, String> {
        ensure_secure_sink_path(&file_path, true)?;
        let recovered = recover_unresolved_transactions(&file_path);
        if !recovered.is_empty() {
            eprintln!(
                "[machdive] warning: recovered {} unresolved strict-audit transaction(s) from {}",
                recovered.len(),
                file_path.display()
            );
        }
        Ok(Self {
            tx_lock: Mutex::new(()),
            inner: RwLock::new(AuditInner {
                next_id: 1,
                next_tx_seq: 1,
                capacity: capacity.clamp(64, 4096),
                entries: VecDeque::with_capacity(capacity.min(512)),
                file_path: Some(file_path),
                sink_configured: true,
                strict_mode: true,
                write_errors: 0,
                last_error: None,
                unresolved_transactions: recovered,
                runtime_unresolved_count: 0,
                fault_mode: AuditFaultMode::None,
            }),
        })
    }

    /// Injects deterministic persistence failures for regression testing.
    pub fn set_fault_mode(&self, mode: AuditFaultMode) {
        self.inner.write().fault_mode = mode;
    }

    /// Records a single audit event. When a persistent sink is configured,
    /// persistence (`write` + `flush` + `sync_data`) is attempted BEFORE pushing to the
    /// in-memory ring, and `entry.persisted` is true ONLY if durable persistence succeeded.
    pub fn record(
        &self,
        category: AuditCategory,
        role: impl Into<String>,
        outcome: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditEntry {
        let _guard = self.tx_lock.lock();
        let timestamp_ms = now_ms();
        let detail_clean = sanitize_detail(&detail.into());
        let role_s = role.into();
        let outcome_s = outcome.into();

        let (id, sink_path, fault) = {
            let mut inner = self.inner.write();
            let id = inner.next_id;
            inner.next_id += 1;
            (id, inner.file_path.clone(), inner.fault_mode)
        };

        let mut entry = AuditEntry {
            id,
            timestamp_ms,
            category,
            role: role_s,
            outcome: outcome_s,
            detail: detail_clean,
            tx_id: None,
            tx_phase: None,
            persisted: false,
        };

        if let Some(path) = sink_path {
            entry.persisted = true;
            let res = append_durable_line(
                &path,
                &entry,
                fault == AuditFaultMode::FailIntentWrite,
                fault == AuditFaultMode::FailIntentSync,
            );
            if let Err(err) = res {
                entry.persisted = false;
                let mut inner = self.inner.write();
                let first_error = inner.write_errors == 0;
                inner.write_errors = inner.write_errors.saturating_add(1);
                inner.last_error = Some(err.clone());
                if first_error {
                    eprintln!("[machdive] warning: persistent audit sink degraded: {err}");
                }
            }
        }

        let mut inner = self.inner.write();
        while inner.entries.len() >= inner.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry.clone());
        entry
    }

    /// Durable write-ahead phase 1: persists and `sync_data()`-flushes an `INTENT` record
    /// BEFORE a sensitive mutation executes. Fails closed if ACL verification, write, or sync fails.
    pub fn begin_transaction(
        &self,
        category: AuditCategory,
        role: &str,
        operation: &str,
        detail: &str,
    ) -> Result<AuditTxReceipt, String> {
        let _guard = self.tx_lock.lock();
        let timestamp_ms = now_ms();
        let detail_clean = sanitize_detail(detail);

        let (id, tx_id, path, fault) = {
            let mut inner = self.inner.write();
            if !inner.sink_configured || inner.file_path.is_none() {
                return Err(
                    "Strict audit transaction rejected: no persistent audit sink configured"
                        .to_string(),
                );
            }
            if inner.runtime_unresolved_count > 0 {
                return Err(
                    "Strict audit degraded: unresolved runtime transaction blocks further sensitive operations"
                        .to_string(),
                );
            }
            let id = inner.next_id;
            inner.next_id += 1;
            let seq = inner.next_tx_seq;
            inner.next_tx_seq += 1;
            let tx_id = format!("tx-{}-{timestamp_ms}-{seq:06}", std::process::id());
            (
                id,
                tx_id,
                inner.file_path.clone().unwrap(),
                inner.fault_mode,
            )
        };

        let entry = AuditEntry {
            id,
            timestamp_ms,
            category,
            role: role.to_string(),
            outcome: operation.to_string(),
            detail: detail_clean.clone(),
            tx_id: Some(tx_id.clone()),
            tx_phase: Some(AuditTxPhase::Intent),
            persisted: true,
        };

        if let Err(err) = append_durable_line(
            &path,
            &entry,
            fault == AuditFaultMode::FailIntentWrite,
            fault == AuditFaultMode::FailIntentSync,
        ) {
            let mut inner = self.inner.write();
            inner.write_errors = inner.write_errors.saturating_add(1);
            inner.last_error = Some(err.clone());
            // Push non-persisted failure marker for observability; NEVER mark persisted: true.
            while inner.entries.len() >= inner.capacity {
                inner.entries.pop_front();
            }
            inner.entries.push_back(AuditEntry {
                persisted: false,
                ..entry
            });
            return Err(format!("Strict audit INTENT persistence failed: {err}"));
        }

        let mut inner = self.inner.write();
        while inner.entries.len() >= inner.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry);

        Ok(AuditTxReceipt {
            tx_id,
            timestamp_ms,
            category,
            role: role.to_string(),
            operation: operation.to_string(),
            detail: detail_clean,
        })
    }

    /// Durable write-ahead phase 2: persists `COMMITTED` or `FAILED` after the mutation completes.
    /// If final persistence fails, marks the subsystem degraded, records the exact unresolved
    /// transaction, and blocks all subsequent sensitive operations.
    pub fn finalize_transaction(
        &self,
        receipt: AuditTxReceipt,
        committed: bool,
        outcome_detail: &str,
    ) -> Result<AuditEntry, String> {
        let _guard = self.tx_lock.lock();
        let timestamp_ms = now_ms();
        let detail_clean = sanitize_detail(outcome_detail);
        let phase = if committed {
            AuditTxPhase::Committed
        } else {
            AuditTxPhase::Failed
        };
        let outcome = if committed {
            format!("{}:committed", receipt.operation)
        } else {
            format!("{}:failed", receipt.operation)
        };

        let (id, path, fault) = {
            let mut inner = self.inner.write();
            let id = inner.next_id;
            inner.next_id += 1;
            (id, inner.file_path.clone(), inner.fault_mode)
        };

        let mut entry = AuditEntry {
            id,
            timestamp_ms,
            category: receipt.category,
            role: receipt.role.clone(),
            outcome,
            detail: detail_clean.clone(),
            tx_id: Some(receipt.tx_id.clone()),
            tx_phase: Some(phase),
            persisted: true,
        };

        if fault == AuditFaultMode::SimulateCrashAfterIntent {
            let mut inner = self.inner.write();
            inner.write_errors = inner.write_errors.saturating_add(1);
            inner.runtime_unresolved_count += 1;
            inner.last_error = Some("Simulated crash before final audit event".to_string());
            inner.unresolved_transactions.push(UnresolvedAuditTx {
                tx_id: receipt.tx_id,
                timestamp_ms: receipt.timestamp_ms,
                category: receipt.category,
                role: receipt.role,
                operation: receipt.operation,
                detail: receipt.detail,
                source: "simulated_crash".to_string(),
                mutation_outcome: Some(if committed {
                    "committed_unpersisted".to_string()
                } else {
                    "failed_unpersisted".to_string()
                }),
            });
            return Err("Simulated crash after INTENT before final audit record".to_string());
        }

        let Some(path) = path else {
            return Err("Audit sink path missing during transaction finalization".to_string());
        };

        if let Err(err) = append_durable_line(
            &path,
            &entry,
            fault == AuditFaultMode::FailFinalizeWrite,
            fault == AuditFaultMode::FailFinalizeSync,
        ) {
            entry.persisted = false;
            let mut inner = self.inner.write();
            inner.write_errors = inner.write_errors.saturating_add(1);
            inner.runtime_unresolved_count += 1;
            inner.last_error = Some(err.clone());
            inner.unresolved_transactions.push(UnresolvedAuditTx {
                tx_id: receipt.tx_id,
                timestamp_ms: receipt.timestamp_ms,
                category: receipt.category,
                role: receipt.role,
                operation: receipt.operation,
                detail: receipt.detail,
                source: "runtime_finalization_failure".to_string(),
                mutation_outcome: Some(if committed {
                    "committed_unpersisted".to_string()
                } else {
                    "failed_unpersisted".to_string()
                }),
            });
            while inner.entries.len() >= inner.capacity {
                inner.entries.pop_front();
            }
            inner.entries.push_back(entry);
            return Err(format!("Strict audit finalization failed: {err}"));
        }

        let mut inner = self.inner.write();
        while inner.entries.len() >= inner.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry.clone());
        Ok(entry)
    }

    pub fn sink_status(&self) -> AuditSinkStatus {
        let inner = self.inner.read();
        AuditSinkStatus {
            configured: inner.sink_configured,
            strict_mode: inner.strict_mode,
            durable_wal: inner.sink_configured && inner.strict_mode,
            degraded: inner.write_errors > 0 || inner.runtime_unresolved_count > 0,
            write_errors: inner.write_errors,
            last_error: inner.last_error.clone(),
            unresolved_transactions: inner.unresolved_transactions.clone(),
        }
    }

    pub fn is_degraded(&self) -> bool {
        let inner = self.inner.read();
        inner.write_errors > 0 || inner.runtime_unresolved_count > 0
    }

    pub fn is_strict(&self) -> bool {
        self.inner.read().strict_mode
    }

    pub fn since(&self, since_id: u64, limit: usize) -> Vec<AuditEntry> {
        let cap = limit.clamp(1, 512);
        let inner = self.inner.read();
        inner
            .entries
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

    pub fn latest_id(&self) -> u64 {
        self.inner.read().next_id.saturating_sub(1)
    }

    pub fn len(&self) -> usize {
        self.inner.read().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().entries.is_empty()
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new(DEFAULT_AUDIT_CAPACITY, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn temp_audit_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "machdive_wal_{label}_{}_{}",
            std::process::id(),
            uuid_like_counter()
        ))
    }

    fn uuid_like_counter() -> u64 {
        static CTR: AtomicUsize = AtomicUsize::new(1);
        let c = CTR.fetch_add(1, Ordering::Relaxed) as u64;
        now_ms().wrapping_mul(31).wrapping_add(c)
    }

    fn loosen_acl(path: &Path) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let _ = std::process::Command::new("icacls")
                .arg(path)
                .args(["/grant", "*S-1-5-32-545:(R)"])
                .creation_flags(0x0800_0000)
                .output();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
    }

    #[test]
    fn audit_log_records_bounds_and_sanitizes() {
        let log = AuditLog::new(64, None);
        let e1 = log.record(AuditCategory::Auth, "observer", "ok", "line1\nline2");
        assert_eq!(e1.id, 1);
        assert!(!e1.detail.contains('\n'));
        assert!(!e1.persisted);
        log.record(AuditCategory::Reflex, "operator", "fired", "window_appear");
        assert_eq!(log.len(), 2);
        assert_eq!(log.latest_id(), 2);
        let since = log.since(1, 10);
        assert_eq!(since.len(), 1);
        assert_eq!(since[0].id, 2);
        assert!(!log.is_degraded());
        assert!(!log.sink_status().configured);
    }

    #[test]
    fn audit_sink_failure_sets_degraded_and_counts_errors() {
        let dir = temp_audit_dir("degraded");
        fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not_a_dir");
        fs::write(&blocker, b"not a dir").unwrap();
        let bad_sink = blocker.join("audit.jsonl");

        let log = AuditLog::new(64, Some(bad_sink));
        let st1 = log.sink_status();
        assert!(st1.configured);
        assert!(st1.degraded);
        assert!(st1.write_errors >= 1);
        assert!(st1.last_error.is_some());

        let e = log.record(AuditCategory::Safety, "system", "test", "in-memory only");
        assert!(!e.persisted);
        let st2 = log.sink_status();
        assert!(st2.write_errors > st1.write_errors);
        assert_eq!(log.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_startup_fails_on_unwritable_or_insecure_existing_file() {
        let dir = temp_audit_dir("startup_fail");
        fs::create_dir_all(&dir).unwrap();

        // Unwritable path (parent is a file)
        let blocker = dir.join("file_as_dir");
        fs::write(&blocker, b"x").unwrap();
        assert!(AuditLog::new_strict(64, blocker.join("audit.jsonl")).is_err());

        // Pre-existing file with insecure ACL must fail closed at startup
        let existing = dir.join("insecure_audit.jsonl");
        fs::write(&existing, b"").unwrap();
        restrict_owner_only(&dir, true).unwrap();
        restrict_owner_only(&existing, false).unwrap();
        loosen_acl(&existing);
        assert!(AuditLog::new_strict(64, existing).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_commits_intent_and_outcome_durably() {
        let dir = temp_audit_dir("wal_ok");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new_strict(64, path.clone()).unwrap();
        assert!(verify_owner_only_acl(&path).is_ok());

        let tx = log
            .begin_transaction(
                AuditCategory::Session,
                "admin",
                "session_rotate",
                "rotate keys",
            )
            .unwrap();
        let tx_id = tx.tx_id.clone();
        let done = log.finalize_transaction(tx, true, "rotated").unwrap();
        assert!(done.persisted);
        assert_eq!(done.tx_phase, Some(AuditTxPhase::Committed));
        assert_eq!(done.tx_id.as_deref(), Some(tx_id.as_str()));

        let st = log.sink_status();
        assert!(st.strict_mode);
        assert!(st.durable_wal);
        assert!(!st.degraded);
        assert!(st.unresolved_transactions.is_empty());

        let raw = fs::read_to_string(&path).unwrap();
        let lines: Vec<AuditEntry> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].tx_phase, Some(AuditTxPhase::Intent));
        assert_eq!(lines[1].tx_phase, Some(AuditTxPhase::Committed));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_blocks_mutation_on_intent_write_or_sync_failure() {
        let dir = temp_audit_dir("intent_fail");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new_strict(64, path.clone()).unwrap();

        log.set_fault_mode(AuditFaultMode::FailIntentWrite);
        assert!(log
            .begin_transaction(AuditCategory::Approval, "admin", "approve", "req=1")
            .is_err());
        assert!(log.is_degraded());
        assert!(log.since(0, 10).iter().all(|e| !e.persisted));
        assert!(fs::read_to_string(&path).unwrap().trim().is_empty());

        log.set_fault_mode(AuditFaultMode::FailIntentSync);
        assert!(log
            .begin_transaction(AuditCategory::Safety, "admin", "set_blocklist", "[]")
            .is_err());
        assert!(log.is_degraded());
        // A failed sync_data may leave unconfirmed bytes on disk, so no entry may be marked persisted
        assert!(log.since(0, 10).iter().all(|e| !e.persisted));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_blocks_on_runtime_acl_tampering_and_deleted_sink() {
        let dir = temp_audit_dir("acl_tamper");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new_strict(64, path.clone()).unwrap();

        loosen_acl(&path);
        assert!(log
            .begin_transaction(AuditCategory::Safety, "admin", "resume", "attempt")
            .is_err());
        assert!(log.is_degraded());

        let _ = fs::remove_file(&path);
        assert!(log
            .begin_transaction(AuditCategory::Session, "admin", "refresh", "attempt")
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_concurrent_transactions_fail_closed_under_fault() {
        let dir = temp_audit_dir("concurrent");
        let path = dir.join("audit.jsonl");
        let log = Arc::new(AuditLog::new_strict(64, path.clone()).unwrap());
        log.set_fault_mode(AuditFaultMode::FailIntentSync);

        let mutations = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for i in 0..4 {
            let l = log.clone();
            let m = mutations.clone();
            handles.push(std::thread::spawn(move || {
                if let Ok(tx) = l.begin_transaction(
                    AuditCategory::Destructive,
                    "admin",
                    "act",
                    &format!("worker={i}"),
                ) {
                    m.fetch_add(1, Ordering::SeqCst);
                    let _ = l.finalize_transaction(tx, true, "done");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(mutations.load(Ordering::SeqCst), 0);
        assert!(log.is_degraded());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_detects_unresolved_intent_on_crash_recovery_and_finalize_failure() {
        let dir = temp_audit_dir("recovery");
        let path = dir.join("audit.jsonl");
        let log = AuditLog::new_strict(64, path.clone()).unwrap();

        // Simulate crash after INTENT written before COMMITTED
        log.set_fault_mode(AuditFaultMode::SimulateCrashAfterIntent);
        let tx = log
            .begin_transaction(
                AuditCategory::Session,
                "admin",
                "session_rotate",
                "crash test",
            )
            .unwrap();
        let tx_id = tx.tx_id.clone();
        assert!(log.finalize_transaction(tx, true, "done").is_err());
        assert!(log.is_degraded());
        assert_eq!(log.sink_status().unresolved_transactions.len(), 1);
        assert_eq!(log.sink_status().unresolved_transactions[0].tx_id, tx_id);

        // Subsequent sensitive tx must be blocked while runtime unresolved tx exists
        log.set_fault_mode(AuditFaultMode::None);
        assert!(log
            .begin_transaction(AuditCategory::Safety, "admin", "resume", "must block")
            .is_err());

        // Restart recovery must read the JSONL and expose the unresolved INTENT (never mark committed!)
        drop(log);
        let recovered = AuditLog::new_strict(64, path.clone()).unwrap();
        let st = recovered.sink_status();
        assert_eq!(st.unresolved_transactions.len(), 1);
        assert_eq!(st.unresolved_transactions[0].tx_id, tx_id);
        assert_eq!(st.unresolved_transactions[0].source, "startup_recovery");
        assert_eq!(st.unresolved_transactions[0].operation, "session_rotate");

        // Runtime finalize write failure marks degraded and exposes unresolved entry
        recovered.set_fault_mode(AuditFaultMode::FailFinalizeSync);
        let tx2 = recovered
            .begin_transaction(AuditCategory::Approval, "admin", "approve", "req=2")
            .unwrap();
        assert!(recovered.finalize_transaction(tx2, true, "ok").is_err());
        assert!(recovered.is_degraded());
        assert!(recovered
            .sink_status()
            .unresolved_transactions
            .iter()
            .any(|u| u.source == "runtime_finalization_failure"));

        let _ = fs::remove_dir_all(&dir);
    }
}
