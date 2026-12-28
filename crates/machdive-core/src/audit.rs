use crate::crypto::{wal_record_hash, Ed25519Keypair, Ed25519Verifier};
use crate::security::{
    is_forbidden_root_or_system_dir, is_reparse_or_symlink, restrict_owner_only,
    verify_owner_only_acl, verify_parent_dir_acl,
};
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
    Reconciled,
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
    FailDiskFull,
    FailWalRead,
    SimulateCrashAfterIntent,
}

/// Payload recorded on startup when announcing or rotating the WAL Ed25519 signing key (Item 10).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyAnnouncePayload {
    pub key_id: String,
    pub pubkey_hex: String,
    pub ephemeral: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_pubkey_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_key_countersig: Option<String>,
}

/// Explicit signing key configuration required for `--strict-audit` startup (Item 10).
#[allow(clippy::large_enum_variant)]
pub enum AuditSigningKeyConfig {
    Persistent {
        key: Ed25519Keypair,
        previous_key: Option<Ed25519Keypair>,
    },
    Ephemeral(Ed25519Keypair),
}

/// Computes a short deterministic key ID (first 16 hex chars of SHA-256 of the public key).
pub fn key_id_from_pubkey(pubkey_hex: &str) -> String {
    let norm = pubkey_hex.trim().to_ascii_lowercase();
    let digest = crate::security::sha256_hex(norm.as_bytes());
    digest[..16].to_string()
}

fn key_rotation_signing_msg(
    prev_key_id: &str,
    prev_pubkey_hex: &str,
    new_key_id: &str,
    new_pubkey_hex: &str,
) -> Vec<u8> {
    format!(
        "machdive/key-rotate/v1|{}|{}|{}|{}",
        prev_key_id,
        prev_pubkey_hex.to_ascii_lowercase(),
        new_key_id,
        new_pubkey_hex.to_ascii_lowercase()
    )
    .into_bytes()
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_ed25519: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_announce: Option<KeyAnnouncePayload>,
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
    #[serde(default)]
    pub integrity_degraded: bool,
    #[serde(default)]
    pub corrupt_records: u64,
    pub write_errors: u64,
    pub last_error: Option<String>,
    pub unresolved_transactions: Vec<UnresolvedAuditTx>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_pubkey_hex: Option<String>,
}

struct WalReconstruction {
    max_id: u64,
    max_tx_seq: u64,
    last_hash: String,
    entries: VecDeque<AuditEntry>,
    unresolved: Vec<UnresolvedAuditTx>,
    recovered_idempotency: Vec<(String, String, String, AuditTxPhase)>,
    corrupt_records: u64,
    last_corrupt_error: Option<String>,
    last_active_pubkey: Option<String>,
    last_active_key_id: Option<String>,
}

struct AuditInner {
    next_id: u64,
    next_tx_seq: u64,
    last_hash: String,
    signing_key: Option<Ed25519Keypair>,
    capacity: usize,
    entries: VecDeque<AuditEntry>,
    file_path: Option<PathBuf>,
    sink_configured: bool,
    strict_mode: bool,
    io_fault: bool,
    integrity_degraded: bool,
    corrupt_records: u64,
    write_errors: u64,
    last_error: Option<String>,
    unresolved_transactions: Vec<UnresolvedAuditTx>,
    recovered_idempotency: Vec<(String, String, String, AuditTxPhase)>,
    fault_mode: AuditFaultMode,
    last_announced_pubkey: Option<String>,
    last_announced_key_id: Option<String>,
}

fn genesis_wal_hash() -> String {
    "0".repeat(64)
}

fn canonical_entry_payload(entry: &AuditEntry) -> String {
    let mut val = serde_json::json!({
        "id": entry.id,
        "timestamp_ms": entry.timestamp_ms,
        "category": entry.category,
        "role": entry.role,
        "outcome": entry.outcome,
        "detail": entry.detail,
        "tx_id": entry.tx_id,
        "tx_phase": entry.tx_phase,
    });
    if entry.key_id.is_some() || entry.key_announce.is_some() {
        if let Some(obj) = val.as_object_mut() {
            if let Some(ref kid) = entry.key_id {
                obj.insert("key_id".to_string(), serde_json::Value::String(kid.clone()));
            }
            if let Some(ref ka) = entry.key_announce {
                if let Ok(v) = serde_json::to_value(ka) {
                    obj.insert("key_announce".to_string(), v);
                }
            }
        }
    }
    val.to_string()
}

fn seal_entry_chain(entry: &mut AuditEntry, last_hash: &str, signing_key: Option<&Ed25519Keypair>) {
    if let Some(kp) = signing_key {
        if entry.key_id.is_none() {
            entry.key_id = Some(key_id_from_pubkey(&kp.public_key_hex()));
        }
    }
    let payload = canonical_entry_payload(entry);
    let rec_hash = wal_record_hash(last_hash, &payload);
    entry.prev_hash = Some(last_hash.to_string());
    entry.sig_ed25519 = signing_key.map(|kp| kp.sign_hex(rec_hash.as_bytes()));
    entry.record_hash = Some(rec_hash);
}

fn is_degraded_locked(inner: &AuditInner) -> bool {
    inner.io_fault || inner.integrity_degraded || !inner.unresolved_transactions.is_empty()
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

fn extract_tx_seq(tx_id: &str) -> Option<u64> {
    tx_id.rsplit('-').next()?.parse::<u64>().ok()
}

fn extract_idem_tag(detail: &str) -> Option<String> {
    for tok in detail.split_whitespace() {
        if let Some(val) = tok.strip_prefix("idem=") {
            if !val.is_empty() && val.len() <= 128 {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Validates and prepares the audit sink path WITHOUT modifying ACLs on pre-existing
/// parent directories (only newly created dedicated subdirectories receive owner-only ACLs).
/// Refuses filesystem roots and common OS system directories outright.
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
    if is_forbidden_root_or_system_dir(parent) {
        return Err(format!(
            "Audit sink parent directory '{}' is a root or protected OS directory; use a dedicated subdirectory",
            parent.display()
        ));
    }

    let parent_existed = match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if is_reparse_or_symlink(parent) {
                return Err(format!(
                    "Audit sink parent directory is a symlink/reparse point: {}",
                    parent.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "Audit sink parent path is not a directory: {}",
                    parent.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("audit dir stat failed: {e}")),
    };

    if !parent_existed {
        fs::create_dir_all(parent).map_err(|e| format!("audit dir create failed: {e}"))?;
        if is_reparse_or_symlink(parent) {
            return Err(format!(
                "Audit sink parent directory became a symlink/reparse point: {}",
                parent.display()
            ));
        }
        if strict {
            restrict_owner_only(parent, true)?;
            verify_owner_only_acl(parent)?;
        } else {
            let _ = restrict_owner_only(parent, true);
        }
    } else if strict {
        // Read-only verification on pre-existing parent dir: NEVER rewrite its ACLs!
        verify_parent_dir_acl(parent).map_err(|e| {
            format!(
                "Pre-existing audit parent directory failed security check ({e}); use a dedicated owner-only subdirectory"
            )
        })?;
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

/// Completely reconstructs WAL state from disk:
/// - I/O read failures return `Err` (never silently treated as empty history).
/// - Malformed or truncated JSONL lines increment `corrupt_records` and mark integrity degraded.
/// - Restores monotonic `max_id`, `max_tx_seq`, recent `entries`, and all open `INTENT` records.
fn reconstruct_wal_state(
    path: &Path,
    capacity: usize,
    fault_read: bool,
) -> Result<WalReconstruction, String> {
    if fault_read {
        return Err("Injected WAL read failure during recovery".to_string());
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read WAL {}: {e}", path.display()))?;

    let mut open: BTreeMap<String, UnresolvedAuditTx> = BTreeMap::new();
    let mut idem_by_tx: BTreeMap<String, (String, String, AuditTxPhase)> = BTreeMap::new();
    let mut entries: VecDeque<AuditEntry> = VecDeque::with_capacity(capacity.min(512));
    let mut max_id = 0u64;
    let mut max_tx_seq = 0u64;
    let mut last_hash = genesis_wal_hash();
    let mut corrupt_records = 0u64;
    let mut last_corrupt_error: Option<String> = None;
    let mut last_active_pubkey: Option<String> = None;
    let mut last_active_key_id: Option<String> = None;

    for (line_idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(trimmed) {
            Ok(entry) => {
                max_id = max_id.max(entry.id);
                if let Some(ref ka) = entry.key_announce {
                    last_active_pubkey = Some(ka.pubkey_hex.clone());
                    last_active_key_id = Some(ka.key_id.clone());
                }
                if let Some(ref rh) = entry.record_hash {
                    if rh.len() == 64 {
                        last_hash = rh.clone();
                    }
                }
                if let Some(ref tx_id) = entry.tx_id {
                    if let Some(seq) = extract_tx_seq(tx_id) {
                        max_tx_seq = max_tx_seq.max(seq);
                    }
                    if let Some(phase) = entry.tx_phase {
                        let idem_opt = extract_idem_tag(&entry.detail);
                        match phase {
                            AuditTxPhase::Intent => {
                                if let Some(k) = idem_opt {
                                    idem_by_tx.insert(
                                        tx_id.clone(),
                                        (entry.role.clone(), k, AuditTxPhase::Intent),
                                    );
                                }
                                open.insert(
                                    tx_id.clone(),
                                    UnresolvedAuditTx {
                                        tx_id: tx_id.clone(),
                                        timestamp_ms: entry.timestamp_ms,
                                        category: entry.category,
                                        role: entry.role.clone(),
                                        operation: entry.outcome.clone(),
                                        detail: entry.detail.clone(),
                                        source: "startup_recovery".to_string(),
                                        mutation_outcome: None,
                                    },
                                );
                            }
                            AuditTxPhase::Committed
                            | AuditTxPhase::Failed
                            | AuditTxPhase::Reconciled => {
                                if let Some(slot) = idem_by_tx.get_mut(tx_id) {
                                    slot.2 = phase;
                                } else if let Some(k) = idem_opt {
                                    idem_by_tx
                                        .insert(tx_id.clone(), (entry.role.clone(), k, phase));
                                }
                                open.remove(tx_id);
                            }
                        }
                    }
                }
                while entries.len() >= capacity {
                    entries.pop_front();
                }
                entries.push_back(entry);
            }
            Err(err) => {
                corrupt_records = corrupt_records.saturating_add(1);
                last_corrupt_error = Some(format!(
                    "Malformed or truncated WAL record at line {}: {err}",
                    line_idx + 1
                ));
            }
        }
    }

    let recovered_idempotency = idem_by_tx
        .into_iter()
        .map(|(tx_id, (role, key, phase))| (role, key, tx_id, phase))
        .collect();

    Ok(WalReconstruction {
        max_id,
        max_tx_seq,
        last_hash,
        entries,
        unresolved: open.into_values().collect(),
        recovered_idempotency,
        corrupt_records,
        last_corrupt_error,
        last_active_pubkey,
        last_active_key_id,
    })
}

fn append_durable_line(
    path: &Path,
    entry: &AuditEntry,
    verify_acl: bool,
    fail_write: bool,
    fail_sync: bool,
    fail_disk_full: bool,
) -> Result<(), String> {
    if is_reparse_or_symlink(path) {
        return Err(format!(
            "Audit sink became a symlink/reparse point: {}",
            path.display()
        ));
    }
    if verify_acl {
        verify_owner_only_acl(path)?;
    }
    if fail_disk_full {
        return Err("Injected disk full (ENOSPC) during audit write".to_string());
    }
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
/// durable write-ahead transactional strict-audit mode (`sync_data` barrier, full WAL recovery,
/// integrity checks, monotonic IDs across restarts, and explicit admin reconciliation).
///
/// NOTE: Local JSONL files (even strict WAL) are NOT tamper-evident against a compromised
/// same-user OS account. For tamper-evident logging, forward events to a remote append-only sink.
pub struct AuditLog {
    tx_lock: Mutex<()>,
    inner: RwLock<AuditInner>,
}

impl AuditLog {
    /// Creates a best-effort audit log (never aborts startup on sink errors,
    /// but surfaces `degraded: true` and reconstructs any persisted history/unresolved records).
    pub fn new(capacity: usize, file_path: Option<PathBuf>) -> Self {
        let cap = capacity.clamp(64, 4096);
        let sink_configured = file_path.is_some();
        let mut init_err: Option<String> = None;
        let mut io_fault = false;
        let mut integrity_degraded = false;
        let mut corrupt_records = 0u64;
        let mut next_id = 1u64;
        let mut next_tx_seq = 1u64;
        let mut last_hash = genesis_wal_hash();
        let mut entries = VecDeque::with_capacity(cap.min(512));
        let mut recovered = Vec::new();
        let mut recovered_idempotency = Vec::new();

        if let Some(ref p) = file_path {
            if let Err(e) = ensure_secure_sink_path(p, false) {
                io_fault = true;
                init_err = Some(e);
            } else {
                match reconstruct_wal_state(p, cap, false) {
                    Ok(recon) => {
                        next_id = recon.max_id.saturating_add(1);
                        next_tx_seq = recon.max_tx_seq.saturating_add(1);
                        last_hash = recon.last_hash;
                        entries = recon.entries;
                        recovered = recon.unresolved;
                        recovered_idempotency = recon.recovered_idempotency;
                        corrupt_records = recon.corrupt_records;
                        if corrupt_records > 0 {
                            integrity_degraded = true;
                            init_err = recon.last_corrupt_error;
                        }
                    }
                    Err(e) => {
                        io_fault = true;
                        init_err = Some(e);
                    }
                }
            }
        }
        let write_errors = if io_fault { 1 } else { corrupt_records };
        if let Some(ref msg) = init_err {
            eprintln!("[machdive] warning: persistent audit sink degraded: {msg}");
        }
        Self {
            tx_lock: Mutex::new(()),
            inner: RwLock::new(AuditInner {
                next_id,
                next_tx_seq,
                last_hash,
                signing_key: None,
                capacity: cap,
                entries,
                file_path,
                sink_configured,
                strict_mode: false,
                io_fault,
                integrity_degraded,
                corrupt_records,
                write_errors,
                last_error: init_err,
                unresolved_transactions: recovered,
                recovered_idempotency,
                fault_mode: AuditFaultMode::None,
                last_announced_pubkey: None,
                last_announced_key_id: None,
            }),
        }
    }

    /// Creates a strictly fail-closed durable write-ahead audit log.
    /// Fails startup immediately if path is a root/system dir, parent/file ACLs fail verification,
    /// pre-existing file has insecure permissions, or WAL cannot be read.
    /// If malformed records or unresolved `INTENT` records exist, startup succeeds in
    /// **degraded** posture so Admin can inspect and explicitly reconcile (blocking all sensitive ops).
    pub fn new_strict(capacity: usize, file_path: PathBuf) -> Result<Self, String> {
        Self::new_strict_with_fault(capacity, file_path, AuditFaultMode::None)
    }

    pub fn new_strict_with_key(
        capacity: usize,
        file_path: PathBuf,
        signing_key: Option<Ed25519Keypair>,
    ) -> Result<Self, String> {
        Self::new_strict_inner(capacity, file_path, AuditFaultMode::None, signing_key)
    }

    pub fn new_strict_with_fault(
        capacity: usize,
        file_path: PathBuf,
        startup_fault: AuditFaultMode,
    ) -> Result<Self, String> {
        Self::new_strict_inner(capacity, file_path, startup_fault, None)
    }

    pub fn new_strict_with_config(
        capacity: usize,
        file_path: PathBuf,
        key_cfg: AuditSigningKeyConfig,
    ) -> Result<Self, String> {
        let (kp, ephemeral, prev_key) = match key_cfg {
            AuditSigningKeyConfig::Persistent { key, previous_key } => (key, false, previous_key),
            AuditSigningKeyConfig::Ephemeral(key) => (key, true, None),
        };
        let log = Self::new_strict_inner(capacity, file_path, AuditFaultMode::None, Some(kp))?;
        log.announce_startup_key(ephemeral, prev_key.as_ref())?;
        Ok(log)
    }

    fn new_strict_inner(
        capacity: usize,
        file_path: PathBuf,
        startup_fault: AuditFaultMode,
        signing_key: Option<Ed25519Keypair>,
    ) -> Result<Self, String> {
        let cap = capacity.clamp(64, 4096);
        ensure_secure_sink_path(&file_path, true)?;
        let recon = reconstruct_wal_state(
            &file_path,
            cap,
            startup_fault == AuditFaultMode::FailWalRead,
        )?;
        let integrity_degraded = recon.corrupt_records > 0;
        let last_error = if integrity_degraded {
            recon.last_corrupt_error.clone()
        } else if !recon.unresolved.is_empty() {
            Some(format!(
                "Recovered {} unresolved WAL transaction(s); sensitive operations blocked until reconciled",
                recon.unresolved.len()
            ))
        } else {
            None
        };
        if let Some(ref msg) = last_error {
            eprintln!("[machdive] warning: strict audit WAL degraded at startup: {msg}");
        }
        let kp = signing_key.unwrap_or_else(Ed25519Keypair::generate);
        Ok(Self {
            tx_lock: Mutex::new(()),
            inner: RwLock::new(AuditInner {
                next_id: recon.max_id.saturating_add(1),
                next_tx_seq: recon.max_tx_seq.saturating_add(1),
                last_hash: recon.last_hash,
                signing_key: Some(kp),
                capacity: cap,
                entries: recon.entries,
                file_path: Some(file_path),
                sink_configured: true,
                strict_mode: true,
                io_fault: false,
                integrity_degraded,
                corrupt_records: recon.corrupt_records,
                write_errors: recon.corrupt_records,
                last_error,
                unresolved_transactions: recon.unresolved,
                recovered_idempotency: recon.recovered_idempotency,
                fault_mode: AuditFaultMode::None,
                last_announced_pubkey: recon.last_active_pubkey,
                last_announced_key_id: recon.last_active_key_id,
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

        let (id, sink_path, strict_mode, fault) = {
            let mut inner = self.inner.write();
            let id = inner.next_id;
            inner.next_id += 1;
            (
                id,
                inner.file_path.clone(),
                inner.strict_mode,
                inner.fault_mode,
            )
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
            prev_hash: None,
            record_hash: None,
            sig_ed25519: None,
            key_id: None,
            key_announce: None,
        };

        {
            let inner = self.inner.read();
            seal_entry_chain(&mut entry, &inner.last_hash, inner.signing_key.as_ref());
        }

        if let Some(path) = sink_path {
            entry.persisted = true;
            // Strict-audit writes run native Win32 ACL re-verification (zero subprocess spawn).
            let res = append_durable_line(
                &path,
                &entry,
                strict_mode,
                fault == AuditFaultMode::FailIntentWrite,
                fault == AuditFaultMode::FailIntentSync,
                fault == AuditFaultMode::FailDiskFull,
            );
            if let Err(err) = res {
                entry.persisted = false;
                let mut inner = self.inner.write();
                let first_error = !inner.io_fault;
                inner.io_fault = true;
                inner.write_errors = inner.write_errors.saturating_add(1);
                inner.last_error = Some(err.clone());
                if first_error {
                    eprintln!("[machdive] warning: persistent audit sink degraded: {err}");
                }
            }
        }

        let mut inner = self.inner.write();
        if entry.persisted || !inner.sink_configured {
            if let Some(ref rh) = entry.record_hash {
                inner.last_hash = rh.clone();
            }
        }
        while inner.entries.len() >= inner.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry.clone());
        entry
    }

    /// Durable write-ahead phase 1: persists and `sync_data()`-flushes an `INTENT` record
    /// BEFORE a sensitive mutation executes. Refuses ALL sensitive transactions while
    /// degraded, integrity-degraded, or any unresolved transaction exists (recovered or runtime).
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
            if is_degraded_locked(&inner) {
                let reason = if inner.integrity_degraded {
                    "WAL integrity failure (malformed/truncated records detected)"
                } else if !inner.unresolved_transactions.is_empty() {
                    "unresolved WAL transaction(s) require explicit admin reconciliation"
                } else {
                    "persistent audit sink I/O fault"
                };
                return Err(format!("Strict audit degraded: {reason}"));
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

        let mut entry = AuditEntry {
            id,
            timestamp_ms,
            category,
            role: role.to_string(),
            outcome: operation.to_string(),
            detail: detail_clean.clone(),
            tx_id: Some(tx_id.clone()),
            tx_phase: Some(AuditTxPhase::Intent),
            persisted: true,
            prev_hash: None,
            record_hash: None,
            sig_ed25519: None,
            key_id: None,
            key_announce: None,
        };
        {
            let inner = self.inner.read();
            seal_entry_chain(&mut entry, &inner.last_hash, inner.signing_key.as_ref());
        }

        if let Err(err) = append_durable_line(
            &path,
            &entry,
            true,
            fault == AuditFaultMode::FailIntentWrite,
            fault == AuditFaultMode::FailIntentSync,
            fault == AuditFaultMode::FailDiskFull,
        ) {
            let mut inner = self.inner.write();
            inner.io_fault = true;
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
        if let Some(ref rh) = entry.record_hash {
            inner.last_hash = rh.clone();
        }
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
            prev_hash: None,
            record_hash: None,
            sig_ed25519: None,
            key_id: None,
            key_announce: None,
        };
        {
            let inner = self.inner.read();
            seal_entry_chain(&mut entry, &inner.last_hash, inner.signing_key.as_ref());
        }

        if fault == AuditFaultMode::SimulateCrashAfterIntent {
            let mut inner = self.inner.write();
            inner.io_fault = true;
            inner.write_errors = inner.write_errors.saturating_add(1);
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
            true,
            fault == AuditFaultMode::FailFinalizeWrite,
            fault == AuditFaultMode::FailFinalizeSync,
            fault == AuditFaultMode::FailDiskFull,
        ) {
            entry.persisted = false;
            let mut inner = self.inner.write();
            inner.io_fault = true;
            inner.write_errors = inner.write_errors.saturating_add(1);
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
        if let Some(ref rh) = entry.record_hash {
            inner.last_hash = rh.clone();
        }
        while inner.entries.len() >= inner.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry.clone());
        Ok(entry)
    }

    /// Explicitly reconciles a recovered or failed-finalization unresolved WAL transaction
    /// by durably appending a `RECONCILED` record (`confirmed_committed`, `confirmed_aborted`,
    /// or `unknown_acknowledged`). Never discards unresolved records silently.
    /// Refuses reconciliation when `integrity_degraded` is set (corrupt lines require rotation).
    pub fn reconcile_transaction(
        &self,
        tx_id: &str,
        role: &str,
        confirmed_outcome: &str,
        resolution_note: &str,
    ) -> Result<AuditEntry, String> {
        if !matches!(
            confirmed_outcome,
            "confirmed_committed" | "confirmed_aborted" | "unknown_acknowledged"
        ) {
            return Err(format!(
                "Invalid confirmed_outcome '{confirmed_outcome}': expected confirmed_committed, confirmed_aborted, or unknown_acknowledged"
            ));
        }

        let _guard = self.tx_lock.lock();
        let timestamp_ms = now_ms();
        let note_clean = sanitize_detail(resolution_note);

        let (id, path, tx_cat, fault) = {
            let mut inner = self.inner.write();
            if inner.integrity_degraded {
                return Err(
                    "Cannot clear degraded state while WAL contains malformed/truncated records; rotate the audit log first"
                        .to_string(),
                );
            }
            let Some(found) = inner
                .unresolved_transactions
                .iter()
                .find(|u| u.tx_id == tx_id)
            else {
                return Err(format!("Unresolved transaction '{tx_id}' not found"));
            };
            let cat = found.category;
            let Some(p) = inner.file_path.clone() else {
                return Err("No persistent audit sink configured".to_string());
            };
            let id = inner.next_id;
            inner.next_id += 1;
            (id, p, cat, inner.fault_mode)
        };

        let mut entry = AuditEntry {
            id,
            timestamp_ms,
            category: tx_cat,
            role: role.to_string(),
            outcome: format!("reconcile:{confirmed_outcome}"),
            detail: note_clean,
            tx_id: Some(tx_id.to_string()),
            tx_phase: Some(AuditTxPhase::Reconciled),
            persisted: true,
            prev_hash: None,
            record_hash: None,
            sig_ed25519: None,
            key_id: None,
            key_announce: None,
        };
        {
            let inner = self.inner.read();
            seal_entry_chain(&mut entry, &inner.last_hash, inner.signing_key.as_ref());
        }

        append_durable_line(
            &path,
            &entry,
            true,
            fault == AuditFaultMode::FailFinalizeWrite,
            fault == AuditFaultMode::FailFinalizeSync,
            fault == AuditFaultMode::FailDiskFull,
        )
        .map_err(|err| {
            let mut inner = self.inner.write();
            inner.io_fault = true;
            inner.write_errors = inner.write_errors.saturating_add(1);
            inner.last_error = Some(err.clone());
            format!("Failed to durably persist reconciliation record: {err}")
        })?;

        let mut inner = self.inner.write();
        if let Some(ref rh) = entry.record_hash {
            inner.last_hash = rh.clone();
        }
        inner.unresolved_transactions.retain(|u| u.tx_id != tx_id);
        if inner.unresolved_transactions.is_empty() && !inner.integrity_degraded {
            inner.io_fault = false;
            inner.last_error = None;
        }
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
            degraded: is_degraded_locked(&inner),
            integrity_degraded: inner.integrity_degraded,
            corrupt_records: inner.corrupt_records,
            write_errors: inner.write_errors,
            last_error: inner.last_error.clone(),
            unresolved_transactions: inner.unresolved_transactions.clone(),
            signing_pubkey_hex: inner.signing_key.as_ref().map(|k| k.public_key_hex()),
        }
    }

    /// Returns the Ed25519 public key (hex) used to sign strict-audit WAL records, if enabled.
    pub fn signing_pubkey_hex(&self) -> Option<String> {
        self.inner
            .read()
            .signing_key
            .as_ref()
            .map(|k| k.public_key_hex())
    }

    fn announce_startup_key(
        &self,
        ephemeral: bool,
        previous_key: Option<&Ed25519Keypair>,
    ) -> Result<(), String> {
        let _guard = self.tx_lock.lock();
        let (last_pub, last_kid, new_pub, sink_path, id, timestamp_ms, last_hash) = {
            let mut inner = self.inner.write();
            let new_pub = inner
                .signing_key
                .as_ref()
                .ok_or_else(|| "Missing active audit signing key".to_string())?
                .public_key_hex();
            let last_pub = inner.last_announced_pubkey.clone();
            let last_kid = inner.last_announced_key_id.clone();
            let id = inner.next_id;
            inner.next_id += 1;
            (
                last_pub,
                last_kid,
                new_pub,
                inner.file_path.clone(),
                id,
                now_ms(),
                inner.last_hash.clone(),
            )
        };
        let new_kid = key_id_from_pubkey(&new_pub);
        let (prev_key_id, prev_pubkey_hex, prev_key_countersig) = if let Some(prev_p) = last_pub {
            if !prev_p.eq_ignore_ascii_case(&new_pub) {
                let prev_kp = previous_key.ok_or_else(|| {
                    format!(
                        "Audit WAL key rotation requires --audit-prev-signing-key matching active WAL key {} (id={})",
                        &prev_p[..12.min(prev_p.len())],
                        last_kid.as_deref().unwrap_or("unknown")
                    )
                })?;
                if !prev_kp.public_key_hex().eq_ignore_ascii_case(&prev_p) {
                    return Err(
                        "Provided --audit-prev-signing-key does not match the previous active WAL key"
                            .to_string(),
                    );
                }
                let pkid = last_kid.unwrap_or_else(|| key_id_from_pubkey(&prev_p));
                let msg = key_rotation_signing_msg(&pkid, &prev_p, &new_kid, &new_pub);
                let csig = prev_kp.sign_hex(&msg);
                (Some(pkid), Some(prev_p), Some(csig))
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
        let new_kid_saved = new_kid.clone();
        let new_pub_saved = new_pub.clone();
        let mut entry = AuditEntry {
            id,
            timestamp_ms,
            category: AuditCategory::Session,
            role: "system".to_string(),
            outcome: "key_announce".to_string(),
            detail: format!("key_id={new_kid} ephemeral={ephemeral}"),
            tx_id: None,
            tx_phase: None,
            persisted: false,
            prev_hash: None,
            record_hash: None,
            sig_ed25519: None,
            key_id: Some(new_kid.clone()),
            key_announce: Some(KeyAnnouncePayload {
                key_id: new_kid,
                pubkey_hex: new_pub,
                ephemeral,
                prev_key_id,
                prev_pubkey_hex,
                prev_key_countersig,
            }),
        };
        let mut inner = self.inner.write();
        seal_entry_chain(&mut entry, &last_hash, inner.signing_key.as_ref());
        let path = sink_path.ok_or_else(|| "Missing WAL file path for key_announce".to_string())?;
        entry.persisted = true;
        append_durable_line(&path, &entry, true, false, false, false)?;
        inner.last_announced_pubkey = Some(new_pub_saved);
        inner.last_announced_key_id = Some(new_kid_saved);
        if let Some(ref rh) = entry.record_hash {
            inner.last_hash = rh.clone();
        }
        if inner.entries.len() >= inner.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry);
        Ok(())
    }

    /// Verifies SHA-256 hash chain linkage, KeyAnnounce transitions, and Ed25519 signatures across a WAL file.
    pub fn verify_wal_chain(
        path: &Path,
        expected_pubkey_hex: Option<&str>,
    ) -> Result<usize, String> {
        let caller_verifier = match expected_pubkey_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(spec) => Some(Ed25519Verifier::from_hex_or_file(spec)?),
            None => None,
        };
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read WAL {}: {e}", path.display()))?;
        let mut expected_prev = genesis_wal_hash();
        let mut verified = 0usize;
        let mut active_pubkey: Option<String> = None;
        let mut active_key_id: Option<String> = None;
        let mut active_verifier: Option<Ed25519Verifier> = None;
        let mut initial_pubkey: Option<String> = None;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(trimmed)
                .map_err(|e| format!("WAL line {} is malformed JSON: {e}", line_idx + 1))?;
            let prev = entry
                .prev_hash
                .as_deref()
                .ok_or_else(|| format!("WAL line {} missing prev_hash", line_idx + 1))?;
            let rec_hash = entry
                .record_hash
                .as_deref()
                .ok_or_else(|| format!("WAL line {} missing record_hash", line_idx + 1))?;
            if prev != expected_prev {
                return Err(format!(
                    "WAL hash chain broken at line {} (expected prev_hash {}, got {})",
                    line_idx + 1,
                    expected_prev,
                    prev
                ));
            }
            let recomputed = wal_record_hash(prev, &canonical_entry_payload(&entry));
            if recomputed != rec_hash {
                return Err(format!(
                    "WAL record hash mismatch at line {} (content tampered)",
                    line_idx + 1
                ));
            }

            if entry.outcome == "key_announce" || entry.key_announce.is_some() {
                let ka = entry.key_announce.as_ref().ok_or_else(|| {
                    format!("WAL line {} key_announce missing payload", line_idx + 1)
                })?;
                let computed_kid = key_id_from_pubkey(&ka.pubkey_hex);
                if ka.key_id != computed_kid {
                    return Err(format!(
                        "WAL line {} key_announce key_id mismatch (expected {computed_kid}, got {})",
                        line_idx + 1,
                        ka.key_id
                    ));
                }
                let new_verifier = Ed25519Verifier::from_hex(&ka.pubkey_hex).map_err(|e| {
                    format!("WAL line {} invalid key_announce pubkey: {e}", line_idx + 1)
                })?;
                if let (Some(ref prev_p), Some(ref prev_kid), Some(ref prev_v)) =
                    (&active_pubkey, &active_key_id, &active_verifier)
                {
                    if !prev_p.eq_ignore_ascii_case(&ka.pubkey_hex) {
                        let got_prev_p = ka.prev_pubkey_hex.as_deref().ok_or_else(|| {
                            format!(
                                "WAL line {} key rotation missing prev_pubkey_hex",
                                line_idx + 1
                            )
                        })?;
                        let got_prev_kid = ka.prev_key_id.as_deref().ok_or_else(|| {
                            format!(
                                "WAL line {} key rotation missing prev_key_id",
                                line_idx + 1
                            )
                        })?;
                        let csig = ka.prev_key_countersig.as_deref().ok_or_else(|| {
                            format!(
                                "WAL line {} key rotation missing prev_key_countersig",
                                line_idx + 1
                            )
                        })?;
                        if !got_prev_p.eq_ignore_ascii_case(prev_p) || got_prev_kid != prev_kid {
                            return Err(format!(
                                "WAL line {} key rotation gap: expected previous key {prev_kid}",
                                line_idx + 1
                            ));
                        }
                        let msg =
                            key_rotation_signing_msg(prev_kid, prev_p, &ka.key_id, &ka.pubkey_hex);
                        prev_v.verify_hex(&msg, csig).map_err(|e| {
                            format!(
                                "WAL line {} key rotation countersignature invalid: {e}",
                                line_idx + 1
                            )
                        })?;
                    }
                }
                let sig = entry.sig_ed25519.as_deref().ok_or_else(|| {
                    format!("WAL line {} key_announce missing signature", line_idx + 1)
                })?;
                new_verifier
                    .verify_hex(rec_hash.as_bytes(), sig)
                    .map_err(|e| {
                        format!(
                            "WAL line {} key_announce signature invalid: {e}",
                            line_idx + 1
                        )
                    })?;
                if initial_pubkey.is_none() {
                    initial_pubkey = Some(ka.pubkey_hex.to_ascii_lowercase());
                }
                active_pubkey = Some(ka.pubkey_hex.to_ascii_lowercase());
                active_key_id = Some(ka.key_id.clone());
                active_verifier = Some(new_verifier);
            } else if let Some(v) = active_verifier.as_ref().or(caller_verifier.as_ref()) {
                if let (Some(ref exp_kid), Some(ref got_kid)) = (&active_key_id, &entry.key_id) {
                    if got_kid != exp_kid {
                        return Err(format!(
                            "WAL line {} key_id mismatch (expected {exp_kid}, got {got_kid})",
                            line_idx + 1
                        ));
                    }
                }
                let sig = entry.sig_ed25519.as_deref().ok_or_else(|| {
                    format!("WAL line {} missing Ed25519 signature", line_idx + 1)
                })?;
                v.verify_hex(rec_hash.as_bytes(), sig).map_err(|e| {
                    format!(
                        "WAL line {} signature verification failed: {e}",
                        line_idx + 1
                    )
                })?;
            }
            expected_prev = rec_hash.to_string();
            verified += 1;
        }
        if let Some(ref cv) = caller_verifier {
            let want = cv.public_key_hex().to_ascii_lowercase();
            let matched = initial_pubkey.as_deref() == Some(want.as_str())
                || active_pubkey.as_deref() == Some(want.as_str())
                || (initial_pubkey.is_none() && active_pubkey.is_none());
            if !matched {
                return Err(format!(
                    "WAL signing key mismatch: expected pubkey {} not found as initial or active key",
                    &want[..12.min(want.len())]
                ));
            }
        }
        Ok(verified)
    }

    /// Returns `(role, idempotency_key, wal_tx_id, last_phase)` recovered from the WAL at startup.
    pub fn recovered_idempotency_keys(&self) -> Vec<(String, String, String, AuditTxPhase)> {
        self.inner.read().recovered_idempotency.clone()
    }

    pub fn is_degraded(&self) -> bool {
        is_degraded_locked(&self.inner.read())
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
            let _ = crate::security::test_grant_broad_read_acl(path);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
    }

    fn write_raw_wal(path: &Path, content: &str) {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f.flush().unwrap();
        f.sync_data().unwrap();
    }

    #[test]
    fn item10_key_announce_continuity_rotation_and_gap_rejection() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_item10_audit_{}_{}",
            std::process::id(),
            now_ms()
        ));
        let wal = dir.join("audit.jsonl");
        let _ = fs::remove_dir_all(&dir);

        let k1 = Ed25519Keypair::generate();
        let k1_seed = k1.public_key_hex();
        let k1_a = Ed25519Keypair::generate();
        let k1_a_copy_path = dir.join("k1.key");
        let k2_path = dir.join("k2.key");
        k1_a.write_seed_file_secure(&k1_a_copy_path).unwrap();
        let k2 = Ed25519Keypair::generate();
        k2.write_seed_file_secure(&k2_path).unwrap();
        let _ = k1_seed;

        // Restart 1 with persistent key k1.
        {
            let log1 = AuditLog::new_strict_with_config(
                64,
                wal.clone(),
                AuditSigningKeyConfig::Persistent {
                    key: Ed25519Keypair::from_seed_file(&k1_a_copy_path).unwrap(),
                    previous_key: None,
                },
            )
            .unwrap();
            log1.record(AuditCategory::Auth, "operator", "ok", "run1");
        }
        // Restart 2 with same persistent key k1.
        {
            let log2 = AuditLog::new_strict_with_config(
                64,
                wal.clone(),
                AuditSigningKeyConfig::Persistent {
                    key: Ed25519Keypair::from_seed_file(&k1_a_copy_path).unwrap(),
                    previous_key: None,
                },
            )
            .unwrap();
            log2.record(AuditCategory::Auth, "operator", "ok", "run2");
        }
        assert!(AuditLog::verify_wal_chain(&wal, Some(&k1_a.public_key_hex())).is_ok());

        // Rotation without matching previous_key MUST fail closed at startup.
        let unauth_rot = AuditLog::new_strict_with_config(
            64,
            wal.clone(),
            AuditSigningKeyConfig::Persistent {
                key: Ed25519Keypair::from_seed_file(&k2_path).unwrap(),
                previous_key: None,
            },
        );
        assert!(
            unauth_rot.is_err(),
            "rotating WAL key without --audit-prev-signing-key must fail closed"
        );

        // Countersigned rotation from k1 -> k2 succeeds and verifies end-to-end.
        {
            let log3 = AuditLog::new_strict_with_config(
                64,
                wal.clone(),
                AuditSigningKeyConfig::Persistent {
                    key: Ed25519Keypair::from_seed_file(&k2_path).unwrap(),
                    previous_key: Some(Ed25519Keypair::from_seed_file(&k1_a_copy_path).unwrap()),
                },
            )
            .unwrap();
            log3.record(AuditCategory::Auth, "admin", "ok", "after-rotate");
        }
        let verified_count =
            AuditLog::verify_wal_chain(&wal, Some(&k2.public_key_hex())).unwrap();
        assert!(verified_count >= 6);

        // Tampering with prev_key_countersig on the rotation record MUST fail verify_wal_chain.
        let raw = fs::read_to_string(&wal).unwrap();
        let mut lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
        for l in &mut lines {
            if l.contains("prev_key_countersig") {
                let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
                v["key_announce"]["prev_key_countersig"] =
                    serde_json::Value::String("00".repeat(64));
                *l = v.to_string();
            }
        }
        let bad_wal = dir.join("bad_rot.jsonl");
        fs::write(&bad_wal, lines.join("\n") + "\n").unwrap();
        assert!(AuditLog::verify_wal_chain(&bad_wal, None).is_err());

        let _ = fs::remove_dir_all(&dir);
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
    fn strict_audit_rejects_root_and_does_not_modify_preexisting_parent_acl() {
        #[cfg(windows)]
        assert!(AuditLog::new_strict(64, PathBuf::from(r"C:\audit.jsonl")).is_err());
        #[cfg(unix)]
        assert!(AuditLog::new_strict(64, PathBuf::from("/audit.jsonl")).is_err());

        let dir = temp_audit_dir("preexisting_parent");
        fs::create_dir_all(&dir).unwrap();
        loosen_acl(&dir);
        let sink = dir.join("audit.jsonl");
        // Must fail closed on broad pre-existing parent dir WITHOUT rewriting parent ACL!
        assert!(AuditLog::new_strict(64, sink).is_err());
        assert!(verify_parent_dir_acl(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_startup_fails_on_unwritable_or_insecure_existing_file() {
        let dir = temp_audit_dir("startup_fail");
        fs::create_dir_all(&dir).unwrap();

        let blocker = dir.join("file_as_dir");
        fs::write(&blocker, b"x").unwrap();
        assert!(AuditLog::new_strict(64, blocker.join("audit.jsonl")).is_err());

        let existing_dir = dir.join("secure_sub");
        let existing = existing_dir.join("insecure_audit.jsonl");
        let _ = AuditLog::new_strict(64, existing.clone()).unwrap();
        loosen_acl(&existing);
        assert!(AuditLog::new_strict(64, existing).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_read_failure_never_returns_empty_history() {
        let dir = temp_audit_dir("read_fail");
        let path = dir.join("audit.jsonl");
        let _ = AuditLog::new_strict(64, path.clone()).unwrap();
        let res = AuditLog::new_strict_with_fault(64, path, AuditFaultMode::FailWalRead);
        assert!(res.is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_corrupt_and_truncated_wal_records_fail_closed() {
        let dir = temp_audit_dir("corrupt");
        let path = dir.join("audit.jsonl");
        let _ = AuditLog::new_strict(64, path.clone()).unwrap();

        // Invalid JSON line
        write_raw_wal(&path, "{not valid json\n");
        let log_bad = AuditLog::new_strict(64, path.clone()).unwrap();
        let st_bad = log_bad.sink_status();
        assert!(st_bad.degraded);
        assert!(st_bad.integrity_degraded);
        assert_eq!(st_bad.corrupt_records, 1);
        assert!(log_bad
            .begin_transaction(AuditCategory::Session, "admin", "rotate", "blocked")
            .is_err());
        drop(log_bad);

        // Truncated JSON record
        write_raw_wal(
            &path,
            "{\"id\":1,\"timestamp_ms\":100,\"category\":\"session\"",
        );
        let log_trunc = AuditLog::new_strict(64, path.clone()).unwrap();
        assert!(log_trunc.is_degraded());
        assert!(log_trunc.sink_status().integrity_degraded);
        assert!(log_trunc
            .begin_transaction(AuditCategory::Safety, "admin", "resume", "blocked")
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_blocks_mutation_on_write_sync_and_disk_full() {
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

        log.set_fault_mode(AuditFaultMode::FailDiskFull);
        assert!(log
            .begin_transaction(AuditCategory::Launch, "admin", "launch", "app")
            .is_err());
        assert!(log.is_degraded());

        log.set_fault_mode(AuditFaultMode::FailIntentSync);
        assert!(log
            .begin_transaction(AuditCategory::Safety, "admin", "set_blocklist", "[]")
            .is_err());
        assert!(log.is_degraded());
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
    fn strict_audit_commits_restarts_and_keeps_monotonic_ids() {
        let dir = temp_audit_dir("monotonic");
        let path = dir.join("audit.jsonl");

        let log1 = AuditLog::new_strict(64, path.clone()).unwrap();
        let tx1 = log1
            .begin_transaction(AuditCategory::Session, "admin", "rotate", "r1")
            .unwrap();
        let c1 = log1.finalize_transaction(tx1, true, "ok").unwrap();
        assert_eq!(c1.id, 2);
        drop(log1);

        let log2 = AuditLog::new_strict(64, path.clone()).unwrap();
        assert!(!log2.is_degraded());
        let tx2 = log2
            .begin_transaction(AuditCategory::Safety, "admin", "set_blocklist", "r2")
            .unwrap();
        assert!(tx2.tx_id.ends_with("000002"));
        let c2 = log2.finalize_transaction(tx2, true, "ok").unwrap();
        assert_eq!(c2.id, 4);
        drop(log2);

        let log3 = AuditLog::new_strict(64, path.clone()).unwrap();
        assert!(!log3.is_degraded());
        assert_eq!(log3.latest_id(), 4);
        let e5 = log3.record(AuditCategory::Auth, "admin", "ok", "after restart");
        assert_eq!(e5.id, 5);
        assert_eq!(log3.since(2, 10).len(), 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_audit_recovery_blocks_until_all_unresolved_reconciled() {
        let dir = temp_audit_dir("reconcile_multi");
        let path = dir.join("audit.jsonl");

        // Seed two unresolved INTENT records representing a crash mid-flight
        let seed_log = AuditLog::new_strict(64, path.clone()).unwrap();
        seed_log.set_fault_mode(AuditFaultMode::SimulateCrashAfterIntent);
        let t1 = seed_log
            .begin_transaction(AuditCategory::Session, "admin", "rotate", "c1")
            .unwrap();
        let id1 = t1.tx_id.clone();
        assert!(seed_log
            .finalize_transaction(t1, true, "unpersisted")
            .is_err());
        drop(seed_log);

        // Append second unresolved INTENT directly preserving NTFS ACL
        let intent2 = serde_json::json!({
            "id": 99,
            "timestamp_ms": 1700000000000u64,
            "category": "approval",
            "role": "admin",
            "outcome": "approval_grant",
            "detail": "c2",
            "tx_id": "tx-0-1700000000000-000099",
            "tx_phase": "intent",
            "persisted": true
        });
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{intent2}").unwrap();
        f.sync_data().unwrap();
        drop(f);

        // Restart: BOTH unresolved transactions MUST degrade the subsystem and block ALL sensitive ops
        let recovered = Arc::new(AuditLog::new_strict(64, path.clone()).unwrap());
        let st = recovered.sink_status();
        assert!(st.degraded);
        assert_eq!(st.unresolved_transactions.len(), 2);

        // Concurrent sensitive transactions during recovery MUST execute zero mutations
        let mutations = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for i in 0..4 {
            let l = recovered.clone();
            let m = mutations.clone();
            handles.push(std::thread::spawn(move || {
                if l.begin_transaction(
                    AuditCategory::Destructive,
                    "admin",
                    "act",
                    &format!("w={i}"),
                )
                .is_ok()
                {
                    m.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(mutations.load(Ordering::SeqCst), 0);

        // Reconcile first -> STILL degraded because second remains unresolved!
        recovered
            .reconcile_transaction(&id1, "admin", "confirmed_aborted", "verified rolled back")
            .unwrap();
        assert!(recovered.is_degraded());
        assert!(recovered
            .begin_transaction(AuditCategory::Safety, "admin", "resume", "still blocked")
            .is_err());

        // Reconcile second -> NOW healthy and sensitive transactions resume!
        recovered
            .reconcile_transaction(
                "tx-0-1700000000000-000099",
                "admin",
                "unknown_acknowledged",
                "operator reviewed",
            )
            .unwrap();
        assert!(!recovered.is_degraded());
        let tx_ok = recovered
            .begin_transaction(AuditCategory::Safety, "admin", "resume", "now allowed")
            .unwrap();
        assert!(recovered.finalize_transaction(tx_ok, true, "done").is_ok());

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
    fn strict_audit_hash_chain_and_ed25519_verification_detects_tampering() {
        let dir = temp_audit_dir("chain_verify");
        let path = dir.join("audit.jsonl");
        let kp = Ed25519Keypair::generate();
        let pub_hex = kp.public_key_hex();

        let log = AuditLog::new_strict_with_key(64, path.clone(), Some(kp)).unwrap();
        assert_eq!(log.signing_pubkey_hex().as_deref(), Some(pub_hex.as_str()));

        let tx1 = log
            .begin_transaction(AuditCategory::Session, "admin", "rotate", "step1")
            .unwrap();
        log.finalize_transaction(tx1, true, "rotated").unwrap();
        log.record(AuditCategory::Safety, "hardware", "heartbeat", "ok");

        let count = AuditLog::verify_wal_chain(&path, Some(&pub_hex)).unwrap();
        assert_eq!(count, 3);

        // Wrong public key must fail.
        let wrong_pub = Ed25519Keypair::generate().public_key_hex();
        assert!(AuditLog::verify_wal_chain(&path, Some(&wrong_pub)).is_err());

        // 1-byte tamper in middle record must fail hash chain verification.
        let raw = fs::read_to_string(&path).unwrap();
        let tampered = raw.replace("rotated", "rotatxd");
        write_raw_wal(&path, &tampered);
        assert!(AuditLog::verify_wal_chain(&path, Some(&pub_hex)).is_err());
        assert!(AuditLog::verify_wal_chain(&path, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
