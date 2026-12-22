use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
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
}

/// Structured audit entry (never contains bearer tokens, approval tokens, or typed text).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub category: AuditCategory,
    pub role: String,
    pub outcome: String,
    pub detail: String,
}

/// Health status of the optional persistent JSONL audit file sink.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSinkStatus {
    pub configured: bool,
    pub degraded: bool,
    pub write_errors: u64,
    pub last_error: Option<String>,
}

struct AuditInner {
    next_id: u64,
    capacity: usize,
    entries: VecDeque<AuditEntry>,
    file_path: Option<PathBuf>,
    sink_configured: bool,
    write_errors: u64,
    last_error: Option<String>,
}

/// Bounded in-memory audit ring with optional owner-only JSONL file sink.
pub struct AuditLog {
    inner: RwLock<AuditInner>,
}

impl AuditLog {
    pub fn new(capacity: usize, file_path: Option<PathBuf>) -> Self {
        let sink_configured = file_path.is_some();
        let mut init_err: Option<String> = None;
        if let Some(ref p) = file_path {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        init_err = Some(format!("audit dir create failed: {e}"));
                    }
                }
            }
            if init_err.is_none() {
                match OpenOptions::new().create(true).append(true).open(p) {
                    Ok(file) => {
                        drop(file);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            if let Err(e) =
                                fs::set_permissions(p, fs::Permissions::from_mode(0o600))
                            {
                                init_err = Some(format!("audit chmod 0600 failed: {e}"));
                            }
                        }
                    }
                    Err(e) => {
                        init_err = Some(format!("audit sink open failed: {e}"));
                    }
                }
            }
        }
        let write_errors = if let Some(ref msg) = init_err {
            eprintln!("[machdive] warning: persistent audit sink degraded: {msg}");
            1
        } else {
            0
        };
        Self {
            inner: RwLock::new(AuditInner {
                next_id: 1,
                capacity: capacity.clamp(64, 4096),
                entries: VecDeque::with_capacity(capacity.min(512)),
                file_path,
                sink_configured,
                write_errors,
                last_error: init_err,
            }),
        }
    }

    pub fn record(
        &self,
        category: AuditCategory,
        role: impl Into<String>,
        outcome: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditEntry {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let sanitized_detail: String = detail
            .into()
            .chars()
            .filter(|c| *c != '\r' && *c != '\n')
            .take(512)
            .collect();

        let (entry, sink_path) = {
            let mut inner = self.inner.write();
            let id = inner.next_id;
            inner.next_id += 1;
            let entry = AuditEntry {
                id,
                timestamp_ms,
                category,
                role: role.into(),
                outcome: outcome.into(),
                detail: sanitized_detail,
            };
            while inner.entries.len() >= inner.capacity {
                inner.entries.pop_front();
            }
            inner.entries.push_back(entry.clone());
            (entry, inner.file_path.clone())
        };

        if let Some(path) = sink_path {
            let write_res = serde_json::to_string(&entry)
                .map_err(|e| format!("audit serialize failed: {e}"))
                .and_then(|line| {
                    let mut f = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .map_err(|e| format!("audit sink open failed: {e}"))?;
                    writeln!(f, "{line}").map_err(|e| format!("audit sink write failed: {e}"))
                });
            if let Err(err) = write_res {
                let mut inner = self.inner.write();
                let first_error = inner.write_errors == 0;
                inner.write_errors = inner.write_errors.saturating_add(1);
                inner.last_error = Some(err.clone());
                if first_error {
                    eprintln!("[machdive] warning: persistent audit sink degraded: {err}");
                }
            }
        }

        entry
    }

    pub fn sink_status(&self) -> AuditSinkStatus {
        let inner = self.inner.read();
        AuditSinkStatus {
            configured: inner.sink_configured,
            degraded: inner.write_errors > 0,
            write_errors: inner.write_errors,
            last_error: inner.last_error.clone(),
        }
    }

    pub fn is_degraded(&self) -> bool {
        self.inner.read().write_errors > 0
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

    #[test]
    fn audit_log_records_bounds_and_sanitizes() {
        let log = AuditLog::new(64, None);
        let e1 = log.record(AuditCategory::Auth, "observer", "ok", "line1\nline2");
        assert_eq!(e1.id, 1);
        assert!(!e1.detail.contains('\n'));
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
        let blocker =
            std::env::temp_dir().join(format!("machdive_audit_blocker_{}", std::process::id()));
        std::fs::write(&blocker, b"not a dir").unwrap();
        let bad_sink = blocker.join("audit.jsonl");

        let log = AuditLog::new(64, Some(bad_sink));
        let st1 = log.sink_status();
        assert!(st1.configured);
        assert!(st1.degraded);
        assert!(st1.write_errors >= 1);
        assert!(st1.last_error.is_some());

        log.record(
            AuditCategory::Safety,
            "system",
            "test",
            "in-memory survives",
        );
        let st2 = log.sink_status();
        assert!(st2.write_errors > st1.write_errors);
        assert_eq!(log.len(), 1);

        let _ = std::fs::remove_file(&blocker);
    }
}
