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

struct AuditInner {
    next_id: u64,
    capacity: usize,
    entries: VecDeque<AuditEntry>,
    file_path: Option<PathBuf>,
}

/// Bounded in-memory audit ring with optional owner-only JSONL file sink.
pub struct AuditLog {
    inner: RwLock<AuditInner>,
}

impl AuditLog {
    pub fn new(capacity: usize, file_path: Option<PathBuf>) -> Self {
        if let Some(ref p) = file_path {
            if let Some(parent) = p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(file) = OpenOptions::new().create(true).append(true).open(p) {
                drop(file);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
                }
            }
        }
        Self {
            inner: RwLock::new(AuditInner {
                next_id: 1,
                capacity: capacity.clamp(64, 4096),
                entries: VecDeque::with_capacity(capacity.min(512)),
                file_path,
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
            if let Ok(line) = serde_json::to_string(&entry) {
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(f, "{line}");
                }
            }
        }

        entry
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
    }
}
