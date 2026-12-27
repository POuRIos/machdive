//! Secure session file handling for MachDive v3.2.0.
//!
//! Security invariants:
//! - `admin_token` is NEVER written to `~/.machdive/session.json`.
//! - Only `observer`, `operator`, and `refresh_token` are persisted with verified owner-only ACLs.
//! - ACL application and verification are strictly fail-closed: any failure aborts persistence.

pub use machdive_core::security::{restrict_owner_only, verify_owner_only_acl};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct SessionTokens {
    pub observer: String,
    pub operator: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SessionInfo {
    pub pid: u32,
    #[serde(default)]
    pub daemon_pid: u32,
    #[serde(default)]
    pub daemon_start_time: u64,
    #[serde(default)]
    pub daemon_exe: String,
    pub port: u16,
    #[serde(default)]
    pub session_id: String,
    /// Kept for backward compatibility (maps to the operator token; NEVER admin).
    pub token: String,
    #[serde(default)]
    pub tokens: SessionTokens,
    /// Non-admin renewal token used to recover observer/operator tokens after idle TTL expiry.
    #[serde(default)]
    pub refresh_token: String,
    pub started_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub max_session_expires_at: String,
    #[serde(default)]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub privacy_mode: String,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipc_path: Option<String>,
}

pub fn machdive_home_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".machdive")
}

/// Returns the OS creation time for `pid` (Windows FILETIME 100ns ticks; Linux /proc/<pid>/stat starttime).
pub fn query_process_start_time(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, FILETIME};
        use windows::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: Valid Win32 API calls with initialized stack FILETIME structs; handle closed unconditionally.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            let res = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
            let _ = CloseHandle(handle);
            res.ok()?;
            let ticks = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
            if ticks == 0 {
                None
            } else {
                Some(ticks)
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let txt = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_comm = txt.rsplit_once(')')?.1;
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        // Field 22 in /proc/<pid>/stat is index 19 after splitting past comm + ')'.
        let start = fields.get(19)?.parse::<u64>().ok()?;
        if start == 0 {
            None
        } else {
            Some(start)
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// Returns the current daemon process start time for PID-reuse defense (H1).
pub fn current_process_start_time() -> u64 {
    query_process_start_time(std::process::id()).unwrap_or(0)
}

/// Returns the canonical absolute path of the current daemon executable for IPC server identity checks.
pub fn current_daemon_exe() -> String {
    std::env::current_exe()
        .ok()
        .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

pub fn session_file_path() -> PathBuf {
    machdive_home_dir().join("session.json")
}

pub fn managed_clips_dir() -> PathBuf {
    machdive_home_dir().join("clips")
}

pub fn read_session_file_from(path: &Path) -> Option<SessionInfo> {
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&txt).ok()
}

pub fn read_session_file() -> Option<SessionInfo> {
    read_session_file_from(&session_file_path())
}

/// Deterministic fault injection modes for atomic session persistence tests (F-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionFaultMode {
    #[default]
    None,
    FailCreateTmp,
    FailAcl,
    FailWrite,
    FailSync,
    FailRename,
    FailDiskFull,
    FailPostRenameAcl,
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

pub fn new_random_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Reads the out-of-band admin token from `MACHDIVE_ADMIN_TOKEN` if >= 32 chars;
/// otherwise generates a fresh 256-bit in-memory-only token.
pub fn resolve_admin_token() -> Zeroizing<String> {
    if let Ok(env_tok) = std::env::var("MACHDIVE_ADMIN_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if trimmed.len() >= 32 {
            return Zeroizing::new(trimmed);
        }
    }
    Zeroizing::new(new_random_token())
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats a Unix timestamp (seconds since 1970-01-01T00:00:00Z) as RFC-3339 UTC.
/// Uses Howard Hinnant's civil-from-days Gregorian conversion algorithm.
pub fn format_utc_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: Both UTF-16 path buffers are NUL-terminated and live for the duration of MoveFileExW.
        unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
            .map_err(|e| format!("MoveFileExW atomic replace failed: {e}"))
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst).map_err(|e| format!("atomic rename failed: {e}"))
    }
}

/// Atomically writes a session JSON file with strictly fail-closed owner-only ACL enforcement
/// and optional deterministic fault injection for failure-atomicity verification.
pub fn write_session_file_secure_to_with_fault(
    s_path: &Path,
    session: &SessionInfo,
    fault: SessionFaultMode,
) -> Result<PathBuf, String> {
    let dir = s_path
        .parent()
        .ok_or_else(|| "Invalid session file path".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create session dir failed: {e}"))?;
    restrict_owner_only(dir, true)?;

    if fault == SessionFaultMode::FailCreateTmp {
        return Err("Injected session temp file creation failure".to_string());
    }

    let tmp_path = dir.join(format!(
        "session.json.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    // Create empty temp file and apply + verify owner-only ACL BEFORE writing any secret bytes.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("create session tmp failed: {e}"))?;

    let prep_res = if fault == SessionFaultMode::FailAcl {
        Err("Injected ACL enforcement failure on session tmp".to_string())
    } else {
        restrict_owner_only(&tmp_path, false).and_then(|()| verify_owner_only_acl(&tmp_path))
    };
    if let Err(e) = prep_res {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("session tmp ACL enforcement failed: {e}"));
    }

    let body = Zeroizing::new(serde_json::to_string_pretty(session).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        e.to_string()
    })?);
    let write_res = if fault == SessionFaultMode::FailDiskFull {
        Err(std::io::Error::other("Injected ENOSPC disk full"))
    } else if fault == SessionFaultMode::FailWrite {
        Err(std::io::Error::other("Injected partial write failure"))
    } else {
        file.write_all(body.as_bytes()).and_then(|()| {
            if fault == SessionFaultMode::FailSync {
                Err(std::io::Error::other("Injected sync_all failure"))
            } else {
                file.sync_all()
            }
        })
    };
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write session tmp failed: {e}"));
    }

    if fault == SessionFaultMode::FailRename {
        let _ = std::fs::remove_file(&tmp_path);
        return Err("Injected atomic rename failure".to_string());
    }
    if let Err(e) = atomic_replace_file(&tmp_path, s_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    sync_parent_dir(dir);

    if fault == SessionFaultMode::FailPostRenameAcl {
        return Err("Injected post-rename ACL verification failure".to_string());
    }
    restrict_owner_only(s_path, false)?;
    verify_owner_only_acl(s_path)?;
    Ok(s_path.to_path_buf())
}

/// Atomically writes a session JSON file with strictly fail-closed owner-only ACL enforcement.
pub fn write_session_file_secure_to(
    s_path: &Path,
    session: &SessionInfo,
) -> Result<PathBuf, String> {
    write_session_file_secure_to_with_fault(s_path, session, SessionFaultMode::None)
}

/// Atomically writes `~/.machdive/session.json` with verified owner-only permissions (never includes admin).
pub fn write_session_file_secure(session: &SessionInfo) -> Result<PathBuf, String> {
    write_session_file_secure_to(&session_file_path(), session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_rfc3339_accurately() {
        assert_eq!(format_utc_rfc3339(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            format_utc_rfc3339(1_700_000_000),
            "2023-11-14T22:13:20+00:00"
        );
        assert_eq!(
            format_utc_rfc3339(1_709_164_800),
            "2024-02-29T00:00:00+00:00"
        );
    }

    #[test]
    fn session_file_enforces_and_verifies_owner_only_acl() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_acl_test_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("session.json");
        let sess = SessionInfo {
            pid: std::process::id(),
            daemon_pid: std::process::id(),
            daemon_start_time: current_process_start_time(),
            daemon_exe: current_daemon_exe(),
            port: 17499,
            session_id: "sid".into(),
            token: "op".into(),
            tokens: SessionTokens {
                observer: "obs".into(),
                operator: "op".into(),
            },
            refresh_token: "ref".into(),
            started_at: "2026-01-01T00:00:00+00:00".into(),
            expires_at: "2026-01-01T01:00:00+00:00".into(),
            max_session_expires_at: "2026-01-02T00:00:00+00:00".into(),
            ttl_seconds: 3600,
            privacy_mode: "blocklist".into(),
            backend: "test".into(),
            ipc_path: None,
        };

        let written = write_session_file_secure_to(&path, &sess).unwrap();
        assert_eq!(written, path);
        assert!(verify_owner_only_acl(&path).is_ok());

        // Overly broad ACL MUST be rejected by verify_owner_only_acl.
        #[cfg(windows)]
        {
            machdive_core::security::test_grant_broad_read_acl(&path).unwrap();
            assert!(verify_owner_only_acl(&path).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(verify_owner_only_acl(&path).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_write_faults_preserve_previous_valid_file_with_no_tmp_leak() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_sess_fault_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("session.json");
        let original = SessionInfo {
            pid: std::process::id(),
            daemon_pid: std::process::id(),
            daemon_start_time: current_process_start_time(),
            daemon_exe: current_daemon_exe(),
            port: 17499,
            session_id: "sid".into(),
            token: "op_orig".into(),
            tokens: SessionTokens {
                observer: "obs_orig".into(),
                operator: "op_orig".into(),
            },
            refresh_token: "ref_orig".into(),
            started_at: "2026-01-01T00:00:00+00:00".into(),
            expires_at: "2026-01-01T01:00:00+00:00".into(),
            max_session_expires_at: "2026-01-02T00:00:00+00:00".into(),
            ttl_seconds: 3600,
            privacy_mode: "blocklist".into(),
            backend: "test".into(),
            ipc_path: None,
        };
        write_session_file_secure_to(&path, &original).unwrap();

        let mut replacement = original.clone();
        replacement.token = "op_new".into();
        replacement.tokens.operator = "op_new".into();
        replacement.refresh_token = "ref_new".into();

        // Pre-rename faults MUST leave original session.json untouched and remove any .tmp files.
        for fault in [
            SessionFaultMode::FailCreateTmp,
            SessionFaultMode::FailAcl,
            SessionFaultMode::FailWrite,
            SessionFaultMode::FailSync,
            SessionFaultMode::FailRename,
            SessionFaultMode::FailDiskFull,
        ] {
            assert!(
                write_session_file_secure_to_with_fault(&path, &replacement, fault).is_err(),
                "expected failure for {fault:?}"
            );
            let loaded = read_session_file_from(&path).expect("original session must stay valid");
            assert_eq!(loaded.token, "op_orig", "fault {fault:?} mutated token");
            assert_eq!(
                loaded.refresh_token, "ref_orig",
                "fault {fault:?} mutated refresh_token"
            );
            let leftovers: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
                .collect();
            assert!(
                leftovers.is_empty(),
                "leftover temp file after {fault:?}: {leftovers:?}"
            );
        }

        // Post-rename ACL fault returns Err (caller triggers rollback).
        assert!(write_session_file_secure_to_with_fault(
            &path,
            &replacement,
            SessionFaultMode::FailPostRenameAcl
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
