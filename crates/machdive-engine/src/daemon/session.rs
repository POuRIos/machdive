//! Secure session file handling for MachDive v3.1.1.
//!
//! Security invariants:
//! - `admin_token` is NEVER written to `~/.machdive/session.json`.
//! - Only `observer`, `operator`, and `refresh_token` are persisted with verified owner-only ACLs.
//! - ACL application and verification are strictly fail-closed: any failure aborts persistence.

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

#[derive(Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub pid: u32,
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
}

pub fn machdive_home_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".machdive")
}

pub fn session_file_path() -> PathBuf {
    machdive_home_dir().join("session.json")
}

pub fn managed_clips_dir() -> PathBuf {
    machdive_home_dir().join("clips")
}

pub fn read_session_file() -> Option<SessionInfo> {
    let txt = std::fs::read_to_string(session_file_path()).ok()?;
    serde_json::from_str(&txt).ok()
}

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

#[cfg(windows)]
fn current_windows_identity() -> Result<(String, String), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let who = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("whoami failed: {e}"))?;
    if !who.status.success() {
        return Err("whoami returned non-zero status".to_string());
    }
    let line = String::from_utf8_lossy(&who.stdout);
    let mut parts = line.trim().splitn(2, ',');
    let account = parts
        .next()
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Could not parse current user account name".to_string())?;
    let sid = parts
        .next()
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| s.starts_with("S-1-"))
        .ok_or_else(|| "Could not parse current user SID".to_string())?;
    Ok((account, sid))
}

/// Restricts directory/file ACLs strictly to the current user (owner-only).
pub fn restrict_owner_only(path: &Path, is_dir: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let (_account, sid) = current_windows_identity()?;
        let grant = if is_dir {
            format!("*{sid}:(OI)(CI)(F)")
        } else {
            format!("*{sid}:(F)")
        };
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("icacls failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "icacls failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod failed: {e}"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, is_dir);
        Ok(())
    }
}

/// Verifies that `path` has owner-only permissions with no inherited or non-owner ACEs.
pub fn verify_owner_only_acl(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let (account, sid) = current_windows_identity()?;
        let account_lc = account.to_ascii_lowercase();
        let short_name_lc = account
            .rsplit('\\')
            .next()
            .unwrap_or(&account)
            .to_ascii_lowercase();
        let sid_lc = sid.to_ascii_lowercase();

        let out = std::process::Command::new("icacls")
            .arg(path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("icacls verify failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "icacls verify failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let path_prefix = path.to_string_lossy().to_ascii_lowercase();
        let mut saw_owner_ace = false;

        for raw_line in stdout.lines() {
            let mut trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lc = trimmed.to_ascii_lowercase();
            if lc.starts_with("successfully processed") {
                continue;
            }
            if lc.starts_with(&path_prefix) {
                trimmed = trimmed[path_prefix.len()..].trim();
            }
            if trimmed.is_empty() || !trimmed.contains(':') {
                continue;
            }
            if trimmed.contains("(I)") {
                return Err(format!(
                    "Unexpected inherited ACE on {}: {trimmed}",
                    path.display()
                ));
            }
            let principal = trimmed
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('*')
                .to_ascii_lowercase();

            if matches!(
                principal.as_str(),
                "everyone"
                    | "builtin\\users"
                    | "users"
                    | "nt authority\\authenticated users"
                    | "authenticated users"
                    | "s-1-1-0"
                    | "s-1-5-32-545"
                    | "s-1-5-11"
            ) {
                return Err(format!(
                    "Forbidden broad ACL principal '{principal}' on {}",
                    path.display()
                ));
            }

            if principal == account_lc
                || principal == sid_lc
                || principal.ends_with(&format!("\\{short_name_lc}"))
            {
                saw_owner_ace = true;
            } else {
                return Err(format!(
                    "Unexpected non-owner ACL principal '{principal}' on {}",
                    path.display()
                ));
            }
        }

        if !saw_owner_ace {
            return Err(format!("No owner ACE verified on {}", path.display()));
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("stat failed for {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "Session file {} has overly permissive mode {mode:o}",
                path.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        Ok(())
    }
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

/// Atomically writes a session JSON file with strictly fail-closed owner-only ACL enforcement.
pub fn write_session_file_secure_to(
    s_path: &Path,
    session: &SessionInfo,
) -> Result<PathBuf, String> {
    let dir = s_path
        .parent()
        .ok_or_else(|| "Invalid session file path".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create session dir failed: {e}"))?;
    restrict_owner_only(dir, true)?;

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

    let prep_res =
        restrict_owner_only(&tmp_path, false).and_then(|()| verify_owner_only_acl(&tmp_path));
    if let Err(e) = prep_res {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("session tmp ACL enforcement failed: {e}"));
    }

    let body = Zeroizing::new(serde_json::to_string_pretty(session).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        e.to_string()
    })?);
    let write_res = file
        .write_all(body.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("write session tmp failed: {e}"));
    }

    if let Err(e) = atomic_replace_file(&tmp_path, s_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    restrict_owner_only(s_path, false)?;
    verify_owner_only_acl(s_path)?;
    Ok(s_path.to_path_buf())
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
        };

        let written = write_session_file_secure_to(&path, &sess).unwrap();
        assert_eq!(written, path);
        assert!(verify_owner_only_acl(&path).is_ok());

        // Overly broad ACL MUST be rejected by verify_owner_only_acl.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let _ = std::process::Command::new("icacls")
                .arg(&path)
                .args(["/grant", "*S-1-5-32-545:(R)"])
                .creation_flags(0x0800_0000)
                .output();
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
}
