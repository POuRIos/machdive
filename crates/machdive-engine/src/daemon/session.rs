//! Secure session file handling for MachDive v3.0.0.
//!
//! Security invariant: `admin_token` is NEVER written to `~/.machdive/session.json`.
//! Only `observer`, `operator`, and `refresh_token` are persisted with owner-only ACLs.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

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

/// Restricts directory/file ACLs strictly to the current user (owner-only).
pub fn restrict_owner_only(path: &Path, is_dir: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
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
        let sid = line
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| s.starts_with("S-1-"))
            .ok_or_else(|| "Could not parse current user SID".to_string())?;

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

/// Atomically writes `~/.machdive/session.json` with owner-only permissions (never includes admin).
pub fn write_session_file_secure(session: &SessionInfo) -> Result<PathBuf, String> {
    let s_path = session_file_path();
    let dir = s_path
        .parent()
        .ok_or_else(|| "Invalid session file path".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("create ~/.machdive failed: {e}"))?;
    let _ = restrict_owner_only(dir, true);

    let tmp_path = dir.join(format!("session.json.tmp.{}", std::process::id()));
    let mut body = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
    let write_res = std::fs::write(&tmp_path, body.as_bytes());
    body.zeroize();
    write_res.map_err(|e| format!("write session tmp failed: {e}"))?;

    if let Err(e) = restrict_owner_only(&tmp_path, false) {
        eprintln!("[machdive] warning: failed to tighten session.json ACL: {e}");
    }

    if let Err(err) = std::fs::rename(&tmp_path, &s_path) {
        let _ = std::fs::remove_file(&s_path);
        std::fs::rename(&tmp_path, &s_path)
            .map_err(|e| format!("atomic replace session.json failed ({err}; {e})"))?;
    }
    let _ = restrict_owner_only(&s_path, false);
    Ok(s_path)
}
