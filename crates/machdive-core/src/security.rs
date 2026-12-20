use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Constant-time byte-slice comparison to avoid timing side channels on token checks.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = (a.len() ^ b.len()) as u8;
    // Also fold higher length bits so lengths differing by multiples of 256 cannot alias.
    if a.len() != b.len() {
        diff |= 1;
    }
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ba ^ bb;
    }
    black_box(diff) == 0
}

/// Securely zeroes memory so sensitive frame pixels or tokens do not linger in RAM.
pub fn zeroize_bytes(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    for i in 0..buf.len() {
        unsafe {
            std::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Securely zeroes a UTF-8 `String`'s backing buffer.
pub fn zeroize_string(s: &mut String) {
    // SAFETY: all-zero bytes are valid UTF-8.
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

/// Least-privilege access roles enforced on HTTP, WebSocket, and MCP endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Observer = 1,
    Operator = 2,
    Admin = 3,
}

impl Role {
    pub fn satisfies(self, required: Role) -> bool {
        (self as u8) >= (required as u8)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Observer => "observer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "observer" => Some(Role::Observer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    Unauthorized,
    Forbidden,
}

struct WsTicket {
    role: Role,
    expires_at: Instant,
}

struct TokenState {
    session_id: String,
    observer_token: String,
    operator_token: String,
    admin_token: String,
    issued_at_unix: u64,
    expires_at: Instant,
    ttl_secs: u64,
    revoked: bool,
    ws_tickets: HashMap<String, WsTicket>,
}

/// Thread-safe session token store with RBAC roles, TTL, rotation, revocation,
/// and single-use short-lived WebSocket/MJPEG stream tickets.
pub struct SessionTokenStore {
    inner: RwLock<TokenState>,
}

impl SessionTokenStore {
    pub fn new(
        session_id: String,
        observer_token: String,
        operator_token: String,
        admin_token: String,
        ttl_secs: u64,
    ) -> Self {
        let ttl = ttl_secs.max(30);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            inner: RwLock::new(TokenState {
                session_id,
                observer_token,
                operator_token,
                admin_token,
                issued_at_unix: now_unix,
                expires_at: Instant::now() + Duration::from_secs(ttl),
                ttl_secs: ttl,
                revoked: false,
                ws_tickets: HashMap::new(),
            }),
        }
    }

    pub fn session_id(&self) -> String {
        self.inner.read().session_id.clone()
    }

    pub fn expires_in_secs(&self) -> u64 {
        let st = self.inner.read();
        if st.revoked {
            return 0;
        }
        st.expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    }

    pub fn issued_at_unix(&self) -> u64 {
        self.inner.read().issued_at_unix
    }

    pub fn ttl_secs(&self) -> u64 {
        self.inner.read().ttl_secs
    }

    pub fn is_revoked(&self) -> bool {
        self.inner.read().revoked
    }

    /// Authenticates an `Authorization: Bearer <token>` header against scoped role tokens
    /// using constant-time comparison. Never accepts query-string tokens.
    pub fn authenticate_bearer(
        &self,
        auth_header: Option<&str>,
        required: Role,
    ) -> Result<Role, AuthError> {
        let Some(raw) = auth_header else {
            return Err(AuthError::Unauthorized);
        };
        let Some(tok) = raw.strip_prefix("Bearer ") else {
            return Err(AuthError::Unauthorized);
        };
        if tok.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let st = self.inner.read();
        if st.revoked || Instant::now() >= st.expires_at {
            return Err(AuthError::Unauthorized);
        }
        let tok_bytes = tok.as_bytes();
        // Check all three tokens unconditionally so timing does not leak which role matched.
        let is_admin = ct_eq(tok_bytes, st.admin_token.as_bytes());
        let is_operator = ct_eq(tok_bytes, st.operator_token.as_bytes());
        let is_observer = ct_eq(tok_bytes, st.observer_token.as_bytes());

        let matched = if is_admin {
            Role::Admin
        } else if is_operator {
            Role::Operator
        } else if is_observer {
            Role::Observer
        } else {
            return Err(AuthError::Unauthorized);
        };

        if matched.satisfies(required) {
            Ok(matched)
        } else {
            Err(AuthError::Forbidden)
        }
    }

    /// Issues a single-use short-lived ticket for WebSocket / MJPEG streaming (30 s TTL, max 64 live).
    pub fn issue_ws_ticket(&self, ticket: String, role: Role, ttl_secs: u64) -> Result<(), String> {
        let mut st = self.inner.write();
        if st.revoked || Instant::now() >= st.expires_at {
            return Err("Session expired or revoked".to_string());
        }
        let now = Instant::now();
        st.ws_tickets.retain(|_, v| v.expires_at > now);
        if st.ws_tickets.len() >= 64 {
            // Drop earliest-expiring ticket to keep memory strictly bounded.
            if let Some(oldest_key) = st
                .ws_tickets
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                st.ws_tickets.remove(&oldest_key);
            }
        }
        st.ws_tickets.insert(
            ticket,
            WsTicket {
                role,
                expires_at: now + Duration::from_secs(ttl_secs.clamp(5, 60)),
            },
        );
        Ok(())
    }

    /// Consumes a single-use WS/MJPEG ticket immediately so replay attempts fail.
    pub fn consume_ws_ticket(&self, ticket: &str, required: Role) -> Result<Role, AuthError> {
        let mut st = self.inner.write();
        if st.revoked || Instant::now() >= st.expires_at {
            return Err(AuthError::Unauthorized);
        }
        let now = Instant::now();
        st.ws_tickets.retain(|_, v| v.expires_at > now);

        // Constant-time lookup across live tickets.
        let mut found_key: Option<String> = None;
        for k in st.ws_tickets.keys() {
            if ct_eq(ticket.as_bytes(), k.as_bytes()) {
                found_key = Some(k.clone());
            }
        }
        let Some(key) = found_key else {
            return Err(AuthError::Unauthorized);
        };
        let entry = st.ws_tickets.remove(&key).ok_or(AuthError::Unauthorized)?;
        if now >= entry.expires_at {
            return Err(AuthError::Unauthorized);
        }
        if entry.role.satisfies(required) {
            Ok(entry.role)
        } else {
            Err(AuthError::Forbidden)
        }
    }

    /// Rotates all role tokens, zeroes old token buffers, clears live WS tickets, and resets TTL.
    pub fn rotate(&self, new_tokens: [(Role, String); 3], ttl_secs: u64) {
        let mut st = self.inner.write();
        zeroize_string(&mut st.observer_token);
        zeroize_string(&mut st.operator_token);
        zeroize_string(&mut st.admin_token);
        for (role, val) in new_tokens {
            match role {
                Role::Observer => st.observer_token = val,
                Role::Operator => st.operator_token = val,
                Role::Admin => st.admin_token = val,
            }
        }
        let ttl = ttl_secs.max(30);
        st.ttl_secs = ttl;
        st.issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        st.expires_at = Instant::now() + Duration::from_secs(ttl);
        st.revoked = false;
        st.ws_tickets.clear();
    }

    /// Immediately revokes all tokens and live WS tickets for this session.
    pub fn revoke_all(&self) {
        let mut st = self.inner.write();
        st.revoked = true;
        st.ws_tickets.clear();
        zeroize_string(&mut st.observer_token);
        zeroize_string(&mut st.operator_token);
        zeroize_string(&mut st.admin_token);
    }

    pub fn token_for(&self, role: Role) -> Option<String> {
        let st = self.inner.read();
        if st.revoked {
            return None;
        }
        Some(match role {
            Role::Observer => st.observer_token.clone(),
            Role::Operator => st.operator_token.clone(),
            Role::Admin => st.admin_token.clone(),
        })
    }
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-endpoint token bucket rate limiter.
pub struct TokenBucketLimiter {
    buckets: RwLock<HashMap<String, Bucket>>,
}

impl TokenBucketLimiter {
    pub fn new() -> Self {
        Self {
            buckets: RwLock::new(HashMap::new()),
        }
    }

    /// Checks and consumes 1 token for `key`. Returns `Err(retry_after_secs)` when limited.
    pub fn check(&self, key: &str, rate_per_sec: f64, burst: f64) -> Result<(), f64> {
        let rate = rate_per_sec.max(0.1);
        let cap = burst.max(1.0);
        let now = Instant::now();
        let mut map = self.buckets.write();
        let bucket = map.entry(key.to_string()).or_insert_with(|| Bucket {
            tokens: cap,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(cap);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - bucket.tokens;
            Err((needed / rate).max(0.05))
        }
    }
}

impl Default for TokenBucketLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates HTTP `Host` header against loopback-only addresses to prevent DNS rebinding.
pub fn validate_host_header(host: Option<&str>, port: u16) -> bool {
    let Some(raw) = host else {
        // Missing Host header rejected for HTTP/1.1 security hygiene.
        return false;
    };
    let h = raw.trim().to_ascii_lowercase();
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    allowed.iter().any(|a| a == &h)
}

/// Validates HTTP `Origin` header to block cross-site requests and cross-site WebSocket hijacking.
pub fn validate_origin_header(origin: Option<&str>, port: u16) -> bool {
    let Some(raw) = origin else {
        // Non-browser CLI/SDK/MCP clients omit Origin.
        return true;
    };
    let o = raw.trim().to_ascii_lowercase();
    let allowed = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
    ];
    allowed.iter().any(|a| a == &o)
}

/// Validates and resolves an MP4 output path to prevent arbitrary file writes and path traversal.
pub fn validate_clip_path(
    requested: Option<&str>,
    managed_dir: &Path,
    extra_allowed_root: Option<&Path>,
    allow_arbitrary: bool,
) -> Result<PathBuf, String> {
    let Some(raw) = requested else {
        let name = format!(
            "machdive_clip_{}.mp4",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        return Ok(managed_dir.join(name));
    };

    if raw.is_empty() {
        return Err("Clip out_path cannot be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("Clip out_path contains NUL byte".to_string());
    }

    let path = PathBuf::from(raw);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("Clip out_path must not contain parent directory traversal ('..')".to_string());
        }
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext != "mp4" {
        return Err("Clip out_path must have a '.mp4' extension".to_string());
    }

    let resolved = if path.is_absolute() {
        path
    } else {
        managed_dir.join(path)
    };

    if allow_arbitrary {
        return Ok(resolved);
    }

    let check_under = |root: &Path, target: &Path| -> bool {
        let root_norm = normalize_lexical(root);
        let target_norm = normalize_lexical(target);
        target_norm.starts_with(&root_norm)
    };

    if check_under(managed_dir, &resolved) {
        return Ok(resolved);
    }
    if let Some(extra) = extra_allowed_root {
        if check_under(extra, &resolved) {
            return Ok(resolved);
        }
    }

    Err(format!(
        "Clip out_path must stay inside '{}' or temp dir (unless --allow-arbitrary-clip-paths is enabled)",
        managed_dir.display()
    ))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        if cfg!(windows) {
            let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
            out.push(s);
        } else {
            out.push(c.as_os_str());
        }
    }
    out
}

const DEFAULT_BLOCKED_SHELLS: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "zsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
];

/// Fail-closed application launch policy with explicit allowlist normalization.
pub struct LaunchPolicy {
    allowlist: RwLock<HashSet<String>>,
}

impl LaunchPolicy {
    pub fn new(allowlist: Vec<String>) -> Self {
        let set = allowlist
            .into_iter()
            .map(|s| normalize_exe_basename(&s))
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            allowlist: RwLock::new(set),
        }
    }

    pub fn allowlist(&self) -> Vec<String> {
        let mut items: Vec<String> = self.allowlist.read().iter().cloned().collect();
        items.sort();
        items
    }

    pub fn check_launch(
        &self,
        command: &str,
        role: Role,
        allow_destructive: bool,
    ) -> Result<(), String> {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return Err("Launch command cannot be empty".to_string());
        }
        if trimmed.contains('\0') {
            return Err("Launch command contains NUL byte".to_string());
        }
        let base = normalize_exe_basename(trimmed);
        let allowlist = self.allowlist.read();
        let is_allowlisted = allowlist.contains(&base);
        let is_shell = DEFAULT_BLOCKED_SHELLS.contains(&base.as_str());

        if !is_allowlisted {
            if is_shell {
                return Err(format!(
                    "Blocked shell/interpreter launch '{trimmed}': not present in --launch-allowlist"
                ));
            }
            if !role.satisfies(Role::Admin) {
                return Err(format!(
                    "Blocked launch '{trimmed}': operator role may only launch allowlisted apps (configure --launch-allowlist)"
                ));
            }
            if !allow_destructive {
                return Err(format!(
                    "Blocked non-allowlisted launch '{trimmed}': set allow_destructive=true to override as admin"
                ));
            }
            return Ok(());
        }

        if !allow_destructive {
            return Err(format!(
                "Launch '{trimmed}' is allowlisted but requires allow_destructive=true"
            ));
        }
        Ok(())
    }
}

pub fn normalize_exe_basename(command: &str) -> String {
    let base = command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(command)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_and_zeroize_work() {
        assert!(ct_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!ct_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!ct_eq(b"short", b"longer"));
        let mut buf = vec![0xAAu8; 64];
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn rbac_rotation_revocation_and_single_use_tickets() {
        let store = SessionTokenStore::new(
            "sess1".into(),
            "obs_tok".into(),
            "op_tok".into(),
            "adm_tok".into(),
            60,
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer obs_tok"), Role::Observer),
            Ok(Role::Observer)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer obs_tok"), Role::Operator),
            Err(AuthError::Forbidden)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer op_tok"), Role::Operator),
            Ok(Role::Operator)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer op_tok"), Role::Admin),
            Err(AuthError::Forbidden)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer adm_tok"), Role::Admin),
            Ok(Role::Admin)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer bad"), Role::Observer),
            Err(AuthError::Unauthorized)
        );

        // Single-use WS ticket succeeds once and rejects replay
        store.issue_ws_ticket("tkt_1".into(), Role::Observer, 30).unwrap();
        assert_eq!(
            store.consume_ws_ticket("tkt_1", Role::Observer),
            Ok(Role::Observer)
        );
        assert_eq!(
            store.consume_ws_ticket("tkt_1", Role::Observer),
            Err(AuthError::Unauthorized)
        );

        // Rotation invalidates old tokens and activates new ones
        store.rotate(
            [
                (Role::Observer, "obs_2".into()),
                (Role::Operator, "op_2".into()),
                (Role::Admin, "adm_2".into()),
            ],
            60,
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer adm_tok"), Role::Admin),
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer adm_2"), Role::Admin),
            Ok(Role::Admin)
        );

        // Revocation locks out all tokens immediately
        store.revoke_all();
        assert_eq!(
            store.authenticate_bearer(Some("Bearer adm_2"), Role::Observer),
            Err(AuthError::Unauthorized)
        );
    }

    #[test]
    fn host_origin_and_clip_path_validation() {
        assert!(validate_host_header(Some("127.0.0.1:17420"), 17420));
        assert!(validate_host_header(Some("localhost:17420"), 17420));
        assert!(!validate_host_header(Some("evil.example:17420"), 17420));
        assert!(!validate_host_header(None, 17420));

        assert!(validate_origin_header(None, 17420));
        assert!(validate_origin_header(Some("http://127.0.0.1:17420"), 17420));
        assert!(!validate_origin_header(Some("https://evil.example"), 17420));

        let managed = std::env::temp_dir().join("machdive_test_clips");
        assert!(validate_clip_path(None, &managed, None, false).is_ok());
        assert!(validate_clip_path(Some("../escape.mp4"), &managed, None, false).is_err());
        assert!(validate_clip_path(Some("bad.exe"), &managed, None, false).is_err());
        let ok_p = managed.join("good.mp4");
        assert!(validate_clip_path(ok_p.to_str(), &managed, None, false).is_ok());
    }

    #[test]
    fn token_bucket_rate_limiter_enforces_burst() {
        let lim = TokenBucketLimiter::new();
        assert!(lim.check("/act", 10.0, 2.0).is_ok());
        assert!(lim.check("/act", 10.0, 2.0).is_ok());
        assert!(lim.check("/act", 10.0, 2.0).is_err());
    }

    #[test]
    fn launch_policy_is_fail_closed() {
        let empty = LaunchPolicy::new(vec![]);
        assert!(empty.check_launch("cmd.exe", Role::Admin, true).is_err());
        assert!(empty.check_launch("notepad.exe", Role::Operator, true).is_err());
        assert!(empty.check_launch("notepad.exe", Role::Admin, false).is_err());
        assert!(empty.check_launch("notepad.exe", Role::Admin, true).is_ok());

        let allowed = LaunchPolicy::new(vec!["notepad.exe".into()]);
        assert!(allowed.check_launch("notepad.exe", Role::Operator, false).is_err());
        assert!(allowed.check_launch("C:\\Windows\\notepad.exe", Role::Operator, true).is_ok());
        assert!(allowed.check_launch("powershell.exe", Role::Operator, true).is_err());
    }
}
