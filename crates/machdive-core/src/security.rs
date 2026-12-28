use crate::protocol::ActionStep;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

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

/// Securely zeroes memory using the `zeroize` crate so sensitive pixels or tokens do not linger.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

/// Securely zeroes a UTF-8 `String`'s backing buffer using the `zeroize` crate.
pub fn zeroize_string(s: &mut String) {
    s.zeroize();
}

/// Returns lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub const APPROVAL_FINGERPRINT_DOMAIN: &str = "machdive/approval/v2";

fn normalize_target_process(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
}

fn normalize_target_app(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Resolves the effective `target_process` and `target_app` on every keyboard step
/// so the canonical approval payload matches exactly what executes (H5).
pub fn canonical_approval_steps(
    steps: &[ActionStep],
    batch_target_process: Option<&str>,
    batch_target_app: Option<&str>,
) -> Vec<ActionStep> {
    let batch_proc = normalize_target_process(batch_target_process);
    let batch_app = normalize_target_app(batch_target_app);
    steps
        .iter()
        .cloned()
        .map(|mut step| {
            match &mut step {
                ActionStep::Type {
                    target_process,
                    target_app,
                    ..
                }
                | ActionStep::Paste {
                    target_process,
                    target_app,
                    ..
                }
                | ActionStep::Press {
                    target_process,
                    target_app,
                    ..
                }
                | ActionStep::KeyDown {
                    target_process,
                    target_app,
                    ..
                }
                | ActionStep::KeyUp {
                    target_process,
                    target_app,
                    ..
                } => {
                    let eff_proc =
                        normalize_target_process(target_process.as_deref()).or(batch_proc.clone());
                    let eff_app =
                        normalize_target_app(target_app.as_deref()).or(batch_app.clone());
                    *target_process = eff_proc;
                    *target_app = eff_app;
                }
                _ => {}
            }
            step
        })
        .collect()
}

#[derive(Serialize)]
struct CanonicalApprovalEnvelope<'a> {
    domain: &'a str,
    steps: Vec<ActionStep>,
    target_process: Option<String>,
    target_app: Option<String>,
    verify_change: bool,
    allow_destructive: bool,
}

/// Deterministic, versioned, domain-separated SHA-256 hex digest binding a human approval token
/// to the entire executable request: resolved per-step effective targets, batch-level targets,
/// and behavior-changing flags (`machdive/approval/v2`).
pub fn approval_request_fingerprint(
    steps: &[ActionStep],
    batch_target_process: Option<&str>,
    batch_target_app: Option<&str>,
    verify_change: bool,
    allow_destructive: bool,
) -> String {
    let envelope = CanonicalApprovalEnvelope {
        domain: APPROVAL_FINGERPRINT_DOMAIN,
        steps: canonical_approval_steps(steps, batch_target_process, batch_target_app),
        target_process: normalize_target_process(batch_target_process),
        target_app: normalize_target_app(batch_target_app),
        verify_change,
        allow_destructive,
    };
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(APPROVAL_FINGERPRINT_DOMAIN.as_bytes());
    payload.push(0);
    if let Ok(json_bytes) = serde_json::to_vec(&envelope) {
        payload.extend_from_slice(&json_bytes);
    }
    sha256_hex(&payload)
}

/// Computes the canonical `machdive/approval/v2` fingerprint for an `ActBatchRequest`.
pub fn act_request_fingerprint(
    req: &crate::protocol::ActBatchRequest,
    effective_allow_destructive: bool,
) -> String {
    approval_request_fingerprint(
        &req.steps,
        req.target_process.as_deref(),
        req.target_app.as_deref(),
        req.verify_change,
        effective_allow_destructive,
    )
}

/// Deterministic SHA-256 hex digest binding a human approval token to the exact action batch
/// using the `machdive/approval/v2` canonical envelope with no batch-level overrides.
pub fn steps_fingerprint(steps: &[ActionStep]) -> String {
    approval_request_fingerprint(steps, None, None, false, false)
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

/// Explicit lifecycle state of a session credential store (H2).
/// `Revoked` is strictly terminal: no refresh, rotate, or rollback may leave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleState {
    Active,
    Rotating,
    Revoked,
}

struct TokenState {
    session_id: String,
    token_epoch: u64,
    observer_token: Zeroizing<String>,
    operator_token: Zeroizing<String>,
    admin_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    observer_rate_id: String,
    operator_rate_id: String,
    admin_rate_id: String,
    issued_at_unix: u64,
    expires_at: Instant,
    max_session_expires_at: Instant,
    ttl_secs: u64,
    max_session_secs: u64,
    lifecycle: SessionLifecycleState,
    revoked_admin_hash: Option<String>,
    ws_tickets: HashMap<String, WsTicket>,
}

/// Zeroizing rollback snapshot captured atomically during `commit_prepared`.
pub struct TokenSnapshot {
    committed_epoch: u64,
    observer_token: Zeroizing<String>,
    operator_token: Zeroizing<String>,
    admin_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    observer_rate_id: String,
    operator_rate_id: String,
    admin_rate_id: String,
    issued_at_unix: u64,
    expires_at: Instant,
    max_session_expires_at: Instant,
    ttl_secs: u64,
}

/// Prepared, uncommitted session token swap enabling failure-atomic persistence before commit.
pub struct PreparedSessionSwap {
    expected_epoch: u64,
    expected_admin_hash: Option<String>,
    observer_token: Zeroizing<String>,
    operator_token: Zeroizing<String>,
    admin_token: Option<Zeroizing<String>>,
    refresh_token: Zeroizing<String>,
    ttl_secs: u64,
    reset_max_window: bool,
}

fn short_bearer_rate_id(tok: &str) -> String {
    let bearer = format!("Bearer {tok}");
    sha256_hex(bearer.as_bytes())[..12].to_string()
}

impl Drop for TokenState {
    fn drop(&mut self) {
        self.ws_tickets.clear();
    }
}

/// Thread-safe session token store with RBAC roles, out-of-band Admin isolation,
/// sliding TTL renewal, non-admin refresh tokens (so long idle sessions never wedge),
/// rotation, revocation, and single-use short-lived WebSocket/MJPEG stream tickets.
pub struct SessionTokenStore {
    inner: RwLock<TokenState>,
}

impl SessionTokenStore {
    pub fn new(
        session_id: String,
        observer_token: String,
        operator_token: String,
        admin_token: String,
        refresh_token: String,
        ttl_secs: u64,
        max_session_secs: u64,
    ) -> Self {
        let ttl = ttl_secs.max(5);
        let max_secs = max_session_secs.max(ttl);
        let now = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let observer_rate_id = short_bearer_rate_id(&observer_token);
        let operator_rate_id = short_bearer_rate_id(&operator_token);
        let admin_rate_id = short_bearer_rate_id(&admin_token);
        Self {
            inner: RwLock::new(TokenState {
                session_id,
                token_epoch: 1,
                observer_token: Zeroizing::new(observer_token),
                operator_token: Zeroizing::new(operator_token),
                admin_token: Zeroizing::new(admin_token),
                refresh_token: Zeroizing::new(refresh_token),
                observer_rate_id,
                operator_rate_id,
                admin_rate_id,
                issued_at_unix: now_unix,
                expires_at: now + Duration::from_secs(ttl),
                max_session_expires_at: now + Duration::from_secs(max_secs),
                ttl_secs: ttl,
                max_session_secs: max_secs,
                lifecycle: SessionLifecycleState::Active,
                revoked_admin_hash: None,
                ws_tickets: HashMap::new(),
            }),
        }
    }

    pub fn session_id(&self) -> String {
        self.inner.read().session_id.clone()
    }

    /// Monotonically increasing session credential epoch bumped on every refresh, rotate, rollback, or revoke (H2).
    pub fn token_epoch(&self) -> u64 {
        self.inner.read().token_epoch
    }

    /// Checks whether an `Authorization: Bearer <token>` header matches the admin token that was
    /// revoked on this session. Strictly for making `POST /session/revoke` idempotent (H2).
    pub fn matches_revoked_admin(&self, auth_header: Option<&str>) -> bool {
        let Some(raw) = auth_header else {
            return false;
        };
        let Some(tok) = raw.strip_prefix("Bearer ") else {
            return false;
        };
        if tok.is_empty() {
            return false;
        }
        let presented_hash = sha256_hex(tok.as_bytes());
        let st = self.inner.read();
        if st.lifecycle != SessionLifecycleState::Revoked {
            return false;
        }
        match st.revoked_admin_hash.as_deref() {
            Some(saved) => ct_eq(presented_hash.as_bytes(), saved.as_bytes()),
            None => false,
        }
    }

    pub fn expires_in_secs(&self) -> u64 {
        let st = self.inner.read();
        if st.lifecycle == SessionLifecycleState::Revoked {
            return 0;
        }
        st.expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    }

    pub fn max_session_expires_in_secs(&self) -> u64 {
        let st = self.inner.read();
        if st.lifecycle == SessionLifecycleState::Revoked {
            return 0;
        }
        st.max_session_expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    }

    pub fn issued_at_unix(&self) -> u64 {
        self.inner.read().issued_at_unix
    }

    pub fn ttl_secs(&self) -> u64 {
        self.inner.read().ttl_secs
    }

    pub fn max_session_secs(&self) -> u64 {
        self.inner.read().max_session_secs
    }

    pub fn is_revoked(&self) -> bool {
        self.inner.read().lifecycle == SessionLifecycleState::Revoked
    }

    pub fn lifecycle_state(&self) -> SessionLifecycleState {
        self.inner.read().lifecycle
    }

    /// Authenticates an `Authorization: Bearer <token>` header against scoped role tokens
    /// using constant-time comparison. Never accepts query-string tokens.
    ///
    /// - `admin_token` remains valid until `revoked` or `max_session_expires_at` (never wedges during idle).
    /// - `observer_token` / `operator_token` enforce `expires_at` and automatically slide forward
    ///   when remaining TTL drops below 50% (bounded by `max_session_expires_at`).
    ///
    /// Returns the precomputed rate-limit bucket key for an authenticated role without hashing per request.
    pub fn rate_id_for_role(&self, role: Role) -> String {
        let st = self.inner.read();
        match role {
            Role::Admin => st.admin_rate_id.clone(),
            Role::Operator => st.operator_rate_id.clone(),
            Role::Observer => st.observer_rate_id.clone(),
        }
    }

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

        let tok_bytes = tok.as_bytes();
        let needs_slide = {
            let st = self.inner.read();
            let now = Instant::now();
            if st.lifecycle == SessionLifecycleState::Revoked || now >= st.max_session_expires_at {
                return Err(AuthError::Unauthorized);
            }

            // Check all three tokens unconditionally so timing does not leak which role matched.
            let is_admin = ct_eq(tok_bytes, st.admin_token.as_bytes());
            let is_operator = ct_eq(tok_bytes, st.operator_token.as_bytes());
            let is_observer = ct_eq(tok_bytes, st.observer_token.as_bytes());

            if is_admin {
                if Role::Admin.satisfies(required) {
                    return Ok(Role::Admin);
                }
                return Err(AuthError::Forbidden);
            }
            if is_operator || is_observer {
                if now >= st.expires_at {
                    return Err(AuthError::Unauthorized);
                }
                let matched = if is_operator {
                    Role::Operator
                } else {
                    Role::Observer
                };
                if !matched.satisfies(required) {
                    return Err(AuthError::Forbidden);
                }
                let remaining = st.expires_at.saturating_duration_since(now);
                if remaining >= Duration::from_secs(st.ttl_secs / 2) {
                    return Ok(matched);
                }
                true
            } else {
                return Err(AuthError::Unauthorized);
            }
        };

        if needs_slide {
            let mut st = self.inner.write();
            let now = Instant::now();
            if st.lifecycle == SessionLifecycleState::Revoked || now >= st.max_session_expires_at {
                return Err(AuthError::Unauthorized);
            }
            let is_operator = ct_eq(tok_bytes, st.operator_token.as_bytes());
            let is_observer = ct_eq(tok_bytes, st.observer_token.as_bytes());
            if !is_operator && !is_observer {
                return Err(AuthError::Unauthorized);
            }
            if now >= st.expires_at {
                return Err(AuthError::Unauthorized);
            }
            let next_exp = (now + Duration::from_secs(st.ttl_secs)).min(st.max_session_expires_at);
            st.expires_at = next_exp;
            let matched = if is_operator {
                Role::Operator
            } else {
                Role::Observer
            };
            if matched.satisfies(required) {
                return Ok(matched);
            }
            return Err(AuthError::Forbidden);
        }
        Err(AuthError::Unauthorized)
    }

    /// Prepares a failure-atomic non-admin refresh without mutating live in-memory credentials.
    pub fn prepare_refresh(
        &self,
        presented_refresh: &str,
        new_observer: String,
        new_operator: String,
        new_refresh: String,
    ) -> Result<(PreparedSessionSwap, u64, u64), AuthError> {
        if presented_refresh.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let st = self.inner.read();
        let now = Instant::now();
        if st.lifecycle != SessionLifecycleState::Active || now >= st.max_session_expires_at {
            return Err(AuthError::Unauthorized);
        }
        if !ct_eq(presented_refresh.as_bytes(), st.refresh_token.as_bytes()) {
            return Err(AuthError::Unauthorized);
        }
        let rem = (now + Duration::from_secs(st.ttl_secs))
            .min(st.max_session_expires_at)
            .saturating_duration_since(now)
            .as_secs();
        let max_rem = st
            .max_session_expires_at
            .saturating_duration_since(now)
            .as_secs();
        Ok((
            PreparedSessionSwap {
                expected_epoch: st.token_epoch,
                expected_admin_hash: None,
                observer_token: Zeroizing::new(new_observer),
                operator_token: Zeroizing::new(new_operator),
                admin_token: None,
                refresh_token: Zeroizing::new(new_refresh),
                ttl_secs: st.ttl_secs,
                reset_max_window: false,
            },
            rem,
            max_rem,
        ))
    }

    /// Re-authenticates the admin bearer token and transitions `Active -> Rotating` atomically
    /// inside the write lock so queued rotates holding an old/revoked admin token fail closed (H2).
    pub fn prepare_rotate_authenticated(
        &self,
        auth_header: Option<&str>,
        new_observer: String,
        new_operator: String,
        new_admin: String,
        new_refresh: String,
        ttl_secs: u64,
    ) -> Result<(PreparedSessionSwap, u64, u64), AuthError> {
        let tok = auth_header
            .and_then(|h| h.strip_prefix("Bearer "))
            .filter(|t| !t.is_empty())
            .ok_or(AuthError::Unauthorized)?;
        let mut st = self.inner.write();
        let now = Instant::now();
        if st.lifecycle != SessionLifecycleState::Active || now >= st.max_session_expires_at {
            return Err(AuthError::Unauthorized);
        }
        if !ct_eq(tok.as_bytes(), st.admin_token.as_bytes()) {
            return Err(AuthError::Unauthorized);
        }
        st.lifecycle = SessionLifecycleState::Rotating;
        let expected_admin_hash = sha256_hex(st.admin_token.as_bytes());
        let ttl = ttl_secs.max(5);
        let max_rem = st.max_session_secs.max(ttl);
        Ok((
            PreparedSessionSwap {
                expected_epoch: st.token_epoch,
                expected_admin_hash: Some(expected_admin_hash),
                observer_token: Zeroizing::new(new_observer),
                operator_token: Zeroizing::new(new_operator),
                admin_token: Some(Zeroizing::new(new_admin)),
                refresh_token: Zeroizing::new(new_refresh),
                ttl_secs: ttl,
                reset_max_window: true,
            },
            ttl,
            max_rem,
        ))
    }

    /// Reverts `Rotating -> Active` on pre-commit failure; NEVER un-revokes `Revoked` (H2).
    pub fn abort_rotating(&self) {
        let mut st = self.inner.write();
        if st.lifecycle == SessionLifecycleState::Rotating {
            st.lifecycle = SessionLifecycleState::Active;
        }
    }

    /// Prepares a failure-atomic full token rotation without mutating live in-memory credentials.
    pub fn prepare_rotate(
        &self,
        new_observer: String,
        new_operator: String,
        new_admin: String,
        new_refresh: String,
        ttl_secs: u64,
    ) -> (PreparedSessionSwap, u64, u64) {
        let st = self.inner.read();
        let ttl = ttl_secs.max(5);
        let max_rem = st.max_session_secs.max(ttl);
        (
            PreparedSessionSwap {
                expected_epoch: st.token_epoch,
                expected_admin_hash: None,
                observer_token: Zeroizing::new(new_observer),
                operator_token: Zeroizing::new(new_operator),
                admin_token: Some(Zeroizing::new(new_admin)),
                refresh_token: Zeroizing::new(new_refresh),
                ttl_secs: ttl,
                reset_max_window: true,
            },
            ttl,
            max_rem,
        )
    }

    /// Atomically commits a prepared token swap if `token_epoch` has not changed and the session
    /// has NOT been revoked. Returns `(expires_in_secs, rollback_snapshot)` (H2).
    pub fn commit_prepared(
        &self,
        swap: PreparedSessionSwap,
    ) -> Result<(u64, TokenSnapshot), AuthError> {
        let mut st = self.inner.write();
        let now = Instant::now();
        // Terminal Revoked invariant: no rotate or refresh may ever revive a revoked session.
        if st.lifecycle == SessionLifecycleState::Revoked {
            return Err(AuthError::Unauthorized);
        }
        if st.token_epoch != swap.expected_epoch {
            if st.lifecycle == SessionLifecycleState::Rotating {
                st.lifecycle = SessionLifecycleState::Active;
            }
            return Err(AuthError::Unauthorized);
        }
        if let Some(ref exp_adm_hash) = swap.expected_admin_hash {
            let cur_adm_hash = sha256_hex(st.admin_token.as_bytes());
            if !ct_eq(cur_adm_hash.as_bytes(), exp_adm_hash.as_bytes()) {
                if st.lifecycle == SessionLifecycleState::Rotating {
                    st.lifecycle = SessionLifecycleState::Active;
                }
                return Err(AuthError::Unauthorized);
            }
        }
        if !swap.reset_max_window && now >= st.max_session_expires_at {
            return Err(AuthError::Unauthorized);
        }

        let obs_rate_id = short_bearer_rate_id(&swap.observer_token);
        let op_rate_id = short_bearer_rate_id(&swap.operator_token);
        let adm_rate_id = swap
            .admin_token
            .as_ref()
            .map(|a| short_bearer_rate_id(a))
            .unwrap_or_else(|| st.admin_rate_id.clone());

        let old_obs = std::mem::replace(&mut st.observer_token, swap.observer_token);
        let old_op = std::mem::replace(&mut st.operator_token, swap.operator_token);
        let old_adm = if let Some(new_adm) = swap.admin_token {
            std::mem::replace(&mut st.admin_token, new_adm)
        } else {
            Zeroizing::new((*st.admin_token).clone())
        };
        let old_ref = std::mem::replace(&mut st.refresh_token, swap.refresh_token);
        let old_obs_rate = std::mem::replace(&mut st.observer_rate_id, obs_rate_id);
        let old_op_rate = std::mem::replace(&mut st.operator_rate_id, op_rate_id);
        let old_adm_rate = std::mem::replace(&mut st.admin_rate_id, adm_rate_id);
        let old_issued = st.issued_at_unix;
        let old_exp = st.expires_at;
        let old_max_exp = st.max_session_expires_at;
        let old_ttl = st.ttl_secs;

        let ttl = swap.ttl_secs.max(5);
        st.ttl_secs = ttl;
        st.issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if swap.reset_max_window {
            st.max_session_expires_at = now + Duration::from_secs(st.max_session_secs.max(ttl));
            st.expires_at = now + Duration::from_secs(ttl);
        } else {
            st.expires_at = (now + Duration::from_secs(ttl)).min(st.max_session_expires_at);
        }
        st.lifecycle = SessionLifecycleState::Active;
        st.token_epoch = st.token_epoch.wrapping_add(1);
        let committed_epoch = st.token_epoch;
        st.ws_tickets.clear();

        let snapshot = TokenSnapshot {
            committed_epoch,
            observer_token: old_obs,
            operator_token: old_op,
            admin_token: old_adm,
            refresh_token: old_ref,
            observer_rate_id: old_obs_rate,
            operator_rate_id: old_op_rate,
            admin_rate_id: old_adm_rate,
            issued_at_unix: old_issued,
            expires_at: old_exp,
            max_session_expires_at: old_max_exp,
            ttl_secs: old_ttl,
        };
        Ok((
            st.expires_at.saturating_duration_since(now).as_secs(),
            snapshot,
        ))
    }

    /// Conditionally restores a previously committed `TokenSnapshot` ONLY if the session has NOT
    /// been revoked and `token_epoch` still equals the exact epoch produced by that commit (H2).
    /// Returns `true` if rollback applied, `false` if skipped because a newer transition/revoke occurred.
    pub fn rollback(&self, snapshot: TokenSnapshot) -> bool {
        let mut st = self.inner.write();
        if st.lifecycle == SessionLifecycleState::Revoked
            || st.token_epoch != snapshot.committed_epoch
        {
            return false;
        }
        st.observer_token = snapshot.observer_token;
        st.operator_token = snapshot.operator_token;
        st.admin_token = snapshot.admin_token;
        st.refresh_token = snapshot.refresh_token;
        st.observer_rate_id = snapshot.observer_rate_id;
        st.operator_rate_id = snapshot.operator_rate_id;
        st.admin_rate_id = snapshot.admin_rate_id;
        st.issued_at_unix = snapshot.issued_at_unix;
        st.expires_at = snapshot.expires_at;
        st.max_session_expires_at = snapshot.max_session_expires_at;
        st.ttl_secs = snapshot.ttl_secs;
        st.lifecycle = SessionLifecycleState::Active;
        st.token_epoch = st.token_epoch.wrapping_add(1);
        st.ws_tickets.clear();
        true
    }

    /// Read-only verification of `refresh_token` without mutating session state.
    pub fn verify_refresh_token(&self, presented_refresh: &str) -> Result<(), AuthError> {
        if presented_refresh.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let st = self.inner.read();
        let now = Instant::now();
        if st.lifecycle == SessionLifecycleState::Revoked || now >= st.max_session_expires_at {
            return Err(AuthError::Unauthorized);
        }
        if !ct_eq(presented_refresh.as_bytes(), st.refresh_token.as_bytes()) {
            return Err(AuthError::Unauthorized);
        }
        Ok(())
    }

    /// Renews `observer`, `operator`, and `refresh` tokens using the current `refresh_token`.
    /// Works even AFTER `expires_at` elapsed during a long idle period (as long as the session
    /// has not been revoked and `max_session_expires_at` has not passed).
    /// NEVER mints, changes, or reveals `admin_token`.
    pub fn refresh_non_admin(
        &self,
        presented_refresh: &str,
        new_observer: String,
        new_operator: String,
        new_refresh: String,
    ) -> Result<u64, AuthError> {
        if presented_refresh.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let mut st = self.inner.write();
        let now = Instant::now();
        if st.lifecycle != SessionLifecycleState::Active || now >= st.max_session_expires_at {
            return Err(AuthError::Unauthorized);
        }
        if !ct_eq(presented_refresh.as_bytes(), st.refresh_token.as_bytes()) {
            return Err(AuthError::Unauthorized);
        }
        st.observer_token.zeroize();
        st.operator_token.zeroize();
        st.refresh_token.zeroize();
        st.observer_token = Zeroizing::new(new_observer.clone());
        st.operator_token = Zeroizing::new(new_operator.clone());
        st.refresh_token = Zeroizing::new(new_refresh);
        st.observer_rate_id = short_bearer_rate_id(&new_observer);
        st.operator_rate_id = short_bearer_rate_id(&new_operator);
        st.token_epoch = st.token_epoch.wrapping_add(1);
        st.expires_at = (now + Duration::from_secs(st.ttl_secs)).min(st.max_session_expires_at);
        st.issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        st.ws_tickets.clear();
        Ok(st.expires_at.saturating_duration_since(now).as_secs())
    }

    /// Issues a single-use short-lived ticket for WebSocket / MJPEG streaming (30 s TTL, max 64 live).
    pub fn issue_ws_ticket(&self, ticket: String, role: Role, ttl_secs: u64) -> Result<(), String> {
        let mut st = self.inner.write();
        let now = Instant::now();
        if st.lifecycle == SessionLifecycleState::Revoked || now >= st.max_session_expires_at {
            return Err("Session expired or revoked".to_string());
        }
        if role != Role::Admin && now >= st.expires_at {
            return Err("Session expired".to_string());
        }
        st.ws_tickets.retain(|_, v| v.expires_at > now);
        if st.ws_tickets.len() >= 64 {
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
        let now = Instant::now();
        if st.lifecycle == SessionLifecycleState::Revoked || now >= st.max_session_expires_at {
            return Err(AuthError::Unauthorized);
        }
        st.ws_tickets.retain(|_, v| v.expires_at > now);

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

    /// Rotates all four tokens (observer, operator, admin, refresh), zeroes old buffers,
    /// clears live WS tickets, and resets both TTL and max session window.
    pub fn rotate(
        &self,
        new_observer: String,
        new_operator: String,
        new_admin: String,
        new_refresh: String,
        ttl_secs: u64,
    ) {
        let mut st = self.inner.write();
        if st.lifecycle == SessionLifecycleState::Revoked {
            return;
        }
        st.observer_token.zeroize();
        st.operator_token.zeroize();
        st.admin_token.zeroize();
        st.refresh_token.zeroize();
        st.observer_token = Zeroizing::new(new_observer.clone());
        st.operator_token = Zeroizing::new(new_operator.clone());
        st.admin_token = Zeroizing::new(new_admin.clone());
        st.refresh_token = Zeroizing::new(new_refresh);
        st.observer_rate_id = short_bearer_rate_id(&new_observer);
        st.operator_rate_id = short_bearer_rate_id(&new_operator);
        st.admin_rate_id = short_bearer_rate_id(&new_admin);
        st.token_epoch = st.token_epoch.wrapping_add(1);
        let ttl = ttl_secs.max(5);
        let now = Instant::now();
        st.ttl_secs = ttl;
        st.issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        st.expires_at = now + Duration::from_secs(ttl);
        st.max_session_expires_at = now + Duration::from_secs(st.max_session_secs.max(ttl));
        st.lifecycle = SessionLifecycleState::Active;
        st.ws_tickets.clear();
    }

    /// Immediately revokes all tokens and live WS tickets for this session, bumps `token_epoch`,
    /// and retains a SHA-256 hash of the revoked admin token so repeated `POST /session/revoke`
    /// calls remain idempotent. Terminal: never reversible (H2).
    pub fn revoke_all(&self) {
        let mut st = self.inner.write();
        if st.lifecycle != SessionLifecycleState::Revoked && !st.admin_token.is_empty() {
            st.revoked_admin_hash = Some(sha256_hex(st.admin_token.as_bytes()));
        }
        st.lifecycle = SessionLifecycleState::Revoked;
        st.token_epoch = st.token_epoch.wrapping_add(1);
        st.ws_tickets.clear();
        st.observer_token.zeroize();
        st.operator_token.zeroize();
        st.admin_token.zeroize();
        st.refresh_token.zeroize();
    }
}

/// Status of an out-of-band human approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
}

/// Full structured preview of a single action step shown to a human Admin before approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalStepPreview {
    pub index: usize,
    pub op: String,
    pub sensitive: bool,
    pub summary: String,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalView {
    pub request_id: String,
    pub steps_hash: String,
    pub summary: String,
    pub reason: String,
    pub step_count: usize,
    pub steps_preview: Vec<ApprovalStepPreview>,
    pub state: ApprovalState,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalStatusView {
    pub request_id: String,
    pub steps_hash: String,
    pub state: ApprovalState,
    pub expires_in_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    #[serde(default)]
    pub physical_approved: bool,
    #[serde(default)]
    pub signature_verified: bool,
}

/// Default physical-confirmation policy for out-of-band human approvals (H5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalApprovalPolicy {
    /// Enabled by default: requires physical `Ctrl+Alt+Shift+Y` for Type, Paste, sensitive-target
    /// keyboard steps, Launch, and destructive/system-shell batches.
    #[default]
    DefaultSensitive,
    /// Requires physical confirmation for every approval request.
    Always,
    /// Explicit audited development opt-out (`--no-physical-approval`).
    DisabledDev,
}

impl PhysicalApprovalPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            PhysicalApprovalPolicy::DefaultSensitive => "default_sensitive",
            PhysicalApprovalPolicy::Always => "always",
            PhysicalApprovalPolicy::DisabledDev => "disabled_dev",
        }
    }
}

#[derive(Debug, Clone)]
struct DisplayedApproval {
    request_id: String,
    summary_hash: String,
    steps_hash: String,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct PhysicalLatch {
    request_id: String,
    summary_hash: String,
    latched_at_ms: u64,
}

struct ApprovalRecord {
    request_id: String,
    steps_hash: String,
    summary: String,
    reason: String,
    steps_preview: Vec<ApprovalStepPreview>,
    state: ApprovalState,
    expires_at: Instant,
    token: Option<Zeroizing<String>>,
    physical_approved: bool,
    signature_verified: bool,
    created_epoch: u64,
    summary_hash: String,
    requires_physical: bool,
}

/// Out-of-band single-use human approval store binding approvals to exact SHA-256 action hashes,
/// HUD-displayed request summaries, optional Ed25519 asymmetric public-key verification, and
/// physical hotkey attestation (H5).
pub struct ApprovalStore {
    inner: RwLock<HashMap<String, ApprovalRecord>>,
    approval_verifier: RwLock<Option<crate::crypto::Ed25519Verifier>>,
    physical_policy: RwLock<PhysicalApprovalPolicy>,
    require_physical_approval: std::sync::atomic::AtomicBool,
    physical_approve_at_ms: std::sync::atomic::AtomicU64,
    displayed: RwLock<Option<DisplayedApproval>>,
    physical_latch: RwLock<Option<PhysicalLatch>>,
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            approval_verifier: RwLock::new(None),
            physical_policy: RwLock::new(PhysicalApprovalPolicy::DefaultSensitive),
            require_physical_approval: std::sync::atomic::AtomicBool::new(false),
            physical_approve_at_ms: std::sync::atomic::AtomicU64::new(0),
            displayed: RwLock::new(None),
            physical_latch: RwLock::new(None),
        }
    }

    pub fn set_physical_approval_policy(&self, policy: PhysicalApprovalPolicy) {
        *self.physical_policy.write() = policy;
        self.require_physical_approval.store(
            policy == PhysicalApprovalPolicy::Always,
            std::sync::atomic::Ordering::Release,
        );
    }

    pub fn physical_approval_policy(&self) -> PhysicalApprovalPolicy {
        *self.physical_policy.read()
    }

    pub fn set_approval_verifier(&self, verifier: Option<crate::crypto::Ed25519Verifier>) {
        *self.approval_verifier.write() = verifier;
    }

    pub fn has_approval_verifier(&self) -> bool {
        self.approval_verifier.read().is_some()
    }

    pub fn set_require_physical_approval(&self, required: bool) {
        self.require_physical_approval
            .store(required, std::sync::atomic::Ordering::Release);
        *self.physical_policy.write() = if required {
            PhysicalApprovalPolicy::Always
        } else {
            PhysicalApprovalPolicy::DisabledDev
        };
    }

    pub fn requires_physical_approval(&self) -> bool {
        *self.physical_policy.read() == PhysicalApprovalPolicy::Always
            || self
                .require_physical_approval
                .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Sets which pending request is currently shown on the HUD. Changing the displayed request
    /// immediately clears any previously latched physical confirmation (H5).
    pub fn set_displayed_request(
        &self,
        request_id: &str,
        summary_hash: &str,
        steps_hash: &str,
        expires_at_ms: u64,
    ) {
        let mut disp = self.displayed.write();
        let changed = disp
            .as_ref()
            .map(|d| {
                d.request_id != request_id
                    || d.summary_hash != summary_hash
                    || d.steps_hash != steps_hash
            })
            .unwrap_or(true);
        if changed {
            self.clear_physical_approve();
        }
        *disp = Some(DisplayedApproval {
            request_id: request_id.to_string(),
            summary_hash: summary_hash.to_string(),
            steps_hash: steps_hash.to_string(),
            expires_at_ms,
        });
    }

    pub fn clear_displayed_request(&self) {
        *self.displayed.write() = None;
        self.clear_physical_approve();
    }

    pub fn displayed_request_id(&self) -> Option<String> {
        self.displayed.read().as_ref().map(|d| d.request_id.clone())
    }

    /// Records a genuine non-injected physical approval hotkey (`Ctrl+Alt+Shift+Y`) timestamp.
    pub fn record_physical_approve(&self, now_ms: u64) {
        self.physical_approve_at_ms
            .store(now_ms, std::sync::atomic::Ordering::Release);
        if let Some(d) = self.displayed.read().clone() {
            if now_ms <= d.expires_at_ms {
                *self.physical_latch.write() = Some(PhysicalLatch {
                    request_id: d.request_id,
                    summary_hash: d.summary_hash,
                    latched_at_ms: now_ms,
                });
            }
        }
    }

    /// Binds physical `Ctrl+Alt+Shift+Y` strictly to the currently displayed request (H5).
    /// Returns `None` and records nothing if no non-expired request is displayed.
    pub fn record_physical_approve_for_displayed(&self, now_ms: u64) -> Option<(String, String)> {
        let d = self.displayed.read().clone()?;
        if now_ms > d.expires_at_ms {
            self.clear_displayed_request();
            return None;
        }
        *self.physical_latch.write() = Some(PhysicalLatch {
            request_id: d.request_id.clone(),
            summary_hash: d.summary_hash.clone(),
            latched_at_ms: now_ms,
        });
        self.physical_approve_at_ms
            .store(now_ms, std::sync::atomic::Ordering::Release);
        Some((d.request_id, d.summary_hash))
    }

    pub fn clear_physical_approve(&self) {
        self.physical_approve_at_ms
            .store(0, std::sync::atomic::Ordering::Release);
        *self.physical_latch.write() = None;
    }

    /// Atomically consumes a physical approval attestation if it occurred within `max_age_ms`.
    pub fn consume_physical_approve(&self, now_ms: u64, max_age_ms: u64) -> bool {
        let ts = self
            .physical_approve_at_ms
            .swap(0, std::sync::atomic::Ordering::AcqRel);
        *self.physical_latch.write() = None;
        if ts == 0 {
            return false;
        }
        now_ms.saturating_sub(ts) <= max_age_ms
    }

    /// Atomically consumes a physical approval ONLY if it matches the exact `request_id`,
    /// `expected_summary_hash`, and `expected_steps_hash` displayed to the user within `max_age_ms` (H5).
    pub fn consume_physical_approve_bound(
        &self,
        request_id: &str,
        expected_summary_hash: &str,
        expected_steps_hash: &str,
        now_ms: u64,
        max_age_ms: u64,
    ) -> bool {
        let latch = self.physical_latch.write().take();
        self.physical_approve_at_ms
            .store(0, std::sync::atomic::Ordering::Release);
        let Some(l) = latch else {
            return false;
        };
        if now_ms.saturating_sub(l.latched_at_ms) > max_age_ms {
            return false;
        }
        if l.request_id != request_id || l.summary_hash != expected_summary_hash {
            return false;
        }
        let map = self.inner.read();
        let Some(rec) = map.get(request_id) else {
            return false;
        };
        ct_eq(rec.steps_hash.as_bytes(), expected_steps_hash.as_bytes())
            && ct_eq(
                rec.summary_hash.as_bytes(),
                expected_summary_hash.as_bytes(),
            )
    }

    /// Returns `(requires_physical, summary_hash, steps_hash)` for a pending request.
    pub fn approval_binding_info(&self, request_id: &str) -> Option<(bool, String, String)> {
        let map = self.inner.read();
        let rec = map.get(request_id)?;
        Some((
            rec.requires_physical,
            rec.summary_hash.clone(),
            rec.steps_hash.clone(),
        ))
    }

    /// Sets the computed display metadata and physical-approval requirement on a newly created request.
    pub fn set_request_binding(
        &self,
        request_id: &str,
        summary_hash: String,
        requires_physical: bool,
    ) {
        if let Some(rec) = self.inner.write().get_mut(request_id) {
            rec.summary_hash = summary_hash;
            rec.requires_physical = requires_physical;
        }
    }

    /// Denies the currently displayed pending request (triggered by physical `Ctrl+Alt+Shift+N`).
    pub fn deny_displayed_pending(&self) -> Option<String> {
        let disp_id = self.displayed.read().as_ref().map(|d| d.request_id.clone());
        self.clear_displayed_request();
        let Some(target_id) = disp_id else {
            return self.deny_oldest_pending();
        };
        let mut map = self.inner.write();
        if let Some(rec) = map.get_mut(&target_id) {
            if rec.state == ApprovalState::Pending {
                rec.state = ApprovalState::Denied;
                rec.token = None;
                return Some(target_id);
            }
        }
        None
    }

    /// Denies the oldest pending approval request (triggered by physical `Ctrl+Alt+Shift+N`).
    pub fn deny_oldest_pending(&self) -> Option<String> {
        let mut map = self.inner.write();
        let now = Instant::now();
        Self::prune(&mut map, now);
        let target_id = map
            .values()
            .filter(|r| r.state == ApprovalState::Pending)
            .min_by_key(|r| r.expires_at)
            .map(|r| r.request_id.clone())?;
        if let Some(rec) = map.get_mut(&target_id) {
            rec.state = ApprovalState::Denied;
            rec.token = None;
        }
        Some(target_id)
    }

    fn prune(map: &mut HashMap<String, ApprovalRecord>, now: Instant) {
        map.retain(|_, r| r.expires_at > now && r.state != ApprovalState::Consumed);
    }

    /// Clears all pending requests, approved-but-unconsumed tokens, and the physical approval latch
    /// on session rotate or revoke (H2). Returns the count of invalidated records.
    pub fn clear_all_for_epoch_change(&self) -> usize {
        self.clear_displayed_request();
        let mut map = self.inner.write();
        let mut cleared = 0usize;
        for rec in map.values_mut() {
            if matches!(rec.state, ApprovalState::Pending | ApprovalState::Approved) {
                cleared = cleared.saturating_add(1);
            }
            if let Some(mut tok) = rec.token.take() {
                tok.zeroize();
            }
        }
        map.clear();
        cleared
    }

    #[cfg(test)]
    pub fn request(
        &self,
        request_id: String,
        steps_hash: String,
        summary: String,
        reason: String,
        steps_preview: Vec<ApprovalStepPreview>,
        ttl_secs: u64,
    ) -> Result<PendingApprovalView, String> {
        self.request_with_epoch(
            request_id,
            steps_hash,
            summary,
            reason,
            steps_preview,
            ttl_secs,
            0,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn request_with_epoch(
        &self,
        request_id: String,
        steps_hash: String,
        summary: String,
        reason: String,
        steps_preview: Vec<ApprovalStepPreview>,
        ttl_secs: u64,
        created_epoch: u64,
    ) -> Result<PendingApprovalView, String> {
        self.register_hud_bound_request(
            request_id,
            steps_hash,
            summary,
            reason,
            steps_preview,
            ttl_secs,
            created_epoch,
            "test-summary-hash".to_string(),
            *self.physical_policy.read() == PhysicalApprovalPolicy::Always,
        )
    }

    /// Sole public approval registration constructor (Item 6).
    /// Requires non-empty canonical `steps_hash` and HUD-bound `summary_hash`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_hud_bound_request(
        &self,
        request_id: String,
        steps_hash: String,
        summary: String,
        reason: String,
        steps_preview: Vec<ApprovalStepPreview>,
        ttl_secs: u64,
        created_epoch: u64,
        summary_hash: String,
        requires_physical: bool,
    ) -> Result<PendingApprovalView, String> {
        if steps_hash.trim().is_empty() || summary_hash.trim().is_empty() {
            return Err(
                "register_hud_bound_request requires non-empty steps_hash and summary_hash"
                    .to_string(),
            );
        }
        let mut map = self.inner.write();
        let now = Instant::now();
        Self::prune(&mut map, now);
        if map.len() >= 16 {
            return Err("Too many pending approval requests (max 16)".to_string());
        }
        let ttl = ttl_secs.clamp(10, 300);
        let rec = ApprovalRecord {
            request_id: request_id.clone(),
            steps_hash: steps_hash.clone(),
            summary: summary.chars().take(512).collect(),
            reason: reason.chars().take(512).collect(),
            steps_preview,
            state: ApprovalState::Pending,
            expires_at: now + Duration::from_secs(ttl),
            token: None,
            physical_approved: false,
            signature_verified: false,
            created_epoch,
            summary_hash,
            requires_physical,
        };
        let view = PendingApprovalView {
            request_id: rec.request_id.clone(),
            steps_hash: rec.steps_hash.clone(),
            summary: rec.summary.clone(),
            reason: rec.reason.clone(),
            step_count: rec.steps_preview.len(),
            steps_preview: rec.steps_preview.clone(),
            state: rec.state,
            expires_in_secs: ttl,
        };
        map.insert(request_id, rec);
        Ok(view)
    }

    pub fn list_pending(&self) -> Vec<PendingApprovalView> {
        let mut map = self.inner.write();
        let now = Instant::now();
        Self::prune(&mut map, now);
        map.values()
            .filter(|r| r.state == ApprovalState::Pending)
            .map(|r| PendingApprovalView {
                request_id: r.request_id.clone(),
                steps_hash: r.steps_hash.clone(),
                summary: r.summary.clone(),
                reason: r.reason.clone(),
                step_count: r.steps_preview.len(),
                steps_preview: r.steps_preview.clone(),
                state: r.state,
                expires_in_secs: r.expires_at.saturating_duration_since(now).as_secs(),
            })
            .collect()
    }

    pub fn pending_count(&self) -> usize {
        let now = Instant::now();
        self.inner
            .read()
            .values()
            .filter(|r| r.state == ApprovalState::Pending && r.expires_at > now)
            .count()
    }

    pub fn decide(
        &self,
        request_id: &str,
        approve: bool,
        new_token: String,
    ) -> Result<ApprovalStatusView, String> {
        self.decide_verified(request_id, approve, new_token, "", None, false)
    }

    pub fn decide_verified(
        &self,
        request_id: &str,
        approve: bool,
        new_token: String,
        session_id: &str,
        signature_hex: Option<&str>,
        physical_confirmed: bool,
    ) -> Result<ApprovalStatusView, String> {
        let verifier = self.approval_verifier.read().clone();
        let mut map = self.inner.write();
        let now = Instant::now();
        Self::prune(&mut map, now);
        let rec = map
            .get_mut(request_id)
            .ok_or_else(|| "Approval request not found or expired".to_string())?;
        if rec.state != ApprovalState::Pending {
            return Err(format!("Approval request already in state {:?}", rec.state));
        }
        if approve {
            let has_truncated = rec.steps_preview.iter().any(|p| {
                p.details
                    .get("truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            });
            if has_truncated {
                return Err("Cannot approve an action batch with a truncated preview".to_string());
            }
            let sig_verified = if let Some(v) = verifier.as_ref() {
                let sig = signature_hex
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "Ed25519 signature required: approval public key is configured".to_string()
                    })?;
                let msg = crate::crypto::approval_signing_message(
                    session_id,
                    request_id,
                    &rec.steps_hash,
                );
                v.verify_hex(&msg, sig)
                    .map_err(|e| format!("Approval Ed25519 signature rejected: {e}"))?;
                true
            } else if let Some(sig) = signature_hex.map(str::trim).filter(|s| !s.is_empty()) {
                let _ = sig;
                false
            } else {
                false
            };
            rec.state = ApprovalState::Approved;
            rec.expires_at = now + Duration::from_secs(60);
            rec.token = Some(Zeroizing::new(new_token));
            rec.physical_approved = physical_confirmed;
            rec.signature_verified = sig_verified;
        } else {
            rec.state = ApprovalState::Denied;
            rec.token = None;
            rec.physical_approved = physical_confirmed;
            rec.signature_verified = false;
        }
        Ok(ApprovalStatusView {
            request_id: rec.request_id.clone(),
            steps_hash: rec.steps_hash.clone(),
            state: rec.state,
            expires_in_secs: rec.expires_at.saturating_duration_since(now).as_secs(),
            approval_token: rec.token.as_ref().map(|t| (**t).clone()),
            physical_approved: rec.physical_approved,
            signature_verified: rec.signature_verified,
        })
    }

    pub fn status(&self, request_id: &str) -> Option<ApprovalStatusView> {
        let mut map = self.inner.write();
        let now = Instant::now();
        Self::prune(&mut map, now);
        let rec = map.get(request_id)?;
        Some(ApprovalStatusView {
            request_id: rec.request_id.clone(),
            steps_hash: rec.steps_hash.clone(),
            state: rec.state,
            expires_in_secs: rec.expires_at.saturating_duration_since(now).as_secs(),
            approval_token: if rec.state == ApprovalState::Approved {
                rec.token.as_ref().map(|t| (**t).clone())
            } else {
                None
            },
            physical_approved: rec.physical_approved,
            signature_verified: rec.signature_verified,
        })
    }

    /// Read-only check that an approval token is valid, approved, unexpired, matches `expected_steps_hash`,
    /// and (when `current_epoch > 0`) belongs to the active session epoch (H2).
    pub fn verify_unconsumed(
        &self,
        approval_token: &str,
        expected_steps_hash: &str,
    ) -> Result<(), String> {
        self.verify_unconsumed_in_epoch(approval_token, expected_steps_hash, 0)
    }

    pub fn verify_unconsumed_in_epoch(
        &self,
        approval_token: &str,
        expected_steps_hash: &str,
        current_epoch: u64,
    ) -> Result<(), String> {
        if approval_token.is_empty() {
            return Err("Empty approval_token".to_string());
        }
        let map = self.inner.read();
        let now = Instant::now();
        let mut matched: Option<(String, u64)> = None;
        for rec in map.values() {
            if rec.state == ApprovalState::Approved && rec.expires_at > now {
                if let Some(ref tok) = rec.token {
                    if ct_eq(approval_token.as_bytes(), tok.as_bytes()) {
                        matched = Some((rec.steps_hash.clone(), rec.created_epoch));
                    }
                }
            }
        }
        let Some((steps_hash, created_epoch)) = matched else {
            return Err("Invalid, expired, or already-used approval_token".to_string());
        };
        if current_epoch > 0 && created_epoch > 0 && created_epoch != current_epoch {
            return Err("Approval token epoch mismatch (session rotated or revoked)".to_string());
        }
        if !ct_eq(expected_steps_hash.as_bytes(), steps_hash.as_bytes()) {
            return Err(format!(
                "approval_fingerprint_mismatch: stored_hash={steps_hash} submitted_hash={expected_steps_hash}"
            ));
        }
        Ok(())
    }

    /// Read-only preflight check that a pending approval exists and is eligible to be approved.
    pub fn can_decide(&self, request_id: &str, approve: bool) -> Result<(), String> {
        let map = self.inner.read();
        let now = Instant::now();
        let rec = map
            .get(request_id)
            .filter(|r| r.expires_at > now && r.state != ApprovalState::Consumed)
            .ok_or_else(|| "Approval request not found or expired".to_string())?;
        if rec.state != ApprovalState::Pending {
            return Err(format!("Approval request already in state {:?}", rec.state));
        }
        if approve {
            let has_truncated = rec.steps_preview.iter().any(|p| {
                p.details
                    .get("truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            });
            if has_truncated {
                return Err("Cannot approve an action batch with a truncated preview".to_string());
            }
        }
        Ok(())
    }

    /// Atomically consumes a single-use approval token if it matches `expected_steps_hash`
    /// and (when `current_epoch > 0`) belongs to the active session epoch (H2).
    pub fn consume(&self, approval_token: &str, expected_steps_hash: &str) -> Result<(), String> {
        self.consume_in_epoch(approval_token, expected_steps_hash, 0)
    }

    pub fn consume_in_epoch(
        &self,
        approval_token: &str,
        expected_steps_hash: &str,
        current_epoch: u64,
    ) -> Result<(), String> {
        if approval_token.is_empty() {
            return Err("Empty approval_token".to_string());
        }
        let mut map = self.inner.write();
        let now = Instant::now();
        Self::prune(&mut map, now);

        let mut matched_id: Option<String> = None;
        for (id, rec) in map.iter() {
            if rec.state == ApprovalState::Approved {
                if let Some(ref tok) = rec.token {
                    if ct_eq(approval_token.as_bytes(), tok.as_bytes()) {
                        matched_id = Some(id.clone());
                    }
                }
            }
        }
        let Some(id) = matched_id else {
            return Err("Invalid, expired, or already-used approval_token".to_string());
        };
        let rec = map
            .get_mut(&id)
            .ok_or_else(|| "Approval record missing".to_string())?;
        if current_epoch > 0 && rec.created_epoch > 0 && rec.created_epoch != current_epoch {
            return Err("Approval token epoch mismatch (session rotated or revoked)".to_string());
        }
        if !ct_eq(expected_steps_hash.as_bytes(), rec.steps_hash.as_bytes()) {
            return Err(format!(
                "approval_fingerprint_mismatch: stored_hash={} submitted_hash={expected_steps_hash}",
                rec.steps_hash
            ));
        }
        rec.state = ApprovalState::Consumed;
        rec.token = None;
        Ok(())
    }
}

impl Default for ApprovalStore {
    fn default() -> Self {
        Self::new()
    }
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-client, per-endpoint token bucket rate limiter with bounded memory.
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
        if map.len() >= 1024 {
            map.retain(|_, b| now.duration_since(b.last_refill) < Duration::from_secs(300));
        }
        let bucket = if let Some(b) = map.get_mut(key) {
            b
        } else {
            map.entry(key.to_string()).or_insert_with(|| Bucket {
                tokens: cap,
                last_refill: now,
            })
        };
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

#[cfg(windows)]
mod win_acl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::OnceLock;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorDacl,
        GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const INHERITED_ACE_FLAG: u8 = 0x10;
    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0x00;
    const ACCESS_DENIED_ACE_TYPE_U8: u8 = 0x01;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalFreeGuard(HLOCAL);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        let mut w: Vec<u16> = s.encode_wide().collect();
        w.push(0);
        w
    }

    fn sid_to_string(sid: PSID) -> Result<String, String> {
        let mut str_ptr = PWSTR::null();
        unsafe {
            ConvertSidToStringSidW(sid, &mut str_ptr)
                .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
        }
        let _guard = LocalFreeGuard(HLOCAL(str_ptr.0 as *mut _));
        let mut len = 0usize;
        unsafe {
            while *str_ptr.0.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(str_ptr.0, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }

    pub fn current_sid() -> Result<String, String> {
        static CACHED_SID: OnceLock<Result<String, String>> = OnceLock::new();
        CACHED_SID
            .get_or_init(|| unsafe {
                let mut raw_token = HANDLE::default();
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token)
                    .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
                let _tok_guard = HandleGuard(raw_token);

                let mut needed: u32 = 0;
                let _ = GetTokenInformation(raw_token, TokenUser, None, 0, &mut needed);
                if needed == 0 {
                    return Err("GetTokenInformation returned 0 buffer size".to_string());
                }
                let mut buf = vec![0u8; needed as usize];
                GetTokenInformation(
                    raw_token,
                    TokenUser,
                    Some(buf.as_mut_ptr() as *mut _),
                    needed,
                    &mut needed,
                )
                .map_err(|e| format!("GetTokenInformation(TokenUser) failed: {e}"))?;
                let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
                let sid = sid_to_string(token_user.User.Sid)?;
                if !sid.starts_with("S-1-") {
                    return Err(format!("Unexpected Windows SID format: {sid}"));
                }
                Ok(sid)
            })
            .clone()
    }

    pub fn apply_sddl(path: &Path, sddl: &str, protect_dacl: bool) -> Result<(), String> {
        let sddl_w = to_wide_null(OsStr::new(sddl));
        let path_w = to_wide_null(path.as_os_str());
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| {
                format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}")
            })?;
        }
        let _sd_guard = LocalFreeGuard(HLOCAL(sd.0));

        let mut dacl_present = windows::Win32::Foundation::BOOL(0);
        let mut dacl_defaulted = windows::Win32::Foundation::BOOL(0);
        let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
        unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
                .map_err(|e| format!("GetSecurityDescriptorDacl failed: {e}"))?;
        }
        if !dacl_present.as_bool() || dacl_ptr.is_null() {
            return Err("SDDL did not yield a valid DACL".to_string());
        }

        let sec_info = if protect_dacl {
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            DACL_SECURITY_INFORMATION
        };
        let status = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_w.as_ptr()),
                SE_FILE_OBJECT,
                sec_info,
                None,
                None,
                Some(dacl_ptr),
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!(
                "SetNamedSecurityInfoW failed for {}: Win32 error {}",
                path.display(),
                status.0
            ));
        }
        Ok(())
    }

    pub fn verify_acl(path: &Path, allow_system_principals: bool) -> Result<(), String> {
        let owner_sid = current_sid()?;
        let path_w = to_wide_null(path.as_os_str());
        let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let status = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(path_w.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl_ptr),
                None,
                &mut sd,
            )
        };
        let _sd_guard = LocalFreeGuard(HLOCAL(sd.0));
        if status != ERROR_SUCCESS {
            return Err(format!(
                "GetNamedSecurityInfoW failed for {}: Win32 error {}",
                path.display(),
                status.0
            ));
        }
        if dacl_ptr.is_null() {
            return Err(format!("Insecure NULL DACL detected on {}", path.display()));
        }

        let mut size_info = ACL_SIZE_INFORMATION::default();
        unsafe {
            GetAclInformation(
                dacl_ptr,
                &mut size_info as *mut _ as *mut _,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
            .map_err(|e| format!("GetAclInformation failed for {}: {e}", path.display()))?;
        }

        let mut saw_owner_ace = false;
        for idx in 0..size_info.AceCount {
            let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            unsafe {
                GetAce(dacl_ptr, idx, &mut ace_ptr)
                    .map_err(|e| format!("GetAce({idx}) failed for {}: {e}", path.display()))?;
            }
            if ace_ptr.is_null() {
                return Err(format!("Null ACE pointer at index {idx}"));
            }
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if !allow_system_principals && (header.AceFlags & INHERITED_ACE_FLAG) != 0 {
                return Err(format!(
                    "Unexpected inherited ACE on {} (index {idx})",
                    path.display()
                ));
            }
            let sid_ptr = match header.AceType {
                ACCESS_ALLOWED_ACE_TYPE_U8 => unsafe {
                    let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                    PSID(&ace.SidStart as *const u32 as *mut _)
                },
                ACCESS_DENIED_ACE_TYPE_U8 => unsafe {
                    let ace = &*(ace_ptr as *const ACCESS_DENIED_ACE);
                    PSID(&ace.SidStart as *const u32 as *mut _)
                },
                other => {
                    return Err(format!("Unexpected ACE type {other} on {}", path.display()));
                }
            };
            let sid = sid_to_string(sid_ptr)?;
            if matches!(
                sid.as_str(),
                "S-1-1-0" | "S-1-5-32-545" | "S-1-5-11" | "S-1-5-4"
            ) {
                return Err(format!(
                    "Forbidden broad ACL principal '{sid}' on {}",
                    path.display()
                ));
            }
            if sid.eq_ignore_ascii_case(&owner_sid) {
                saw_owner_ace = true;
            } else if allow_system_principals
                && matches!(sid.as_str(), "S-1-5-18" | "S-1-5-32-544" | "S-1-3-4")
            {
                continue;
            } else {
                return Err(format!(
                    "Unexpected non-owner ACL principal '{sid}' on {}",
                    path.display()
                ));
            }
        }
        if !saw_owner_ace {
            return Err(format!("No owner ACE verified on {}", path.display()));
        }
        Ok(())
    }
}

/// Returns the current Windows user SID string via native Win32 token APIs (cached once per process).
#[cfg(windows)]
pub fn current_windows_sid() -> Result<String, String> {
    win_acl::current_sid()
}

/// Test helper: grants read access to `BUILTIN\Users` (`S-1-5-32-545`) via native Win32 Security APIs
/// without spawning `icacls`.
#[doc(hidden)]
#[cfg(windows)]
pub fn test_grant_broad_read_acl(path: &Path) -> Result<(), String> {
    let sid = current_windows_sid()?;
    let sddl = format!("D:P(A;;FA;;;{sid})(A;;FR;;;S-1-5-32-545)");
    win_acl::apply_sddl(path, &sddl, true)
}

/// Returns true if `path` is a filesystem root (e.g. `C:\` or `/`) or a protected OS system directory
/// whose ACLs MachDive must never touch or use directly as an audit-log parent.
pub fn is_forbidden_root_or_system_dir(path: &Path) -> bool {
    if path.parent().is_none() {
        return true;
    }
    let norm = path
        .to_string_lossy()
        .trim_end_matches(['/', '\\'])
        .to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }
    #[cfg(windows)]
    {
        if norm.len() == 2 && norm.as_bytes()[1] == b':' {
            return true;
        }
        if matches!(
            norm.as_str(),
            "c:\\windows"
                | "c:\\windows\\system32"
                | "c:\\program files"
                | "c:\\program files (x86)"
                | "c:\\programdata"
                | "c:\\users"
        ) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        if matches!(
            norm.as_str(),
            "/" | "/etc" | "/usr" | "/var" | "/bin" | "/sbin" | "/lib" | "/home" | "/root" | "/tmp"
        ) {
            return true;
        }
    }
    false
}

/// Atomically creates a brand-new file (`CREATE_NEW` / `O_CREAT|O_EXCL`) with an
/// owner-only protected ACL / `0o600` mode FROM THE MOMENT OF CREATION (Item 9).
pub fn create_owner_only_file(path: &Path) -> Result<std::fs::File, String> {
    if is_reparse_or_symlink(path) {
        return Err(format!(
            "Refusing to create file at symlink/reparse point: {}",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        };

        let sid = current_windows_sid()?;
        let sddl = format!("D:P(A;;FA;;;{sid})");
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: Valid NUL-terminated UTF-16 SDDL string and output stack pointer.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| {
                format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}")
            })?;
        }
        struct SdGuard(HLOCAL);
        impl Drop for SdGuard {
            fn drop(&mut self) {
                if !self.0 .0.is_null() {
                    unsafe {
                        let _ = LocalFree(self.0);
                    }
                }
            }
        }
        let _sd_guard = SdGuard(HLOCAL(sd.0));

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: windows::Win32::Foundation::BOOL(0),
        };
        // SAFETY: `path_w` and `sa` (with `sd`) live for the entire `CreateFileW` call.
        // `CREATE_NEW` atomically fails if the file already exists.
        // `FILE_SHARE_READ` allows same-owner ACL verification while open; the DACL denies all other users.
        let handle: HANDLE = unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                FILE_GENERIC_WRITE.0,
                FILE_SHARE_READ,
                Some(&sa),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .map_err(|e| {
                format!(
                    "Failed to atomically create owner-only file {}: {e}",
                    path.display()
                )
            })?
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "CreateFileW returned INVALID_HANDLE_VALUE for {}",
                path.display()
            ));
        }
        // SAFETY: `handle` is a newly created, uniquely owned valid Windows file handle.
        let file = unsafe { std::fs::File::from_raw_handle(handle.0) };
        Ok(file)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                format!(
                    "Failed to atomically create owner-only file {}: {e}",
                    path.display()
                )
            })
    }
    #[cfg(not(any(windows, unix)))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("Failed to create file {}: {e}", path.display()))
    }
}

/// Restricts directory/file ACLs strictly to the current user (owner-only).
pub fn restrict_owner_only(path: &Path, is_dir: bool) -> Result<(), String> {
    if is_reparse_or_symlink(path) {
        return Err(format!(
            "Refusing to modify ACL on symlink/reparse point: {}",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        let sid = current_windows_sid()?;
        let sddl = if is_dir {
            format!("D:P(A;OICI;FA;;;{sid})")
        } else {
            format!("D:P(A;;FA;;;{sid})")
        };
        win_acl::apply_sddl(path, &sddl, true)?;
        verify_acl_impl(path, false)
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

/// Verifies that `path` is not a symlink and has owner-only permissions with no inherited or non-owner ACEs.
pub fn verify_owner_only_acl(path: &Path) -> Result<(), String> {
    verify_acl_impl(path, false)
}

/// Read-only ACL check for pre-existing parent directories: rejects symlinks, broad/unprivileged
/// principals, and foreign users, while allowing OS privileged accounts (`SYSTEM`, `Administrators`)
/// so Defender, backup, and indexing services are never disrupted.
pub fn verify_parent_dir_acl(path: &Path) -> Result<(), String> {
    verify_acl_impl(path, true)
}

fn verify_acl_impl(path: &Path, allow_system_principals: bool) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("stat failed for {}: {e}", path.display()))?;
    if is_reparse_or_symlink(path) {
        return Err(format!(
            "Refusing symlink/reparse point for sensitive path: {}",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        let _ = meta;
        win_acl::verify_acl(path, allow_system_principals)
    }
    #[cfg(unix)]
    {
        let _ = allow_system_principals;
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "Sensitive file {} has overly permissive mode {mode:o}",
                path.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (meta, path, allow_system_principals);
        Ok(())
    }
}

pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn normalize_canonical_for_compare(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let stripped = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix("//?/"))
        .unwrap_or(&s);
    let mut out = PathBuf::new();
    for c in Path::new(stripped).components() {
        if cfg!(windows) {
            out.push(c.as_os_str().to_string_lossy().to_ascii_lowercase());
        } else {
            out.push(c.as_os_str());
        }
    }
    out
}

fn has_unsafe_path_syntax(raw: &str) -> bool {
    if raw.contains('\0') {
        return true;
    }
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return true;
    }
    if trimmed.ends_with('.') || trimmed.ends_with(' ') {
        return true;
    }
    // Reject NTFS Alternate Data Streams (any ':' after a single Windows drive letter like C:).
    let colon_positions: Vec<usize> = raw.match_indices(':').map(|(i, _)| i).collect();
    if cfg!(windows) {
        for pos in colon_positions {
            if pos != 1 {
                return true;
            }
        }
    } else if !colon_positions.is_empty() {
        return true;
    }
    false
}

/// Validates and resolves an MP4 output path against UNC, device paths, ADS, symlinks/junctions,
/// path traversal, and non-`.mp4` extensions using canonicalized parent directory checks.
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
    if has_unsafe_path_syntax(raw) {
        return Err(
            "Clip out_path rejected (contains NUL, UNC/device prefix, ADS stream, or trailing dot/space)"
                .to_string(),
        );
    }

    let path = PathBuf::from(raw);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(
                "Clip out_path must not contain parent directory traversal ('..')".to_string(),
            );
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

    // Reject symlinks or reparse points on the target or any ancestor (including broken symlinks).
    let mut check_anc: Option<&Path> = Some(&resolved);
    while let Some(cur) = check_anc {
        if is_reparse_or_symlink(cur) {
            return Err("Clip out_path must not traverse symlinks or reparse points".to_string());
        }
        check_anc = cur.parent();
    }

    if allow_arbitrary {
        return Ok(resolved);
    }

    verify_canonical_clip_target(&resolved, managed_dir, extra_allowed_root, allow_arbitrary)?;
    Ok(resolved)
}

/// Canonicalizes the nearest existing ancestor of `target` and verifies it resides under
/// canonicalized `managed_dir` or `extra_allowed_root`.
pub fn verify_canonical_clip_target(
    target: &Path,
    managed_dir: &Path,
    extra_allowed_root: Option<&Path>,
    allow_arbitrary: bool,
) -> Result<(), String> {
    if allow_arbitrary {
        return Ok(());
    }
    let _ = std::fs::create_dir_all(managed_dir);
    let managed_canon = std::fs::canonicalize(managed_dir)
        .map(|p| normalize_canonical_for_compare(&p))
        .unwrap_or_else(|_| normalize_canonical_for_compare(managed_dir));

    let extra_canon = extra_allowed_root.map(|r| {
        std::fs::canonicalize(r)
            .map(|p| normalize_canonical_for_compare(&p))
            .unwrap_or_else(|_| normalize_canonical_for_compare(r))
    });

    let mut ancestor = target;
    let canon_ancestor = loop {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => {
                if is_reparse_or_symlink(ancestor) {
                    return Err("Clip out_path ancestor is a symlink or reparse point".to_string());
                }
                break std::fs::canonicalize(ancestor)
                    .map_err(|e| format!("Failed to canonicalize clip path ancestor: {e}"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(p) = ancestor.parent() else {
                    return Err("Clip out_path has no existing ancestor directory".to_string());
                };
                ancestor = p;
            }
            Err(e) => {
                return Err(format!("Failed to inspect clip path ancestor: {e}"));
            }
        }
    };

    let anc_norm = normalize_canonical_for_compare(&canon_ancestor);
    if anc_norm.starts_with(&managed_canon) {
        return Ok(());
    }
    if let Some(ref extra) = extra_canon {
        if anc_norm.starts_with(extra) {
            return Ok(());
        }
    }

    Err(format!(
        "Clip out_path must stay inside '{}' or temp dir (unless --allow-arbitrary-clip-paths is enabled)",
        managed_dir.display()
    ))
}

const DEFAULT_BLOCKED_EXECUTABLES: &[&str] = &[
    "cmd",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "python",
    "python3",
    "pythonw",
    "py",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "wsl",
    "wslg",
    "certutil",
    "msiexec",
    "curl",
    "wget",
    "bitsadmin",
    "schtasks",
    "at",
    "sc",
    "net",
    "net1",
    "reg",
    "regedit",
    "forfiles",
    "pcalua",
    "ftp",
    "tftp",
    "ssh",
    "scp",
    "sftp",
    "nc",
    "ncat",
    "telnet",
    "java",
    "javaw",
    "dotnet",
    "msbuild",
    "installutil",
    "regasm",
    "regsvcs",
];

fn contains_shell_metachar(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\0' | '\r' | '\n' | ';' | '|' | '&' | '<' | '>' | '`' | '$'
        )
    })
}

/// Resolves an executable command to its canonical absolute path on disk.
pub fn resolve_executable(command: &str) -> Result<PathBuf, String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err("Launch command cannot be empty".to_string());
    }
    if contains_shell_metachar(trimmed) {
        return Err("Launch command contains forbidden shell metacharacters".to_string());
    }
    let has_sep = trimmed.contains('/') || trimmed.contains('\\');
    let p = Path::new(trimmed);
    if trimmed.contains(' ') && !p.is_file() {
        return Err(
            "Launch command must not contain embedded arguments or whitespace (pass arguments via `args` array)"
                .to_string(),
        );
    }

    if has_sep {
        if !p.is_file() {
            return Err(format!("Launch executable not found: '{trimmed}'"));
        }
        return std::fs::canonicalize(p)
            .map_err(|e| format!("Failed to canonicalize executable '{trimmed}': {e}"));
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let mut candidates = vec![trimmed.to_string()];
        if cfg!(windows) && !trimmed.to_ascii_lowercase().ends_with(".exe") {
            candidates.push(format!("{trimmed}.exe"));
        }
        for dir in std::env::split_paths(&path_var) {
            for cand in &candidates {
                let full = dir.join(cand);
                if full.is_file() {
                    if let Ok(canon) = std::fs::canonicalize(&full) {
                        return Ok(canon);
                    }
                }
            }
        }
    }

    Err(format!("Launch executable '{trimmed}' not found on PATH"))
}

/// Fail-closed application launch policy matching **canonical full executable paths**.
pub struct LaunchPolicy {
    allowlist_paths: RwLock<HashSet<PathBuf>>,
    allowlist_display: RwLock<Vec<String>>,
}

impl LaunchPolicy {
    pub fn new(allowlist: Vec<String>) -> Self {
        let mut set = HashSet::new();
        let mut display = Vec::new();
        for entry in allowlist {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(canon) = resolve_executable(trimmed) {
                set.insert(normalize_canonical_for_compare(&canon));
                display.push(canon.to_string_lossy().to_string());
            } else {
                // Keep unresolved explicit full paths normalized so tests/config remain visible.
                let p = PathBuf::from(trimmed);
                if p.is_absolute() {
                    set.insert(normalize_canonical_for_compare(&p));
                    display.push(trimmed.to_string());
                }
            }
        }
        display.sort();
        Self {
            allowlist_paths: RwLock::new(set),
            allowlist_display: RwLock::new(display),
        }
    }

    pub fn allowlist(&self) -> Vec<String> {
        self.allowlist_display.read().clone()
    }

    /// Validates a launch request and returns the verified canonical executable path.
    pub fn check_launch(
        &self,
        command: &str,
        _role: Role,
        authorized_destructive: bool,
    ) -> Result<PathBuf, String> {
        let canon = resolve_executable(command)?;
        let key = normalize_canonical_for_compare(&canon);
        let stem = canon
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if self.allowlist_paths.read().contains(&key) {
            return Ok(canon);
        }

        if DEFAULT_BLOCKED_EXECUTABLES.contains(&stem.as_str()) {
            return Err(format!(
                "Blocked shell/interpreter/LOLBin launch '{}' (resolved to '{}'): not in canonical --launch-allowlist",
                command.trim(),
                canon.display()
            ));
        }

        if !authorized_destructive {
            return Err(format!(
                "Blocked non-allowlisted launch '{}' (resolved to '{}'): requires admin or single-use human approval_token",
                command.trim(),
                canon.display()
            ));
        }

        Ok(canon)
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
    fn rbac_refresh_rotation_revocation_and_single_use_tickets() {
        let store = SessionTokenStore::new(
            "sess1".into(),
            "obs_tok".into(),
            "op_tok".into(),
            "adm_tok".into(),
            "ref_tok".into(),
            60,
            3600,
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
        store
            .issue_ws_ticket("tkt_1".into(), Role::Observer, 30)
            .unwrap();
        assert_eq!(
            store.consume_ws_ticket("tkt_1", Role::Observer),
            Ok(Role::Observer)
        );
        assert_eq!(
            store.consume_ws_ticket("tkt_1", Role::Observer),
            Err(AuthError::Unauthorized)
        );

        // Non-admin refresh rotates obs/op/refresh without affecting admin
        let rem = store
            .refresh_non_admin("ref_tok", "obs_r1".into(), "op_r1".into(), "ref_r1".into())
            .unwrap();
        assert!(rem > 0);
        assert_eq!(
            store.authenticate_bearer(Some("Bearer op_tok"), Role::Operator),
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer op_r1"), Role::Operator),
            Ok(Role::Operator)
        );
        assert_eq!(
            store.authenticate_bearer(Some("Bearer adm_tok"), Role::Admin),
            Ok(Role::Admin)
        );

        // Full rotation invalidates old admin too
        store.rotate(
            "obs_2".into(),
            "op_2".into(),
            "adm_2".into(),
            "ref_2".into(),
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
        assert_eq!(
            store.refresh_non_admin("ref_2", "a".into(), "b".into(), "c".into()),
            Err(AuthError::Unauthorized)
        );
    }

    #[test]
    fn approval_store_binds_hash_and_is_single_use() {
        let store = ApprovalStore::new();
        let previews = vec![ApprovalStepPreview {
            index: 0,
            op: "close_window".into(),
            sensitive: true,
            summary: "close_window app=\"Notepad\"".into(),
            details: serde_json::json!({ "app": "Notepad" }),
        }];
        let req = store
            .request(
                "req_1".into(),
                "hash_abc".into(),
                "close_window app=\"Notepad\"".into(),
                "cleanup".into(),
                previews,
                60,
            )
            .unwrap();
        assert_eq!(req.state, ApprovalState::Pending);
        assert_eq!(req.step_count, 1);
        assert_eq!(req.steps_preview[0].op, "close_window");
        assert_eq!(req.steps_hash, "hash_abc");
        assert_eq!(store.pending_count(), 1);

        let pending = store.list_pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].reason, "cleanup");
        assert_eq!(pending[0].steps_preview[0].details["app"], "Notepad");

        let dec = store.decide("req_1", true, "tok_xyz".into()).unwrap();
        assert_eq!(dec.state, ApprovalState::Approved);
        assert_eq!(dec.steps_hash, "hash_abc");
        assert!(store.consume("tok_xyz", "hash_wrong").is_err());
        assert!(store.consume("tok_xyz", "hash_abc").is_ok());
        // Replay rejected
        assert!(store.consume("tok_xyz", "hash_abc").is_err());
    }

    #[test]
    fn broken_symlink_clip_path_is_rejected() {
        let managed =
            std::env::temp_dir().join(format!("machdive_broken_sym_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&managed);
        std::fs::create_dir_all(&managed).unwrap();
        let dangling_target = std::env::temp_dir().join("machdive_nonexistent_outside_target.mp4");
        let link_path = managed.join("broken_clip.mp4");

        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&dangling_target, &link_path).is_ok();
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&dangling_target, &link_path).is_ok();

        if created {
            assert!(is_reparse_or_symlink(&link_path));
            assert!(validate_clip_path(link_path.to_str(), &managed, None, false).is_err());
            assert!(verify_canonical_clip_target(&link_path, &managed, None, false).is_err());
        }
        let _ = std::fs::remove_dir_all(&managed);
    }

    #[test]
    fn host_origin_and_canonical_clip_path_validation() {
        assert!(validate_host_header(Some("127.0.0.1:17420"), 17420));
        assert!(validate_host_header(Some("localhost:17420"), 17420));
        assert!(!validate_host_header(Some("evil.example:17420"), 17420));
        assert!(!validate_host_header(None, 17420));

        assert!(validate_origin_header(None, 17420));
        assert!(validate_origin_header(
            Some("http://127.0.0.1:17420"),
            17420
        ));
        assert!(!validate_origin_header(Some("https://evil.example"), 17420));

        let managed = std::env::temp_dir().join("machdive_test_clips_v3");
        let _ = std::fs::create_dir_all(&managed);
        assert!(validate_clip_path(None, &managed, None, false).is_ok());
        assert!(validate_clip_path(Some("../escape.mp4"), &managed, None, false).is_err());
        assert!(validate_clip_path(Some("bad.exe"), &managed, None, false).is_err());
        assert!(validate_clip_path(Some(r"\\server\share\x.mp4"), &managed, None, false).is_err());
        assert!(validate_clip_path(Some(r"\\?\C:\temp\x.mp4"), &managed, None, false).is_err());
        assert!(validate_clip_path(Some("clip.mp4:ads"), &managed, None, false).is_err());
        let ok_p = managed.join("good.mp4");
        assert!(validate_clip_path(ok_p.to_str(), &managed, None, false).is_ok());
        let _ = std::fs::remove_dir_all(&managed);
    }

    #[test]
    fn token_bucket_rate_limiter_enforces_burst() {
        let lim = TokenBucketLimiter::new();
        assert!(lim.check("operator:/act", 10.0, 2.0).is_ok());
        assert!(lim.check("operator:/act", 10.0, 2.0).is_ok());
        assert!(lim.check("operator:/act", 10.0, 2.0).is_err());
        // Different client key has its own independent bucket
        assert!(lim.check("admin:/act", 10.0, 2.0).is_ok());
    }

    #[test]
    fn launch_policy_rejects_args_shells_and_fake_basename() {
        let empty = LaunchPolicy::new(vec![]);
        assert!(empty
            .check_launch("cmd /c calc", Role::Admin, true)
            .is_err());
        assert!(empty.check_launch("python", Role::Admin, true).is_err());
        assert!(empty.check_launch("powershell", Role::Admin, true).is_err());

        // Fake executable sharing basename must not match an allowlisted path.
        let temp_dir = std::env::temp_dir().join("machdive_launch_test_v3");
        let _ = std::fs::create_dir_all(&temp_dir);
        let real_bin = temp_dir.join("allowed_app.exe");
        let fake_sub = temp_dir.join("evil");
        let _ = std::fs::create_dir_all(&fake_sub);
        let fake_bin = fake_sub.join("allowed_app.exe");
        std::fs::write(&real_bin, b"stub").unwrap();
        std::fs::write(&fake_bin, b"stub").unwrap();

        let policy = LaunchPolicy::new(vec![real_bin.to_string_lossy().to_string()]);
        assert!(policy
            .check_launch(&real_bin.to_string_lossy(), Role::Operator, false)
            .is_ok());
        assert!(policy
            .check_launch(&fake_bin.to_string_lossy(), Role::Operator, false)
            .is_err());
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn approval_store_rejects_truncated_preview() {
        let store = ApprovalStore::new();
        let truncated_preview = vec![ApprovalStepPreview {
            index: 0,
            op: "paste".to_string(),
            sensitive: true,
            summary: "paste truncated".to_string(),
            details: serde_json::json!({
                "text": "partial...",
                "text_len": 5000,
                "truncated": true
            }),
        }];
        store
            .request(
                "req_trunc".to_string(),
                sha256_hex(b"steps"),
                "paste truncated".to_string(),
                "unit test".to_string(),
                truncated_preview,
                60,
            )
            .unwrap();

        let err = store
            .decide("req_trunc", true, "tok_should_not_issue".to_string())
            .unwrap_err();
        assert!(err.contains("truncated"));

        // Must stay Pending after rejected approval attempt, and Deny must still succeed.
        let st = store.status("req_trunc").unwrap();
        assert_eq!(st.state, ApprovalState::Pending);
        assert!(st.approval_token.is_none());

        let denied = store.decide("req_trunc", false, String::new()).unwrap();
        assert_eq!(denied.state, ApprovalState::Denied);
        assert!(denied.approval_token.is_none());
    }

    #[test]
    fn prepared_session_swap_commits_rejects_stale_epoch_and_rolls_back() {
        let store = SessionTokenStore::new(
            "sid".into(),
            "obs_1".into(),
            "op_1".into(),
            "adm_1".into(),
            "ref_1".into(),
            3600,
            7200,
        );
        let (swap_a, _, _) = store
            .prepare_refresh("ref_1", "obs_a".into(), "op_a".into(), "ref_a".into())
            .unwrap();
        let (swap_b, _, _) = store
            .prepare_refresh("ref_1", "obs_b".into(), "op_b".into(), "ref_b".into())
            .unwrap();
        // Original tokens remain valid prior to commit.
        assert_eq!(
            store
                .authenticate_bearer(Some("Bearer op_1"), Role::Operator)
                .unwrap(),
            Role::Operator
        );
        let (_, snap) = store.commit_prepared(swap_a).unwrap();
        assert!(store.commit_prepared(swap_b).is_err());
        assert_eq!(
            store
                .authenticate_bearer(Some("Bearer op_a"), Role::Operator)
                .unwrap(),
            Role::Operator
        );
        assert!(store
            .authenticate_bearer(Some("Bearer op_1"), Role::Operator)
            .is_err());
        // Rollback restores original credentials cleanly.
        store.rollback(snap);
        assert_eq!(
            store
                .authenticate_bearer(Some("Bearer op_1"), Role::Operator)
                .unwrap(),
            Role::Operator
        );
        assert!(store
            .authenticate_bearer(Some("Bearer op_a"), Role::Operator)
            .is_err());
    }

    #[test]
    fn approval_ed25519_verification_and_physical_attestation() {
        let kp = crate::crypto::Ed25519Keypair::generate();
        let store = ApprovalStore::new();
        store.set_approval_verifier(Some(kp.verifier()));
        store.set_require_physical_approval(true);
        assert!(store.has_approval_verifier());
        assert!(store.requires_physical_approval());

        let fp = sha256_hex(b"sensitive_batch");
        store
            .request(
                "req_sig".to_string(),
                fp.clone(),
                "close window".to_string(),
                "unit test".to_string(),
                vec![],
                60,
            )
            .unwrap();

        // Missing signature must fail closed.
        assert!(store
            .decide_verified("req_sig", true, "tok1".into(), "sid1", None, true)
            .is_err());

        // Wrong signing key must fail closed.
        let other = crate::crypto::Ed25519Keypair::generate();
        let msg = crate::crypto::approval_signing_message("sid1", "req_sig", &fp);
        let bad_sig = other.sign_hex(&msg);
        assert!(store
            .decide_verified("req_sig", true, "tok1".into(), "sid1", Some(&bad_sig), true)
            .is_err());

        // Valid signature succeeds and records flags.
        let good_sig = kp.sign_hex(&msg);
        let approved = store
            .decide_verified(
                "req_sig",
                true,
                "tok_ok".into(),
                "sid1",
                Some(&good_sig),
                true,
            )
            .unwrap();
        assert_eq!(approved.state, ApprovalState::Approved);
        assert!(approved.signature_verified);
        assert!(approved.physical_approved);

        // Physical approval attestation is single-use and expires after max_age_ms.
        store.record_physical_approve(10_000);
        assert!(!store.consume_physical_approve(30_000, 15_000));
        store.record_physical_approve(10_000);
        assert!(store.consume_physical_approve(12_000, 15_000));
        assert!(!store.consume_physical_approve(12_100, 15_000));

        // Physical deny cancels the oldest pending approval.
        store
            .request(
                "req_deny".to_string(),
                fp,
                "deny me".to_string(),
                "unit test".to_string(),
                vec![],
                60,
            )
            .unwrap();
        assert_eq!(store.deny_oldest_pending().as_deref(), Some("req_deny"));
        assert_eq!(
            store.status("req_deny").unwrap().state,
            ApprovalState::Denied
        );
    }

    #[cfg(windows)]
    #[test]
    fn native_win32_acl_restrict_verify_and_detect_tamper() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_native_acl_{}_{}",
            std::process::id(),
            current_windows_sid().unwrap().len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret.bin");
        std::fs::write(&file, b"secret").unwrap();

        restrict_owner_only(&file, false).unwrap();
        assert!(verify_owner_only_acl(&file).is_ok());

        test_grant_broad_read_acl(&file).unwrap();
        assert!(verify_owner_only_acl(&file).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h2_epoch_change_clears_approvals_latch_and_rejects_old_tokens() {
        let tokens = SessionTokenStore::new(
            "sid".into(),
            "obs1".into(),
            "op1".into(),
            "adm1".into(),
            "ref1".into(),
            3600,
            7200,
        );
        let e1 = tokens.token_epoch();
        let approvals = ApprovalStore::new();
        approvals.record_physical_approve(1_000);
        approvals
            .request_with_epoch(
                "req_ep1".into(),
                "hash1".into(),
                "sum".into(),
                "reason".into(),
                Vec::new(),
                60,
                e1,
            )
            .unwrap();
        let decided = approvals
            .decide("req_ep1", true, "atok_ep1".into())
            .unwrap();
        let tok = decided.approval_token.unwrap();
        assert!(approvals
            .verify_unconsumed_in_epoch(&tok, "hash1", e1)
            .is_ok());
        assert!(approvals
            .verify_unconsumed_in_epoch(&tok, "hash1", e1 + 1)
            .is_err());

        let cleared = approvals.clear_all_for_epoch_change();
        assert_eq!(cleared, 1);
        assert!(!approvals.consume_physical_approve(1_500, 15_000));
        assert!(approvals
            .verify_unconsumed_in_epoch(&tok, "hash1", e1)
            .is_err());

        tokens.revoke_all();
        assert!(tokens.token_epoch() > e1);
        assert!(tokens.matches_revoked_admin(Some("Bearer adm1")));
        assert!(!tokens.matches_revoked_admin(Some("Bearer op1")));
    }

    #[test]
    fn h5_physical_approval_bound_to_displayed_request_and_summary() {
        let store = ApprovalStore::new();
        assert_eq!(
            store.physical_approval_policy(),
            PhysicalApprovalPolicy::DefaultSensitive
        );
        // Y with nothing displayed MUST record no latch.
        assert!(store.record_physical_approve_for_displayed(1_000).is_none());

        store
            .request_with_epoch(
                "req_a".into(),
                "fp_a".into(),
                "sum A".into(),
                "r".into(),
                Vec::new(),
                60,
                1,
            )
            .unwrap();
        store.set_request_binding("req_a", "sh_a".into(), true);
        store
            .request_with_epoch(
                "req_b".into(),
                "fp_b".into(),
                "sum B".into(),
                "r".into(),
                Vec::new(),
                60,
                1,
            )
            .unwrap();
        store.set_request_binding("req_b", "sh_b".into(), true);

        // Display A, press Y for A -> attempting to approve B MUST fail!
        store.set_displayed_request("req_a", "sh_a", "fp_a", 60_000);
        assert_eq!(
            store.record_physical_approve_for_displayed(2_000),
            Some(("req_a".into(), "sh_a".into()))
        );
        assert!(!store.consume_physical_approve_bound("req_b", "sh_b", "fp_b", 3_000, 15_000));

        // Latch is single-use and cleared on mismatch; re-latch A then switch display to B -> latch cleared!
        assert_eq!(
            store.record_physical_approve_for_displayed(4_000),
            Some(("req_a".into(), "sh_a".into()))
        );
        store.set_displayed_request("req_b", "sh_b", "fp_b", 60_000);
        assert!(!store.consume_physical_approve_bound("req_a", "sh_a", "fp_a", 5_000, 15_000));

        // Press Y for B, wait > 15s -> denied!
        store.record_physical_approve_for_displayed(10_000);
        assert!(!store.consume_physical_approve_bound("req_b", "sh_b", "fp_b", 26_000, 15_000));

        // Press Y for B, approve B within 15s with matching summary & steps hash -> succeeds!
        store.record_physical_approve_for_displayed(30_000);
        assert!(store.consume_physical_approve_bound("req_b", "sh_b", "fp_b", 35_000, 15_000));
    }

    #[test]
    fn h2_rollback_cannot_undo_revoke_and_revoke_is_terminal() {
        let store = SessionTokenStore::new(
            "sid_h2".into(),
            "obs_1".into(),
            "op_1".into(),
            "adm_1".into(),
            "ref_1".into(),
            3600,
            7200,
        );
        let (swap, _, _) = store.prepare_rotate(
            "obs_2".into(),
            "op_2".into(),
            "adm_2".into(),
            "ref_2".into(),
            3600,
        );
        let (_rem, snap) = store.commit_prepared(swap).unwrap();

        // Interleave: revoke happens AFTER commit, BEFORE rollback.
        store.revoke_all();
        assert!(store.is_revoked());

        // Rollback MUST be a no-op and MUST NOT undo the revoke!
        store.rollback(snap);
        assert!(store.is_revoked(), "rollback MUST NOT undo a revoke");
        assert!(store
            .authenticate_bearer(Some("Bearer adm_1"), Role::Admin)
            .is_err());
        assert!(store
            .authenticate_bearer(Some("Bearer op_1"), Role::Operator)
            .is_err());
        assert!(store
            .authenticate_bearer(Some("Bearer adm_2"), Role::Admin)
            .is_err());
        assert!(store
            .authenticate_bearer(Some("Bearer op_2"), Role::Operator)
            .is_err());
    }
}
