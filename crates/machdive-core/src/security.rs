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

/// Deterministic SHA-256 hex digest binding a human approval token to the exact action batch.
pub fn steps_fingerprint(steps: &[ActionStep]) -> String {
    let serialized = serde_json::to_vec(steps).unwrap_or_default();
    sha256_hex(&serialized)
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
    revoked: bool,
    ws_tickets: HashMap<String, WsTicket>,
}

/// Zeroizing rollback snapshot captured atomically during `commit_prepared`.
pub struct TokenSnapshot {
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
    revoked: bool,
}

/// Prepared, uncommitted session token swap enabling failure-atomic persistence before commit.
pub struct PreparedSessionSwap {
    expected_epoch: u64,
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

    pub fn max_session_expires_in_secs(&self) -> u64 {
        let st = self.inner.read();
        if st.revoked {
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
        self.inner.read().revoked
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
            if st.revoked || now >= st.max_session_expires_at {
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
            if st.revoked || now >= st.max_session_expires_at {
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
        if st.revoked || now >= st.max_session_expires_at {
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

    /// Atomically commits a prepared token swap if `token_epoch` has not changed.
    /// Returns `(expires_in_secs, rollback_snapshot)` so callers can revert on downstream failures.
    pub fn commit_prepared(
        &self,
        swap: PreparedSessionSwap,
    ) -> Result<(u64, TokenSnapshot), AuthError> {
        let mut st = self.inner.write();
        let now = Instant::now();
        if st.token_epoch != swap.expected_epoch {
            return Err(AuthError::Unauthorized);
        }
        if !swap.reset_max_window && (st.revoked || now >= st.max_session_expires_at) {
            return Err(AuthError::Unauthorized);
        }

        let obs_rate_id = short_bearer_rate_id(&swap.observer_token);
        let op_rate_id = short_bearer_rate_id(&swap.operator_token);
        let adm_rate_id = swap
            .admin_token
            .as_ref()
            .map(|a| short_bearer_rate_id(a))
            .unwrap_or_else(|| st.admin_rate_id.clone());

        let snapshot = TokenSnapshot {
            observer_token: std::mem::replace(&mut st.observer_token, swap.observer_token),
            operator_token: std::mem::replace(&mut st.operator_token, swap.operator_token),
            admin_token: if let Some(new_adm) = swap.admin_token {
                std::mem::replace(&mut st.admin_token, new_adm)
            } else {
                Zeroizing::new((*st.admin_token).clone())
            },
            refresh_token: std::mem::replace(&mut st.refresh_token, swap.refresh_token),
            observer_rate_id: std::mem::replace(&mut st.observer_rate_id, obs_rate_id),
            operator_rate_id: std::mem::replace(&mut st.operator_rate_id, op_rate_id),
            admin_rate_id: std::mem::replace(&mut st.admin_rate_id, adm_rate_id),
            issued_at_unix: st.issued_at_unix,
            expires_at: st.expires_at,
            max_session_expires_at: st.max_session_expires_at,
            ttl_secs: st.ttl_secs,
            revoked: st.revoked,
        };

        let ttl = swap.ttl_secs.max(5);
        st.ttl_secs = ttl;
        st.issued_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if swap.reset_max_window {
            st.max_session_expires_at = now + Duration::from_secs(st.max_session_secs.max(ttl));
            st.expires_at = now + Duration::from_secs(ttl);
            st.revoked = false;
        } else {
            st.expires_at = (now + Duration::from_secs(ttl)).min(st.max_session_expires_at);
        }
        st.token_epoch = st.token_epoch.wrapping_add(1);
        st.ws_tickets.clear();
        Ok((
            st.expires_at.saturating_duration_since(now).as_secs(),
            snapshot,
        ))
    }

    /// Restores a previously committed `TokenSnapshot` (used if post-commit WAL finalization fails).
    pub fn rollback(&self, snapshot: TokenSnapshot) {
        let mut st = self.inner.write();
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
        st.revoked = snapshot.revoked;
        st.token_epoch = st.token_epoch.wrapping_add(1);
        st.ws_tickets.clear();
    }

    /// Read-only verification of `refresh_token` without mutating session state.
    pub fn verify_refresh_token(&self, presented_refresh: &str) -> Result<(), AuthError> {
        if presented_refresh.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let st = self.inner.read();
        let now = Instant::now();
        if st.revoked || now >= st.max_session_expires_at {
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
        if st.revoked || now >= st.max_session_expires_at {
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
        if st.revoked || now >= st.max_session_expires_at {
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
        if st.revoked || now >= st.max_session_expires_at {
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
        st.revoked = false;
        st.ws_tickets.clear();
    }

    /// Immediately revokes all tokens and live WS tickets for this session.
    pub fn revoke_all(&self) {
        let mut st = self.inner.write();
        st.revoked = true;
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
}

/// Out-of-band single-use human approval store binding approvals to exact SHA-256 action hashes.
pub struct ApprovalStore {
    inner: RwLock<HashMap<String, ApprovalRecord>>,
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    fn prune(map: &mut HashMap<String, ApprovalRecord>, now: Instant) {
        map.retain(|_, r| r.expires_at > now && r.state != ApprovalState::Consumed);
    }

    pub fn request(
        &self,
        request_id: String,
        steps_hash: String,
        summary: String,
        reason: String,
        steps_preview: Vec<ApprovalStepPreview>,
        ttl_secs: u64,
    ) -> Result<PendingApprovalView, String> {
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
            rec.state = ApprovalState::Approved;
            rec.expires_at = now + Duration::from_secs(60);
            rec.token = Some(Zeroizing::new(new_token));
        } else {
            rec.state = ApprovalState::Denied;
            rec.token = None;
        }
        Ok(ApprovalStatusView {
            request_id: rec.request_id.clone(),
            steps_hash: rec.steps_hash.clone(),
            state: rec.state,
            expires_in_secs: rec.expires_at.saturating_duration_since(now).as_secs(),
            approval_token: rec.token.as_ref().map(|t| (**t).clone()),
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
        })
    }

    /// Read-only check that an approval token is valid, approved, unexpired, and matches `expected_steps_hash`.
    /// Call before durable write-ahead audit `INTENT` so a failed audit write never consumes the token.
    pub fn verify_unconsumed(
        &self,
        approval_token: &str,
        expected_steps_hash: &str,
    ) -> Result<(), String> {
        if approval_token.is_empty() {
            return Err("Empty approval_token".to_string());
        }
        let map = self.inner.read();
        let now = Instant::now();
        let mut matched_hash: Option<String> = None;
        for rec in map.values() {
            if rec.state == ApprovalState::Approved && rec.expires_at > now {
                if let Some(ref tok) = rec.token {
                    if ct_eq(approval_token.as_bytes(), tok.as_bytes()) {
                        matched_hash = Some(rec.steps_hash.clone());
                    }
                }
            }
        }
        let Some(steps_hash) = matched_hash else {
            return Err("Invalid, expired, or already-used approval_token".to_string());
        };
        if !ct_eq(expected_steps_hash.as_bytes(), steps_hash.as_bytes()) {
            return Err("approval_token does not match the submitted action steps".to_string());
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

    /// Atomically consumes a single-use approval token if it matches `expected_steps_hash`.
    pub fn consume(&self, approval_token: &str, expected_steps_hash: &str) -> Result<(), String> {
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
        if !ct_eq(expected_steps_hash.as_bytes(), rec.steps_hash.as_bytes()) {
            return Err("approval_token does not match the submitted action steps".to_string());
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
fn current_windows_identity() -> Result<(String, String), String> {
    use std::os::windows::process::CommandExt;
    use std::sync::OnceLock;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    static CACHED_ID: OnceLock<Result<(String, String), String>> = OnceLock::new();
    CACHED_ID
        .get_or_init(|| {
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
        })
        .clone()
}

/// Returns the current Windows user SID string (cached once per process).
#[cfg(windows)]
pub fn current_windows_sid() -> Result<String, String> {
    current_windows_identity().map(|(_, sid)| sid)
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
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let (_account, sid) = current_windows_identity()?;
        let grant = if is_dir {
            format!("*{sid}:(OI)(CI)(F)")
        } else {
            format!("*{sid}:(F)")
        };
        let mut cmd = std::process::Command::new("icacls");
        cmd.arg(path).arg("/inheritance:r");
        // Explicitly remove common broad/built-in principals that may exist as non-inherited ACEs
        // (e.g. NT AUTHORITY\SYSTEM or BUILTIN\Administrators on CI runners / shared temp roots).
        for remove_sid in [
            "S-1-1-0",      // Everyone
            "S-1-5-11",     // Authenticated Users
            "S-1-5-32-545", // BUILTIN\Users
            "S-1-5-32-544", // BUILTIN\Administrators
            "S-1-5-18",     // NT AUTHORITY\SYSTEM
            "S-1-3-0",      // CREATOR OWNER
            "S-1-3-4",      // OWNER RIGHTS
        ] {
            if !sid.eq_ignore_ascii_case(remove_sid) {
                cmd.args(["/remove", &format!("*{remove_sid}")]);
            }
        }
        let out = cmd
            .args(["/grant:r", &grant])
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
            if !allow_system_principals && trimmed.contains("(I)") {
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
                    | "nt authority\\interactive"
                    | "interactive"
                    | "s-1-1-0"
                    | "s-1-5-32-545"
                    | "s-1-5-11"
                    | "s-1-5-4"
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
            } else if allow_system_principals
                && matches!(
                    principal.as_str(),
                    "nt authority\\system"
                        | "system"
                        | "s-1-5-18"
                        | "builtin\\administrators"
                        | "administrators"
                        | "s-1-5-32-544"
                        | "owner rights"
                        | "s-1-3-4"
                )
            {
                continue;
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
}
