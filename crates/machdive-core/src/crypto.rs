//! Hybrid cryptography helpers for MachDive v3.2.5.
//!
//! SHA-256 remains the fast integrity hash for action batch fingerprints,
//! idempotency keys, WAL hash chaining, and release tree digests.
//! Ed25519 provides asymmetric signing & verification for:
//! - Human approval decisions (`machdive-approval-v1:{session_id}:{request_id}:{steps_hash}`)
//! - Signed `--strict-audit` WAL records
//! - Release & benchmark artifact signatures (`machdive-file-v1:{sha256_hex}`)

use crate::security::{create_owner_only_file, sha256_hex, verify_owner_only_acl};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_fixed<const N: usize>(hex: &str, label: &str) -> Result<[u8; N], String> {
    let clean = hex.trim();
    if clean.len() != N * 2 {
        return Err(format!(
            "Invalid {label} hex length: expected {} hex chars, got {}",
            N * 2,
            clean.len()
        ));
    }
    let mut out = [0u8; N];
    let raw = clean.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(raw[i * 2])
            .ok_or_else(|| format!("Invalid hex character in {label} at offset {}", i * 2))?;
        let lo = hex_nibble(raw[i * 2 + 1])
            .ok_or_else(|| format!("Invalid hex character in {label} at offset {}", i * 2 + 1))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Ed25519 signing keypair whose secret seed is zeroized on drop.
pub struct Ed25519Keypair {
    signing_key: SigningKey,
}

impl Ed25519Keypair {
    /// Generates a fresh cryptographically random Ed25519 keypair.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).expect("OS CSPRNG unavailable for Ed25519 keygen");
        let signing_key = SigningKey::from_bytes(&seed);
        Self { signing_key }
    }

    /// Loads an Ed25519 keypair from a 32-byte (64-char) hex seed string.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, String> {
        let seed = Zeroizing::new(decode_hex_fixed::<32>(seed_hex, "Ed25519 seed")?);
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(Self { signing_key })
    }

    /// Loads an Ed25519 keypair from a seed file containing 64 hex chars.
    pub fn from_seed_file(path: &Path) -> Result<Self, String> {
        let content = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("Failed to read Ed25519 key file {}: {e}", path.display()))?,
        );
        Self::from_seed_hex(&content)
    }

    /// Atomically creates `path` with strict owner-only ACLs BEFORE writing the 32-byte hex seed.
    /// Refuses to overwrite an existing file (Item 9).
    pub fn write_seed_file_secure(&self, path: &Path) -> Result<(), String> {
        self.write_seed_file_inner(path, false, |_| {})
    }

    /// Atomically replaces `path` with a newly created owner-only seed file (requires explicit `--force`).
    pub fn write_seed_file_secure_force(&self, path: &Path) -> Result<(), String> {
        self.write_seed_file_inner(path, true, |_| {})
    }

    #[cfg(test)]
    pub(crate) fn write_seed_file_secure_with_hook(
        &self,
        path: &Path,
        force: bool,
        after_create: impl FnOnce(&Path),
    ) -> Result<(), String> {
        self.write_seed_file_inner(path, force, after_create)
    }

    fn write_seed_file_inner(
        &self,
        path: &Path,
        force: bool,
        after_create: impl FnOnce(&Path),
    ) -> Result<(), String> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create key dir {}: {e}", parent.display()))?;
            }
        }
        let seed_bytes = Zeroizing::new(self.signing_key.to_bytes());
        let seed_hex = Zeroizing::new(encode_hex(&*seed_bytes));

        if !force {
            let mut file = create_owner_only_file(path).map_err(|e| {
                format!(
                    "Refusing to write key file {} (pass --force to overwrite): {e}",
                    path.display()
                )
            })?;
            after_create(path);
            let write_res = file
                .write_all(seed_hex.as_bytes())
                .and_then(|()| file.sync_all());
            drop(file);
            if let Err(e) = write_res {
                let _ = std::fs::remove_file(path);
                return Err(format!(
                    "Failed to write Ed25519 key file {}: {e}",
                    path.display()
                ));
            }
            verify_owner_only_acl(path)?;
            return Ok(());
        }

        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("key");
        let tmp_path = parent.join(format!(
            ".{name}.tmp.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut file = create_owner_only_file(&tmp_path)?;
        after_create(&tmp_path);
        let write_res = file
            .write_all(seed_hex.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to write temp Ed25519 key file {}: {e}",
                tmp_path.display()
            ));
        }
        if let Err(e) = verify_owner_only_acl(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows::core::PCWSTR;
            use windows::Win32::Storage::FileSystem::{
                MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            };
            let src_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
            let dst_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let mv_res = unsafe {
                MoveFileExW(
                    PCWSTR(src_w.as_ptr()),
                    PCWSTR(dst_w.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if let Err(e) = mv_res {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!(
                    "Failed to atomically replace key file {}: {e}",
                    path.display()
                ));
            }
        }
        #[cfg(not(windows))]
        {
            if let Err(e) = std::fs::rename(&tmp_path, path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!(
                    "Failed to atomically replace key file {}: {e}",
                    path.display()
                ));
            }
        }
        verify_owner_only_acl(path)?;
        Ok(())
    }

    /// Returns the 32-byte public key as lowercase hex (64 chars).
    pub fn public_key_hex(&self) -> String {
        encode_hex(self.signing_key.verifying_key().as_bytes())
    }

    /// Returns a matching verifier bound to this keypair's public key.
    pub fn verifier(&self) -> Ed25519Verifier {
        Ed25519Verifier {
            verifying_key: self.signing_key.verifying_key(),
        }
    }

    /// Signs `msg` and returns the 64-byte Ed25519 signature as lowercase hex (128 chars).
    pub fn sign_hex(&self, msg: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(msg);
        encode_hex(&sig.to_bytes())
    }
}

/// Public-key-only Ed25519 signature verifier.
#[derive(Clone, Debug)]
pub struct Ed25519Verifier {
    verifying_key: VerifyingKey,
}

impl Ed25519Verifier {
    /// Parses a 32-byte (64-char) lowercase/uppercase hex Ed25519 public key.
    pub fn from_hex(pubkey_hex: &str) -> Result<Self, String> {
        let bytes = decode_hex_fixed::<32>(pubkey_hex, "Ed25519 public key")?;
        let verifying_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| format!("Invalid Ed25519 public key: {e}"))?;
        Ok(Self { verifying_key })
    }

    /// Loads an Ed25519 public key either directly from a 64-char hex string or from a file path.
    pub fn from_hex_or_file(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Self::from_hex(trimmed);
        }
        let path = Path::new(trimmed);
        if path.is_file() {
            let content = std::fs::read_to_string(path).map_err(|e| {
                format!(
                    "Failed to read Ed25519 public key file {}: {e}",
                    path.display()
                )
            })?;
            return Self::from_hex(&content);
        }
        Err(format!(
            "Invalid Ed25519 public key spec (expected 64-char hex or existing file path): {trimmed}"
        ))
    }

    /// Returns the 32-byte public key as lowercase hex (64 chars).
    pub fn public_key_hex(&self) -> String {
        encode_hex(self.verifying_key.as_bytes())
    }

    /// Strictly verifies a 64-byte (128-char hex) Ed25519 signature over `msg`.
    pub fn verify_hex(&self, msg: &[u8], sig_hex: &str) -> Result<(), String> {
        let sig_bytes = decode_hex_fixed::<64>(sig_hex, "Ed25519 signature")?;
        let signature = Signature::from_bytes(&sig_bytes);
        self.verifying_key
            .verify_strict(msg, &signature)
            .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
    }
}

/// Canonical domain-separated message signed by a human approver for an action batch.
pub fn approval_signing_message(session_id: &str, request_id: &str, steps_hash: &str) -> Vec<u8> {
    format!("machdive-approval-v1:{session_id}:{request_id}:{steps_hash}").into_bytes()
}

/// Domain-separated SHA-256 hash chain link for `--strict-audit` WAL records.
pub fn wal_record_hash(prev_hash: &str, canonical_payload: &str) -> String {
    let input = format!("{prev_hash}|{canonical_payload}");
    sha256_hex(input.as_bytes())
}

/// Computes lowercase hex SHA-256 digest of a file using streaming reads.
pub fn file_sha256_hex(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open {} for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read {} for hashing: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex(&hasher.finalize()))
}

/// Signs a file's streaming SHA-256 digest with a domain separator (`machdive-file-v1:`).
pub fn sign_file_hex(keypair: &Ed25519Keypair, path: &Path) -> Result<String, String> {
    let digest_hex = file_sha256_hex(path)?;
    let msg = format!("machdive-file-v1:{digest_hex}");
    Ok(keypair.sign_hex(msg.as_bytes()))
}

/// Verifies an Ed25519 signature over a file's streaming SHA-256 digest.
pub fn verify_file_hex(
    verifier: &Ed25519Verifier,
    path: &Path,
    sig_hex: &str,
) -> Result<(), String> {
    let digest_hex = file_sha256_hex(path)?;
    let msg = format!("machdive-file-v1:{digest_hex}");
    verifier.verify_hex(msg.as_bytes(), sig_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_keygen_sign_verify_roundtrip() {
        let kp = Ed25519Keypair::generate();
        let pub_hex = kp.public_key_hex();
        assert_eq!(pub_hex.len(), 64);

        let msg = approval_signing_message("sess123", "req456", "deadbeef");
        let sig = kp.sign_hex(&msg);
        assert_eq!(sig.len(), 128);

        let verifier = Ed25519Verifier::from_hex(&pub_hex).unwrap();
        assert!(verifier.verify_hex(&msg, &sig).is_ok());

        // Tampered message must fail.
        let bad_msg = approval_signing_message("sess123", "req456", "deadbeee");
        assert!(verifier.verify_hex(&bad_msg, &sig).is_err());

        // Wrong public key must fail.
        let other = Ed25519Keypair::generate();
        assert!(other.verifier().verify_hex(&msg, &sig).is_err());

        // Malformed hex must fail.
        assert!(verifier.verify_hex(&msg, "not-hex").is_err());
        assert!(Ed25519Verifier::from_hex("1234").is_err());
    }

    #[test]
    fn item9_key_file_created_owner_only_before_write_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "machdive_item9_key_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key_path = dir.join("audit.key");
        let kp1 = Ed25519Keypair::generate();
        let kp2 = Ed25519Keypair::generate();

        let mut hook_ran = false;
        kp1.write_seed_file_secure_with_hook(&key_path, false, |p| {
            hook_ran = true;
            assert_eq!(
                std::fs::metadata(p).unwrap().len(),
                0,
                "hook must inspect file BEFORE any seed bytes are written"
            );
            verify_owner_only_acl(p)
                .expect("key file must already have owner-only ACL at 0 bytes");
        })
        .unwrap();
        assert!(hook_ran);
        let original = std::fs::read_to_string(&key_path).unwrap();

        // Refuses overwrite without --force.
        assert!(
            kp2.write_seed_file_secure(&key_path).is_err(),
            "write_seed_file_secure must refuse overwriting existing key file"
        );
        assert_eq!(
            std::fs::read_to_string(&key_path).unwrap(),
            original,
            "existing key file contents must remain untouched"
        );

        // --force replaces atomically with owner-only ACL.
        kp2.write_seed_file_secure_force(&key_path).unwrap();
        assert_ne!(std::fs::read_to_string(&key_path).unwrap(), original);
        verify_owner_only_acl(&key_path).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ed25519_file_sign_verify_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("machdive_crypto_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let artifact = dir.join("manifest.json");
        let key_path = dir.join("signing.key");
        let pub_path = dir.join("signing.pub");
        std::fs::write(&artifact, b"{\"ok\":true,\"version\":\"3.2.5\"}").unwrap();

        let kp = Ed25519Keypair::generate();
        kp.write_seed_file_secure(&key_path).unwrap();
        std::fs::write(&pub_path, kp.public_key_hex()).unwrap();

        let loaded_kp = Ed25519Keypair::from_seed_file(&key_path).unwrap();
        let sig = sign_file_hex(&loaded_kp, &artifact).unwrap();
        let verifier = Ed25519Verifier::from_hex_or_file(pub_path.to_str().unwrap()).unwrap();
        assert!(verify_file_hex(&verifier, &artifact, &sig).is_ok());

        std::fs::write(&artifact, b"{\"ok\":false,\"version\":\"3.2.5\"}").unwrap();
        assert!(verify_file_hex(&verifier, &artifact, &sig).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_record_hash_chains_deterministically() {
        let h0 = "0".repeat(64);
        let h1 = wal_record_hash(&h0, "payload-1");
        let h2 = wal_record_hash(&h1, "payload-2");
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h2);
        assert_eq!(h1, wal_record_hash(&h0, "payload-1"));
        assert_ne!(h2, wal_record_hash(&h0, "payload-2"));
    }
}
