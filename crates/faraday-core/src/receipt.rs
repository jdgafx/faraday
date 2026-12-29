use crate::error::{FaradayError, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedReceipt {
    pub timestamp: String,
    pub session_id: String,
    pub event_type: String,
    pub actor_tool: String,
    pub target: String,
    pub decision: String,
    pub reason: String,
    pub sha256_payload: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UnsignedReceiptPayload<'a> {
    timestamp: &'a str,
    session_id: &'a str,
    event_type: &'a str,
    actor_tool: &'a str,
    target: &'a str,
    decision: &'a str,
    reason: &'a str,
    sha256_payload: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub total_receipts: usize,
    pub valid_receipts: usize,
    pub invalid_receipts: usize,
    pub errors: Vec<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn read_existing_signing_key(key_path: &Path) -> Result<SigningKey> {
    let hex_str = fs::read_to_string(key_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to read signing key: {e}")))?;
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FaradayError::fail_closed(format!("invalid signing key hex: {e}")))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| FaradayError::fail_closed("signing key must be exactly 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Load existing Ed25519 signing key from `<faraday_home>/keys/signing.key`, or generate a new one (0600).
pub fn load_or_create_signing_key(faraday_home: &Path) -> Result<SigningKey> {
    let key_dir = faraday_home.join("keys");
    let key_path = key_dir.join("signing.key");
    if key_path.exists() {
        return read_existing_signing_key(&key_path);
    }

    fs::create_dir_all(&key_dir)
        .map_err(|e| FaradayError::fail_closed(format!("failed to create key dir: {e}")))?;
    let key = SigningKey::generate(&mut OsRng);
    let key_hex = hex::encode(key.to_bytes());
    let mut nonce = [0u8; 8];
    OsRng.fill_bytes(&mut nonce);
    let tmp_path = key_dir.join(format!(
        ".signing.key.tmp.{}.{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| FaradayError::fail_closed(format!("failed to stage signing key: {e}")))?;
        file.write_all(key_hex.as_bytes())
            .map_err(|e| FaradayError::fail_closed(format!("failed to persist signing key: {e}")))?;
        file.write_all(b"\n")
            .map_err(|e| FaradayError::fail_closed(format!("failed to flush signing key: {e}")))?;
        let _ = file.sync_all();
    }

    match fs::hard_link(&tmp_path, &key_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            let pub_path = key_dir.join("signing.pub");
            fs::write(
                &pub_path,
                format!("{}\n", hex::encode(key.verifying_key().to_bytes())),
            )
            .ok();
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            read_existing_signing_key(&key_path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(FaradayError::fail_closed(format!(
                "failed to publish signing key: {e}"
            )))
        }
    }
}

/// Construct and cryptographically sign a canonical action receipt.
#[allow(clippy::too_many_arguments)]
pub fn sign_receipt(
    key: &SigningKey,
    session_id: &str,
    event_type: &str,
    actor_tool: &str,
    target: &str,
    decision: &str,
    reason: &str,
    payload_bytes: &[u8],
) -> Result<SignedReceipt> {
    let timestamp = Utc::now().to_rfc3339();
    let payload_hash = sha256_hex(payload_bytes);
    let canonical = serde_json::to_vec(&UnsignedReceiptPayload {
        timestamp: &timestamp,
        session_id,
        event_type,
        actor_tool,
        target,
        decision,
        reason,
        sha256_payload: &payload_hash,
    })
    .map_err(|e| FaradayError::Crypto(format!("failed to serialize receipt payload: {e}")))?;

    let sig: Signature = key.sign(&canonical);
    let pubkey_hex = hex::encode(key.verifying_key().to_bytes());
    Ok(SignedReceipt {
        timestamp,
        session_id: session_id.to_string(),
        event_type: event_type.to_string(),
        actor_tool: actor_tool.to_string(),
        target: target.to_string(),
        decision: decision.to_string(),
        reason: reason.to_string(),
        sha256_payload: payload_hash,
        pubkey_hex,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Append a signed receipt as a single atomic JSONL line.
pub fn append_receipt(path: &Path, receipt: &SignedReceipt) -> Result<()> {
    static RECEIPT_APPEND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FaradayError::fail_closed(format!("failed to create receipt dir: {e}")))?;
    }
    let mut line = serde_json::to_string(receipt)
        .map_err(|e| FaradayError::Crypto(format!("failed to encode receipt: {e}")))?;
    line.push('\n');
    let _guard = RECEIPT_APPEND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to open receipt log: {e}")))?;
    f.write_all(line.as_bytes())
        .map_err(|e| FaradayError::fail_closed(format!("failed to append receipt log: {e}")))?;
    Ok(())
}

/// Verify a single receipt offline against a required pinned Ed25519 public key hex.
/// Passing `None` or an empty pin fails closed so attacker-forged self-signed logs can never verify.
pub fn verify_receipt(receipt: &SignedReceipt, expected_pubkey_hex: Option<&str>) -> Result<()> {
    let expected = expected_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            FaradayError::fail_closed(
                "receipt verification requires a pinned Ed25519 public key (pass --pubkey or ensure $FARADAY_HOME/keys/signing.pub exists)",
            )
        })?;
    if !receipt.pubkey_hex.eq_ignore_ascii_case(expected) {
        return Err(FaradayError::Crypto(
            "receipt public key does not match pinned key".to_string(),
        ));
    }
    let pub_raw = hex::decode(&receipt.pubkey_hex)
        .map_err(|e| FaradayError::Crypto(format!("invalid pubkey hex: {e}")))?;
    let pub_bytes: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| FaradayError::Crypto("pubkey must be 32 bytes".to_string()))?;
    let vk = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| FaradayError::Crypto(format!("invalid Ed25519 pubkey: {e}")))?;

    let sig_raw = hex::decode(&receipt.signature_hex)
        .map_err(|e| FaradayError::Crypto(format!("invalid signature hex: {e}")))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| FaradayError::Crypto("signature must be 64 bytes".to_string()))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let canonical = serde_json::to_vec(&UnsignedReceiptPayload {
        timestamp: &receipt.timestamp,
        session_id: &receipt.session_id,
        event_type: &receipt.event_type,
        actor_tool: &receipt.actor_tool,
        target: &receipt.target,
        decision: &receipt.decision,
        reason: &receipt.reason,
        sha256_payload: &receipt.sha256_payload,
    })
    .map_err(|e| FaradayError::Crypto(format!("failed to serialize canonical payload: {e}")))?;

    vk.verify(&canonical, &sig)
        .map_err(|e| FaradayError::Crypto(format!("Ed25519 signature verification failed: {e}")))
}

/// Verify every receipt line in a JSONL audit log offline against a required pinned Ed25519 key.
pub fn verify_receipt_file(path: &Path, expected_pubkey_hex: Option<&str>) -> Result<VerificationReport> {
    let pinned = expected_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            FaradayError::fail_closed(
                "verify_receipt_file refuses unpinned verification (pass --pubkey or ensure $FARADAY_HOME/keys/signing.pub exists)",
            )
        })?;
    let raw = fs::read_to_string(path).map_err(|e| {
        FaradayError::fail_closed(format!("failed to read receipt log '{}': {e}", path.display()))
    })?;
    let expected_pubkey_hex = Some(pinned);
    let mut total = 0usize;
    let mut valid = 0usize;
    let mut invalid = 0usize;
    let mut errors = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        total += 1;
        match serde_json::from_str::<SignedReceipt>(trimmed) {
            Ok(r) => match verify_receipt(&r, expected_pubkey_hex) {
                Ok(()) => valid += 1,
                Err(e) => {
                    invalid += 1;
                    errors.push(format!("line {}: {e}", idx + 1));
                }
            },
            Err(e) => {
                invalid += 1;
                errors.push(format!("line {}: malformed JSON receipt: {e}", idx + 1));
            }
        }
    }

    if total == 0 {
        return Err(FaradayError::fail_closed("receipt log contains zero receipts"));
    }

    Ok(VerificationReport {
        total_receipts: total,
        valid_receipts: valid,
        invalid_receipts: invalid,
        errors,
    })
}

const TEST_DELETE_APPROVAL_PREFIX: &str = "FARADAY-ALLOW-TEST-DELETE:ed25519:";

/// Mint an Ed25519-signed, time-limited, diff-bound test-deletion approval token.
pub fn sign_test_delete_approval(signing_key: &SigningKey, diff_sha256: &str, ttl_secs: i64) -> String {
    let exp = Utc::now().timestamp().saturating_add(ttl_secs.max(1));
    let payload = format!("faraday-allow-test-delete-v1:{diff_sha256}:{exp}");
    let sig: Signature = signing_key.sign(payload.as_bytes());
    format!(
        "{TEST_DELETE_APPROVAL_PREFIX}{diff_sha256}:{exp}:{}",
        hex::encode(sig.to_bytes())
    )
}

/// Verify a standalone `FARADAY-ALLOW-TEST-DELETE:ed25519:<diff_sha256>:<exp>:<sig_hex>` line
/// against a trusted Ed25519 verifying public key, exact diff SHA-256, and current UTC time.
/// Unsigned trailers or mismatched/expired signatures always return `false`.
pub fn verify_test_delete_approval(
    approval_text: &str,
    expected_diff_sha256: &str,
    trusted_pubkey_hex: &str,
) -> bool {
    let Ok(pub_raw) = hex::decode(trusted_pubkey_hex.trim()) else {
        return false;
    };
    let Ok(pub_bytes): std::result::Result<[u8; 32], _> = pub_raw.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pub_bytes) else {
        return false;
    };
    let now = Utc::now().timestamp();
    approval_text.lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix(TEST_DELETE_APPROVAL_PREFIX) else {
            return false;
        };
        let mut parts = rest.split(':');
        let (Some(diff_sha), Some(exp_str), Some(sig_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if !diff_sha.eq_ignore_ascii_case(expected_diff_sha256) {
            return false;
        }
        let Ok(exp) = exp_str.parse::<i64>() else {
            return false;
        };
        if exp < now {
            return false;
        }
        let Ok(sig_raw) = hex::decode(sig_hex) else {
            return false;
        };
        let Ok(sig_bytes): std::result::Result<[u8; 64], _> = sig_raw.try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_bytes);
        let payload = format!("faraday-allow-test-delete-v1:{diff_sha}:{exp}");
        vk.verify(payload.as_bytes(), &sig).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_receipt_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let key = load_or_create_signing_key(dir.path()).unwrap();
        let receipt = sign_receipt(
            &key,
            "sess-1",
            "mcp_rug_pull",
            "mock-mcp",
            "tools/list",
            "deny",
            "schema hash mutated on call 3",
            b"{\"tools\":[]}",
        )
        .unwrap();
        let pub_hex = hex::encode(key.verifying_key().to_bytes());
        assert!(verify_receipt(&receipt, Some(&pub_hex)).is_ok());
        // Unpinned verification MUST fail closed so self-signed forged logs cannot pass!
        assert!(verify_receipt(&receipt, None).is_err());

        let mut tampered = receipt.clone();
        tampered.decision = "allow".to_string();
        assert!(verify_receipt(&tampered, Some(&pub_hex)).is_err());

        let log_path = dir.path().join("receipts.jsonl");
        append_receipt(&log_path, &receipt).unwrap();
        assert!(verify_receipt_file(&log_path, None).is_err());
        let rep = verify_receipt_file(&log_path, Some(&pub_hex)).unwrap();
        assert_eq!(rep.total_receipts, 1);
        assert_eq!(rep.valid_receipts, 1);
        assert_eq!(rep.invalid_receipts, 0);

        append_receipt(&log_path, &tampered).unwrap();
        let rep2 = verify_receipt_file(&log_path, Some(&pub_hex)).unwrap();
        assert_eq!(rep2.invalid_receipts, 1);

        // Attacker self-signed receipt log must fail against pinned key
        let other_dir = tempfile::tempdir().unwrap();
        let other_key = load_or_create_signing_key(other_dir.path()).unwrap();
        let forged = sign_receipt(&other_key, "s", "allow", "curl", "x", "allow", "ok", b"").unwrap();
        assert!(verify_receipt(&forged, Some(&pub_hex)).is_err());

        // Signed test-delete approval token roundtrip & forgery resistance
        let diff_sha = sha256_hex(b"sample diff");
        let tok = sign_test_delete_approval(&key, &diff_sha, 300);
        assert!(verify_test_delete_approval(&tok, &diff_sha, &pub_hex));
        assert!(!verify_test_delete_approval("FARADAY-ALLOW-TEST-DELETE", &diff_sha, &pub_hex));
        assert!(!verify_test_delete_approval(&tok, &sha256_hex(b"other diff"), &pub_hex));
        let other_pub = hex::encode(other_key.verifying_key().to_bytes());
        assert!(!verify_test_delete_approval(&tok, &diff_sha, &other_pub));
    }
}
