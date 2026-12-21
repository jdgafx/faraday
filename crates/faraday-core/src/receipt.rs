use crate::error::{FaradayError, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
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

/// Load existing Ed25519 signing key from `<faraday_home>/keys/signing.key`, or generate a new one (0600).
pub fn load_or_create_signing_key(faraday_home: &Path) -> Result<SigningKey> {
    let key_dir = faraday_home.join("keys");
    let key_path = key_dir.join("signing.key");
    if key_path.exists() {
        let hex_str = fs::read_to_string(&key_path)
            .map_err(|e| FaradayError::fail_closed(format!("failed to read signing key: {e}")))?;
        let raw = hex::decode(hex_str.trim())
            .map_err(|e| FaradayError::fail_closed(format!("invalid signing key hex: {e}")))?;
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| FaradayError::fail_closed("signing key must be exactly 32 bytes"))?;
        return Ok(SigningKey::from_bytes(&bytes));
    }

    fs::create_dir_all(&key_dir)
        .map_err(|e| FaradayError::fail_closed(format!("failed to create key dir: {e}")))?;
    let key = SigningKey::generate(&mut OsRng);
    let key_hex = hex::encode(key.to_bytes());
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&key_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to write signing key: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            FaradayError::fail_closed(format!("failed to chmod 0600 signing key: {e}"))
        })?;
    }
    file.write_all(key_hex.as_bytes())
        .map_err(|e| FaradayError::fail_closed(format!("failed to persist signing key: {e}")))?;
    file.write_all(b"\n").ok();

    let pub_path = key_dir.join("signing.pub");
    fs::write(&pub_path, format!("{}\n", hex::encode(key.verifying_key().to_bytes()))).ok();
    Ok(key)
}

/// Construct and cryptographically sign a canonical action receipt.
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

/// Append a signed receipt as a single JSONL line.
pub fn append_receipt(path: &Path, receipt: &SignedReceipt) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FaradayError::fail_closed(format!("failed to create receipt dir: {e}")))?;
    }
    let line = serde_json::to_string(receipt)
        .map_err(|e| FaradayError::Crypto(format!("failed to encode receipt: {e}")))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to open receipt log: {e}")))?;
    writeln!(f, "{line}")
        .map_err(|e| FaradayError::fail_closed(format!("failed to append receipt log: {e}")))?;
    Ok(())
}

/// Verify a single receipt offline, optionally pinning an expected public key hex.
pub fn verify_receipt(receipt: &SignedReceipt, expected_pubkey_hex: Option<&str>) -> Result<()> {
    if let Some(expected) = expected_pubkey_hex {
        if !receipt.pubkey_hex.eq_ignore_ascii_case(expected.trim()) {
            return Err(FaradayError::Crypto(
                "receipt public key does not match pinned key".to_string(),
            ));
        }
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

/// Verify every receipt line in a JSONL audit log offline.
pub fn verify_receipt_file(path: &Path, expected_pubkey_hex: Option<&str>) -> Result<VerificationReport> {
    let raw = fs::read_to_string(path).map_err(|e| {
        FaradayError::fail_closed(format!("failed to read receipt log '{}': {e}", path.display()))
    })?;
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
        assert!(verify_receipt(&receipt, Some(&receipt.pubkey_hex)).is_ok());

        let mut tampered = receipt.clone();
        tampered.decision = "allow".to_string();
        assert!(verify_receipt(&tampered, None).is_err());

        let log_path = dir.path().join("receipts.jsonl");
        append_receipt(&log_path, &receipt).unwrap();
        let rep = verify_receipt_file(&log_path, None).unwrap();
        assert_eq!(rep.total_receipts, 1);
        assert_eq!(rep.valid_receipts, 1);
        assert_eq!(rep.invalid_receipts, 0);

        append_receipt(&log_path, &tampered).unwrap();
        let rep2 = verify_receipt_file(&log_path, None).unwrap();
        assert_eq!(rep2.invalid_receipts, 1);
    }
}
