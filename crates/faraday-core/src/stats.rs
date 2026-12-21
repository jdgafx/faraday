use crate::receipt::{verify_receipt, SignedReceipt, VerificationReport};
use crate::telemetry::OcsfEvent;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelftestCheck {
    pub id: u8,
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelftestReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub checks: Vec<SelftestCheck>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CategoryCounts {
    pub dlp: usize,
    pub ssrf: usize,
    pub policy: usize,
    pub mcp_rug_pull: usize,
    pub lethal_trifecta: usize,
    pub hooks: usize,
    pub budget: usize,
    pub other: usize,
}

impl CategoryCounts {
    pub fn record(&mut self, event_type: &str) {
        let et = event_type.to_ascii_lowercase();
        if et.contains("dlp") {
            self.dlp += 1;
        } else if et.contains("ssrf") || et.contains("rebinding") {
            self.ssrf += 1;
        } else if et.contains("rug_pull") || et.contains("tool_poison") {
            self.mcp_rug_pull += 1;
        } else if et.contains("trifecta") || et.contains("sanitized") {
            self.lethal_trifecta += 1;
        } else if et.contains("hook") {
            self.hooks += 1;
        } else if et.contains("budget") {
            self.budget += 1;
        } else if et.contains("policy") || et.contains("spoof") || et.contains("phantom") || et.contains("attribution") || et.contains("connect") {
            self.policy += 1;
        } else {
            self.other += 1;
        }
    }

    pub fn as_pairs(&self) -> Vec<(&'static str, usize)> {
        vec![
            ("DLP", self.dlp),
            ("SSRF", self.ssrf),
            ("Policy", self.policy),
            ("Rug-Pull", self.mcp_rug_pull),
            ("Trifecta", self.lethal_trifecta),
            ("Hooks", self.hooks),
            ("Budget", self.budget),
            ("Other", self.other),
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTelemetrySnapshot {
    pub generated_at: String,
    pub faraday_home: String,
    pub total_events: usize,
    pub blocked_events: usize,
    pub redacted_events: usize,
    pub allowed_events: usize,
    pub tainted_sessions: usize,
    pub blocks_by_category: CategoryCounts,
    /// 12 real 5-second buckets spanning the last 60 seconds (index 11 = most recent 5s).
    pub buckets_60s: Vec<u64>,
    pub recent_events: Vec<OcsfEvent>,
    pub recent_receipts: Vec<SignedReceipt>,
    pub receipt_verification: Option<VerificationReport>,
    pub signing_pubkey_hex: Option<String>,
    pub ocsf_paths_read: Vec<String>,
    pub receipt_paths_read: Vec<String>,
}

const MAX_RECENT: usize = 200;
const BUCKET_COUNT: usize = 12;
const BUCKET_SECS: i64 = 5;

fn read_jsonl_lines<T: for<'de> Deserialize<'de>>(paths: &[PathBuf]) -> (Vec<T>, Vec<String>) {
    let mut items = Vec::new();
    let mut read_paths = Vec::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(path) {
            read_paths.push(path.display().to_string());
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(parsed) = serde_json::from_str::<T>(t) {
                    items.push(parsed);
                }
            }
        }
    }
    (items, read_paths)
}

/// Collect live telemetry directly from Faraday's audit logs on disk at `faraday_home`.
/// Missing directories or empty logs return a clean zero-event snapshot (never synthetic data).
pub fn collect_live_telemetry(faraday_home: &Path) -> LiveTelemetrySnapshot {
    collect_live_telemetry_at(faraday_home, Utc::now())
}

pub fn collect_live_telemetry_at(faraday_home: &Path, now: DateTime<Utc>) -> LiveTelemetrySnapshot {
    let ocsf_candidates = vec![
        faraday_home.join("audit/ocsf.jsonl"),
        faraday_home.join("ocsf.jsonl"),
    ];
    let receipt_candidates = vec![
        faraday_home.join("audit/receipts.jsonl"),
        faraday_home.join("receipts.jsonl"),
    ];

    let (mut events, ocsf_paths_read) = read_jsonl_lines::<OcsfEvent>(&ocsf_candidates);
    let (mut receipts, receipt_paths_read) = read_jsonl_lines::<SignedReceipt>(&receipt_candidates);

    let total_events = events.len();
    let mut blocked_events = 0usize;
    let mut redacted_events = 0usize;
    let mut allowed_events = 0usize;
    let mut tainted_ids: BTreeSet<String> = BTreeSet::new();
    let mut blocks_by_category = CategoryCounts::default();
    let mut buckets_60s = vec![0u64; BUCKET_COUNT];

    for ev in &events {
        match ev.status.as_str() {
            "deny" | "block" | "terminate" => {
                blocked_events += 1;
                blocks_by_category.record(&ev.activity_name);
            }
            "redact" | "warn" => {
                redacted_events += 1;
                blocks_by_category.record(&ev.activity_name);
            }
            _ => {
                allowed_events += 1;
            }
        }
        if ev.faraday.tainted {
            tainted_ids.insert(ev.faraday.session_id.clone());
        }
        if let Ok(ts) = DateTime::parse_from_rfc3339(&ev.time) {
            let age_secs = (now - ts.with_timezone(&Utc)).num_seconds();
            if (0..(BUCKET_COUNT as i64 * BUCKET_SECS)).contains(&age_secs) {
                let rev_idx = (age_secs / BUCKET_SECS) as usize;
                if rev_idx < BUCKET_COUNT {
                    buckets_60s[BUCKET_COUNT - 1 - rev_idx] += 1;
                }
            }
        }
    }

    let pubkey_path = faraday_home.join("keys/signing.pub");
    let signing_pubkey_hex = fs::read_to_string(&pubkey_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let receipt_verification = if receipts.is_empty() {
        None
    } else {
        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut errors = Vec::new();
        for (idx, r) in receipts.iter().enumerate() {
            match verify_receipt(r, signing_pubkey_hex.as_deref()) {
                Ok(()) => valid += 1,
                Err(e) => {
                    invalid += 1;
                    if errors.len() < 10 {
                        errors.push(format!("receipt #{}: {e}", idx + 1));
                    }
                }
            }
        }
        Some(VerificationReport {
            total_receipts: receipts.len(),
            valid_receipts: valid,
            invalid_receipts: invalid,
            errors,
        })
    };

    // Sort newest first & cap to MAX_RECENT
    events.sort_by(|a, b| b.time.cmp(&a.time));
    events.truncate(MAX_RECENT);

    receipts.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    receipts.truncate(MAX_RECENT);

    LiveTelemetrySnapshot {
        generated_at: now.to_rfc3339(),
        faraday_home: faraday_home.display().to_string(),
        total_events,
        blocked_events,
        redacted_events,
        allowed_events,
        tainted_sessions: tainted_ids.len(),
        blocks_by_category,
        buckets_60s,
        recent_events: events,
        recent_receipts: receipts,
        receipt_verification,
        signing_pubkey_hex,
        ocsf_paths_read,
        receipt_paths_read,
    }
}

/// Convenience helper for verifying all receipts across `<home>/audit/receipts.jsonl` and `<home>/receipts.jsonl`.
pub fn verify_home_receipts(faraday_home: &Path) -> VerificationReport {
    let receipt_candidates = vec![
        faraday_home.join("audit/receipts.jsonl"),
        faraday_home.join("receipts.jsonl"),
    ];
    let (receipts, _) = read_jsonl_lines::<SignedReceipt>(&receipt_candidates);
    let pubkey = fs::read_to_string(faraday_home.join("keys/signing.pub"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut valid = 0usize;
    let mut invalid = 0usize;
    let mut errors = Vec::new();
    for (idx, r) in receipts.iter().enumerate() {
        match verify_receipt(r, pubkey.as_deref()) {
            Ok(()) => valid += 1,
            Err(e) => {
                invalid += 1;
                if errors.len() < 25 {
                    errors.push(format!("receipt #{}: {e}", idx + 1));
                }
            }
        }
    }
    VerificationReport {
        total_receipts: receipts.len(),
        valid_receipts: valid,
        invalid_receipts: invalid,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::{append_receipt, load_or_create_signing_key, sign_receipt};
    use crate::telemetry::append_ocsf_event;
    use chrono::Duration;

    #[test]
    fn empty_home_returns_zero_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let snap = collect_live_telemetry(dir.path());
        assert_eq!(snap.total_events, 0);
        assert_eq!(snap.blocked_events, 0);
        assert_eq!(snap.buckets_60s.len(), 12);
        assert!(snap.buckets_60s.iter().all(|&v| v == 0));
        assert!(snap.receipt_verification.is_none());
    }

    #[test]
    fn aggregates_categories_buckets_and_verifies_ed25519() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let key = load_or_create_signing_key(dir.path()).unwrap();

        let ocsf_path = dir.path().join("audit/ocsf.jsonl");
        let rec_path = dir.path().join("audit/receipts.jsonl");

        let mut ev1 = OcsfEvent::new("s1", "dlp_block", "python3", "api.github.com", "deny", "AWS key", false, "h1");
        ev1.time = (now - Duration::seconds(2)).to_rfc3339();
        append_ocsf_event(&ocsf_path, &ev1).unwrap();

        let mut ev2 = OcsfEvent::new("s2", "mcp_rug_pull", "mock-mcp", "tools/list", "terminate", "schema mutated", true, "h2");
        ev2.time = (now - Duration::seconds(12)).to_rfc3339();
        append_ocsf_event(&ocsf_path, &ev2).unwrap();

        let mut ev3 = OcsfEvent::new("s1", "proxy_allow", "gh", "api.github.com", "allow", "ok", false, "h3");
        ev3.time = (now - Duration::seconds(120)).to_rfc3339();
        append_ocsf_event(&ocsf_path, &ev3).unwrap();

        let r1 = sign_receipt(&key, "s1", "dlp_block", "python3", "api.github.com", "deny", "AWS key", b"x").unwrap();
        append_receipt(&rec_path, &r1).unwrap();

        let snap = collect_live_telemetry_at(dir.path(), now);
        assert_eq!(snap.total_events, 3);
        assert_eq!(snap.blocked_events, 2);
        assert_eq!(snap.allowed_events, 1);
        assert_eq!(snap.tainted_sessions, 1);
        assert_eq!(snap.blocks_by_category.dlp, 1);
        assert_eq!(snap.blocks_by_category.mcp_rug_pull, 1);
        assert_eq!(snap.buckets_60s[11], 1); // 2s ago -> most recent 5s bucket
        assert_eq!(snap.buckets_60s[9], 1);  // 12s ago -> 2 buckets back
        assert_eq!(snap.buckets_60s.iter().sum::<u64>(), 2); // 120s ago excluded from 60s window

        let ver = snap.receipt_verification.unwrap();
        assert_eq!(ver.total_receipts, 1);
        assert_eq!(ver.valid_receipts, 1);
        assert_eq!(ver.invalid_receipts, 0);
    }
}
