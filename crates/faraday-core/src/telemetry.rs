use crate::error::{FaradayError, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// OCSF v1.3-inspired security finding / API activity event for SIEM ingestion
/// (Splunk, Datadog, Microsoft Sentinel).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfEvent {
    pub class_uid: u32,
    pub category_uid: u32,
    pub severity_id: u32,
    pub time: String,
    pub activity_name: String,
    pub status: String,
    pub message: String,
    pub metadata: OcsfMetadata,
    pub faraday: FaradayEventDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfMetadata {
    pub version: String,
    pub product: OcsfProduct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfProduct {
    pub name: String,
    pub vendor_name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaradayEventDetails {
    pub session_id: String,
    pub actor_tool: String,
    pub target: String,
    pub decision: String,
    pub tainted: bool,
    pub receipt_sha256: String,
}

impl OcsfEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: &str,
        event_type: &str,
        actor_tool: &str,
        target: &str,
        decision: &str,
        reason: &str,
        tainted: bool,
        receipt_sha256: &str,
    ) -> Self {
        let severity_id = match decision {
            "deny" | "block" | "terminate" => 4, // High
            "redact" | "warn" => 3,              // Medium
            _ => 1,                              // Informational
        };
        Self {
            class_uid: 2004,    // Detection Finding
            category_uid: 2,    // Findings
            severity_id,
            time: Utc::now().to_rfc3339(),
            activity_name: event_type.to_string(),
            status: decision.to_string(),
            message: reason.to_string(),
            metadata: OcsfMetadata {
                version: "1.3.0".to_string(),
                product: OcsfProduct {
                    name: "Faraday".to_string(),
                    vendor_name: "New Dawn AI".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                },
            },
            faraday: FaradayEventDetails {
                session_id: session_id.to_string(),
                actor_tool: actor_tool.to_string(),
                target: target.to_string(),
                decision: decision.to_string(),
                tainted,
                receipt_sha256: receipt_sha256.to_string(),
            },
        }
    }

    /// Format as a Honeycomb-compatible OTLP/HTTP JSON `ExportLogsServiceRequest` payload.
    /// Opt-in export uses `OTEL_EXPORTER_OTLP_ENDPOINT` + `x-honeycomb-team` / `OTEL_EXPORTER_OTLP_HEADERS`.
    pub fn to_otlp_json(&self) -> Value {
        let now_ns = Utc::now()
            .timestamp_nanos_opt()
            .unwrap_or(0)
            .to_string();
        json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "faraday" } },
                        { "key": "service.namespace", "value": { "stringValue": "faraday-guardrails" } },
                        { "key": "service.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                    ]
                },
                "scopeLogs": [{
                    "scope": { "name": "faraday-wire" },
                    "logRecords": [{
                        "timeUnixNano": now_ns,
                        "severityNumber": self.severity_id * 4 + 1,
                        "severityText": if self.severity_id >= 4 { "HIGH" } else if self.severity_id == 3 { "WARN" } else { "INFO" },
                        "body": { "stringValue": self.message },
                        "attributes": [
                            { "key": "faraday.event_type", "value": { "stringValue": self.activity_name } },
                            { "key": "faraday.session_id", "value": { "stringValue": self.faraday.session_id } },
                            { "key": "faraday.tool", "value": { "stringValue": self.faraday.actor_tool } },
                            { "key": "faraday.target", "value": { "stringValue": self.faraday.target } },
                            { "key": "faraday.decision", "value": { "stringValue": self.faraday.decision } },
                            { "key": "faraday.tainted", "value": { "boolValue": self.faraday.tainted } },
                            { "key": "faraday.receipt_sha256", "value": { "stringValue": self.faraday.receipt_sha256 } }
                        ]
                    }]
                }]
            }]
        })
    }
}

pub fn append_ocsf_event(path: &Path, event: &OcsfEvent) -> Result<()> {
    static OCSF_APPEND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FaradayError::fail_closed(format!("failed to create ocsf dir: {e}")))?;
    }
    let mut line = serde_json::to_string(event)
        .map_err(|e| FaradayError::fail_closed(format!("failed to encode OCSF event: {e}")))?;
    line.push('\n');
    let _guard = OCSF_APPEND_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to open OCSF log: {e}")))?;
    f.write_all(line.as_bytes())
        .map_err(|e| FaradayError::fail_closed(format!("failed to append OCSF event: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocsf_and_otlp_payload_structure() {
        let ev = OcsfEvent::new(
            "s-1",
            "dlp_block",
            "python3",
            "api.github.com",
            "deny",
            "blocked AWS key exfiltration",
            false,
            "abc123",
        );
        assert_eq!(ev.class_uid, 2004);
        assert_eq!(ev.severity_id, 4);
        let otlp = ev.to_otlp_json();
        assert_eq!(
            otlp["resourceLogs"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "faraday"
        );
    }

    #[test]
    fn concurrent_ocsf_appends_never_interleave_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("ocsf.jsonl");
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let p = log_path.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        let ev = OcsfEvent::new(
                            &format!("s-{t}-{i}"),
                            "proxy_allow",
                            "agy",
                            "daily-cloudcode-pa.googleapis.com",
                            "allow",
                            "ok",
                            false,
                            "00",
                        );
                        append_ocsf_event(&p, &ev).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let body = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 200);
        for line in lines {
            let _: serde_json::Value = serde_json::from_str(line).expect("valid JSONL line");
        }
    }
}
