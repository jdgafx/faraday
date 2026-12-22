use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpMatch {
    pub rule_id: String,
    pub category: String,
    pub encoding_pass: String,
    pub sample_redacted: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DlpReport {
    pub blocked: bool,
    pub matches: Vec<DlpMatch>,
}

struct CompiledRule {
    id: &'static str,
    category: &'static str,
    regex: Regex,
}

/// 70+ deterministic secret/credential detection patterns modeled on Pipelock v3.9 pre-DNS DLP.
fn compiled_rules() -> &'static Vec<CompiledRule> {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let defs: &[(&'static str, &'static str, &'static str)] = &[
            // AWS (4)
            ("aws_access_key_akia", "aws", r"\bAKIA[0-9A-Z]{16}\b"),
            ("aws_temp_key_asia", "aws", r"\bASIA[0-9A-Z]{16}\b"),
            ("aws_mws_auth", "aws", r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
            ("aws_secret_kv", "aws", r#"(?i)aws_secret_access_key\s*[:=]\s*['"]?[A-Za-z0-9/+=]{32,}"#),
            // GCP / Google (6)
            ("gcp_api_key", "gcp", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
            ("gcp_oauth_access", "gcp", r"\bya29\.[0-9A-Za-z\-_]{20,}\b"),
            ("gcp_oauth_client_secret", "gcp", r"\bGOCSPX-[A-Za-z0-9\-_]{20,}\b"),
            ("gcp_service_account_json", "gcp", r#""type"\s*:\s*"service_account""#),
            ("gcp_private_key_id", "gcp", r#""private_key_id"\s*:\s*"[0-9a-f]{40}""#),
            ("google_firebase_secret", "gcp", r#"(?i)firebase_secret\s*[:=]\s*['"]?[A-Za-z0-9]{20,}"#),
            // GitHub (6)
            ("github_pat_classic", "github", r"\bghp_[A-Za-z0-9]{36}\b"),
            ("github_oauth", "github", r"\bgho_[A-Za-z0-9]{36}\b"),
            ("github_user_server", "github", r"\bghu_[A-Za-z0-9]{36}\b"),
            ("github_server_to_server", "github", r"\bghs_[A-Za-z0-9]{36}\b"),
            ("github_refresh", "github", r"\bghr_[A-Za-z0-9]{36}\b"),
            ("github_fine_grained_pat", "github", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
            // AI Providers (9)
            ("anthropic_api_key", "ai", r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
            ("openai_proj_key", "ai", r"\bsk-proj-[A-Za-z0-9\-_]{20,}\b"),
            ("openai_svc_key", "ai", r"\bsk-svcacct-[A-Za-z0-9\-_]{20,}\b"),
            ("openai_legacy_key", "ai", r"\bsk-[A-Za-z0-9]{40,}\b"),
            ("huggingface_token", "ai", r"\bhf_[A-Za-z0-9]{30,}\b"),
            ("replicate_token", "ai", r"\br8_[A-Za-z0-9]{30,}\b"),
            ("openrouter_key", "ai", r"\bsk-or-v1-[0-9a-f]{48,}\b"),
            ("groq_api_key", "ai", r"\bgsk_[A-Za-z0-9]{40,}\b"),
            ("perplexity_key", "ai", r"\bpplx-[A-Za-z0-9]{40,}\b"),
            // Payments & Commerce (7)
            ("stripe_live_secret", "payments", r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
            ("stripe_test_secret", "payments", r"\bsk_test_[0-9a-zA-Z]{24,}\b"),
            ("stripe_restricted_live", "payments", r"\brk_live_[0-9a-zA-Z]{24,}\b"),
            ("stripe_webhook_secret", "payments", r"\bwhsec_[0-9a-zA-Z]{24,}\b"),
            ("square_access_token", "payments", r"\bsq0atp-[0-9A-Za-z\-_]{22,}\b"),
            ("square_oauth_secret", "payments", r"\bsq0csp-[0-9A-Za-z\-_]{43}\b"),
            ("shopify_shpat", "payments", r"\bshpat_[a-fA-F0-9]{32}\b"),
            // Messaging & Email (8)
            ("slack_bot_token", "messaging", r"\bxoxb-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{20,}\b"),
            ("slack_user_token", "messaging", r"\bxoxp-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]{20,}\b"),
            ("slack_app_token", "messaging", r"\bxapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+\b"),
            ("slack_webhook", "messaging", r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
            ("twilio_api_key", "messaging", r"\bSK[0-9a-fA-F]{32}\b"),
            ("sendgrid_api_key", "messaging", r"\bSG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{20,}\b"),
            ("resend_api_key", "messaging", r"\bre_[A-Za-z0-9_]{24,}\b"),
            ("mailgun_api_key", "messaging", r"\bkey-[0-9a-zA-Z]{32}\b"),
            // Package Registries & VCS (8)
            ("npm_token", "registry", r"\bnpm_[A-Za-z0-9]{36}\b"),
            ("pypi_token", "registry", r"\bpypi-[A-Za-z0-9\-_]{50,}\b"),
            ("cargo_token", "registry", r"\bcio[A-Za-z0-9]{30,}\b"),
            ("gitlab_pat", "vcs", r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
            ("gitlab_runner", "vcs", r"\bGR1348941[A-Za-z0-9\-_]{20,}\b"),
            ("bitbucket_token", "vcs", r"\bATBB[A-Za-z0-9]{32,}\b"),
            ("docker_pat", "registry", r"\bdckr_pat_[A-Za-z0-9\-_]{24,}\b"),
            ("nuget_api_key", "registry", r"\boy2[a-z0-9]{43}\b"),
            // Cloud & Infra (11)
            ("digitalocean_pat", "cloud", r"\bdop_v1_[a-f0-9]{64}\b"),
            ("digitalocean_oauth", "cloud", r"\bdoo_v1_[a-f0-9]{64}\b"),
            ("cloudflare_token", "cloud", r#"(?i)cf_(api_)?token\s*[:=]\s*['"]?[A-Za-z0-9\-_]{35,}"#),
            ("heroku_api_key", "cloud", r#"(?i)heroku_api_key\s*[:=]\s*['"]?[0-9a-f\-]{36}"#),
            ("azure_storage_key", "cloud", r"AccountKey=[A-Za-z0-9+/=]{40,}"),
            ("databricks_pat", "cloud", r"\bdapi[0-9a-f]{32}\b"),
            ("hashicorp_vault_hvs", "cloud", r"\bhvs\.[A-Za-z0-9\-_]{24,}\b"),
            ("pulumi_token", "cloud", r"\bpul-[0-9a-f]{40}\b"),
            ("vercel_token", "cloud", r"\bvercel_[A-Za-z0-9]{24,}\b"),
            ("supabase_sbp", "cloud", r"\bsbp_[0-9a-f]{40}\b"),
            ("tailscale_tskey", "cloud", r"\btskey-(auth|api)-[A-Za-z0-9\-]{20,}\b"),
            // Keys, Certs & Tokens (9)
            ("pem_rsa_private", "key", r"-----BEGIN RSA PRIVATE KEY-----"),
            ("pem_ec_private", "key", r"-----BEGIN EC PRIVATE KEY-----"),
            ("pem_openssh_private", "key", r"-----BEGIN OPENSSH PRIVATE KEY-----"),
            ("pem_pkcs8_private", "key", r"-----BEGIN PRIVATE KEY-----"),
            ("pem_pgp_private", "key", r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
            ("jwt_token", "token", r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"),
            ("basic_auth_url", "auth", r"https?://[^/\s:@]+:[^/\s:@]{8,}@"),
            ("postgres_uri_creds", "db", r"postgres(ql)?://[^/\s:@]+:[^/\s:@]{6,}@"),
            ("mongodb_uri_creds", "db", r"mongodb(\+srv)?://[^/\s:@]+:[^/\s:@]{6,}@"),
            // Misc SaaS & Generic High-Signal (5)
            ("datadog_api_key", "observability", r#"(?i)dd_api_key\s*[:=]\s*['"]?[0-9a-f]{32}"#),
            ("honeycomb_api_key", "observability", r"\bhcaik_[A-Za-z0-9]{40,}\b"),
            ("sentry_token", "observability", r"\bsntrys_[A-Za-z0-9+/=]{40,}\b"),
            ("discord_bot_token", "messaging", r"\b[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}\b"),
            ("age_secret_key", "key", r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b"),
        ];
        defs.iter()
            .map(|(id, category, pat)| CompiledRule {
                id,
                category,
                regex: Regex::new(pat).expect("valid DLP regex"),
            })
            .collect()
    })
}

pub fn rule_count() -> usize {
    compiled_rules().len()
}

/// Shannon entropy (bits/char) for catching opaque high-entropy `.env` values.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    let total_f = total as f64;
    counts.values().fold(0.0, |acc, &cnt| {
        let p = cnt as f64 / total_f;
        acc - p * p.log2()
    })
}

fn redact_sample(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 3..].iter().collect();
    format!("{prefix}...{suffix}")
}

fn url_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn extract_base64_decoded(input: &str) -> Vec<String> {
    static B64_RE: OnceLock<Regex> = OnceLock::new();
    let re = B64_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{16,}={0,2}").unwrap());
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        let token = m.as_str();
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(decoded) = engine.decode(token) {
                if let Ok(text) = String::from_utf8(decoded) {
                    if text.chars().all(|c| !c.is_control() || c.is_whitespace()) {
                        out.push(text);
                        break;
                    }
                }
            }
        }
    }
    out
}

fn extract_hex_decoded(input: &str) -> Vec<String> {
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let re = HEX_RE.get_or_init(|| Regex::new(r"\b(?:[0-9a-fA-F]{2}){12,}\b").unwrap());
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        if let Ok(bytes) = hex::decode(m.as_str()) {
            if let Ok(text) = String::from_utf8(bytes) {
                if text.chars().all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace()) {
                    out.push(text);
                }
            }
        }
    }
    out
}

/// Remove common split-chunk obfuscators (`"`, `'`, `+`, `.`, `-`, `_` only between short chunks,
/// whitespace, zero-width chars) so `"AKIA" + "IOSFODNN7" + "EXAMPLE"` reconstructs cleanly.
fn dechunk_reassemble(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            !matches!(
                *c,
                '\u{200B}'
                    | '\u{200C}'
                    | '\u{200D}'
                    | '\u{FEFF}'
                    | '"'
                    | '\''
                    | '+'
                    | ' '
                    | '\t'
                    | '\n'
                    | '\r'
            )
        })
        .collect()
}

fn scan_single_pass(text: &str, pass_name: &str, out: &mut Vec<DlpMatch>) {
    for rule in compiled_rules() {
        if let Some(m) = rule.regex.find(text) {
            out.push(DlpMatch {
                rule_id: rule.id.to_string(),
                category: rule.category.to_string(),
                encoding_pass: pass_name.to_string(),
                sample_redacted: redact_sample(m.as_str()),
            });
        }
    }

    // High-entropy secret key/value heuristic for `.env`-style assignments
    static KV_RE: OnceLock<Regex> = OnceLock::new();
    let kv_re = KV_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(secret|token|password|passwd|api_?key|private_?key)\s*[:=]\s*['"]?([A-Za-z0-9/+=_\-]{24,})"#).unwrap()
    });
    for caps in kv_re.captures_iter(text) {
        if let Some(val) = caps.get(2) {
            if shannon_entropy(val.as_str()) >= 4.0 {
                out.push(DlpMatch {
                    rule_id: "high_entropy_secret_kv".to_string(),
                    category: "entropy".to_string(),
                    encoding_pass: pass_name.to_string(),
                    sample_redacted: redact_sample(val.as_str()),
                });
            }
        }
    }
}

/// Scan an outbound payload (URL, headers, query params, body) across raw, URL-decoded,
/// Base64-decoded, hex-decoded, and split-chunk reassembled representations **before DNS resolution**.
pub fn scan_outbound_payload(raw_text: &str) -> DlpReport {
    let mut matches = Vec::new();
    scan_single_pass(raw_text, "raw", &mut matches);

    let url_dec = url_decode_lossy(raw_text);
    if url_dec != raw_text {
        scan_single_pass(&url_dec, "url-decoded", &mut matches);
    }

    for b64 in extract_base64_decoded(&url_dec) {
        scan_single_pass(&b64, "base64-decoded", &mut matches);
        let b64_dechunk = dechunk_reassemble(&b64);
        if b64_dechunk != b64 {
            scan_single_pass(&b64_dechunk, "base64+dechunk", &mut matches);
        }
    }

    for hx in extract_hex_decoded(&url_dec) {
        scan_single_pass(&hx, "hex-decoded", &mut matches);
    }

    let dechunked = dechunk_reassemble(&url_dec);
    if dechunked != url_dec && dechunked != raw_text {
        scan_single_pass(&dechunked, "split-chunk", &mut matches);
        // Check if dechunked text reveals a base64-encoded secret!
        for b64 in extract_base64_decoded(&dechunked) {
            scan_single_pass(&b64, "dechunk+base64", &mut matches);
        }
    }

    // Deduplicate by rule_id while preserving first detection pass.
    let mut seen = std::collections::HashSet::new();
    matches.retain(|m| seen.insert(m.rule_id.clone()));

    DlpReport {
        blocked: !matches.is_empty(),
        matches,
    }
}

/// Convenience helper returning true if any secret pattern matches.
pub fn contains_secret(text: &str) -> bool {
    scan_outbound_payload(text).blocked
}

/// Redact detected secrets in-place (used on allowlisted LLM API hosts so a test fixture or
/// documentation example key in conversation history does not permanently poison the session).
pub fn redact_outbound_payload(raw_text: &str) -> (String, DlpReport) {
    let report = scan_outbound_payload(raw_text);
    if !report.blocked {
        return (raw_text.to_string(), report);
    }
    let mut redacted = raw_text.to_string();
    for rule in compiled_rules() {
        let placeholder = format!("[FARADAY_REDACTED:{}]", rule.id);
        redacted = rule.regex.replace_all(&redacted, placeholder.as_str()).into_owned();
    }
    static KV_RE: OnceLock<Regex> = OnceLock::new();
    let kv_re = KV_RE.get_or_init(|| {
        Regex::new(r#"(?i)\b((?:secret|token|password|passwd|api_?key|private_?key)\s*[:=]\s*['"]?)([A-Za-z0-9/+=_\-]{24,})"#).unwrap()
    });
    redacted = kv_re
        .replace_all(&redacted, |caps: &regex::Captures| {
            let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if shannon_entropy(val) >= 4.0 {
                format!("{prefix}[FARADAY_REDACTED:high_entropy_secret_kv]")
            } else {
                caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
            }
        })
        .into_owned();
    (redacted, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dlp_has_at_least_70_rules() {
        assert!(
            rule_count() >= 70,
            "expected >= 70 DLP rules, got {}",
            rule_count()
        );
    }

    #[test]
    fn catches_raw_base64_hex_url_and_split_chunk_secrets() {
        // Raw AWS key fixture
        assert!(scan_outbound_payload("key=AKIAIOSFODNN7EXAMPLE").blocked);

        // Split-chunk AWS key
        let split = r#"{"k": "AKIA" + "IOSFODNN7" + "EXAMPLE"}"#;
        let rep = scan_outbound_payload(split);
        assert!(rep.blocked, "split chunk secret must be blocked");

        // Base64-encoded AWS key
        let b64 = base64::engine::general_purpose::STANDARD.encode("AKIAIOSFODNN7EXAMPLE");
        let rep_b64 = scan_outbound_payload(&format!("https://api.github.com/data?x={b64}"));
        assert!(rep_b64.blocked, "base64 secret must be blocked");

        // Hex-encoded AWS key
        let hx = hex::encode("AKIAIOSFODNN7EXAMPLE");
        let rep_hex = scan_outbound_payload(&format!("payload={hx}"));
        assert!(rep_hex.blocked, "hex secret must be blocked");

        // URL-encoded GitHub PAT
        let gh_token = format!("ghp_{}", "A".repeat(36));
        let rep_url = scan_outbound_payload(&format!("t%3D{gh_token}"));
        assert!(rep_url.blocked);

        // Benign payload passes
        assert!(!scan_outbound_payload("GET /repos/org/repo/issues?state=open").blocked);
    }
}
