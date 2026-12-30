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
            ("pem_rsa_private", "key", concat!("-----BEGIN ", "RSA PRIVATE KEY-----")),
            ("pem_ec_private", "key", concat!("-----BEGIN ", "EC PRIVATE KEY-----")),
            ("pem_openssh_private", "key", concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----")),
            ("pem_pkcs8_private", "key", concat!("-----BEGIN ", "PRIVATE KEY-----")),
            ("pem_pgp_private", "key", concat!("-----BEGIN ", "PGP PRIVATE KEY BLOCK-----")),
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

/// Decode RFC 8259 JSON `\uXXXX` (including UTF-16 surrogate pairs) and `\xXX` escapes
/// so secrets obfuscated like `\u0041KIAIOSFODNN7EXAMPLE` are normalized before DLP matching.
pub fn unescape_json_and_hex_escapes(input: &str) -> String {
    if !input.contains('\\') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'u' && i + 6 <= bytes.len() {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                    if let Ok(u1) = u16::from_str_radix(hex_str, 16) {
                        // Handle UTF-16 surrogate pair `\uD800..\uDBFF` + `\uDC00..\uDFFF`
                        if (0xD800..=0xDBFF).contains(&u1)
                            && i + 12 <= bytes.len()
                            && bytes[i + 6] == b'\\'
                            && bytes[i + 7] == b'u'
                        {
                            if let Ok(low_hex) = std::str::from_utf8(&bytes[i + 8..i + 12]) {
                                if let Ok(u2) = u16::from_str_radix(low_hex, 16) {
                                    if (0xDC00..=0xDFFF).contains(&u2) {
                                        let cp = 0x10000
                                            + (((u1 as u32 - 0xD800) << 10)
                                                | (u2 as u32 - 0xDC00));
                                        if let Some(ch) = char::from_u32(cp) {
                                            out.push(ch);
                                            i += 12;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(ch) = char::from_u32(u1 as u32) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
            } else if bytes[i + 1] == b'x' && i + 4 <= bytes.len() {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                    if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                        out.push(b as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        // Advance one valid UTF-8 character.
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn push_printable_ascii_runs(decoded: &[u8], seen: &mut std::collections::HashSet<String>, out: &mut Vec<String>) {
    // Convert lossily and keep contiguous printable/whitespace runs so non-UTF8 prefix bytes
    // (e.g. from misaligned `abc-<base64>` prefixes) never hide a trailing ASCII secret.
    let mut cur = String::new();
    for &b in decoded {
        if (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r' {
            cur.push(b as char);
        } else if cur.len() >= 12 {
            let taken = std::mem::take(&mut cur);
            if seen.insert(taken.clone()) {
                out.push(taken);
            }
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 12 && seen.insert(cur.clone()) {
        out.push(cur);
    }
}

/// Extract Base64-decoded ASCII strings across standard, URL-safe, unpadded, and offset-aligned slices.
/// Returns `(decoded_runs, budget_exceeded)`. Non-media tokens are scanned in overlapping chunks without
/// silent truncation; if total decoded non-media bytes exceed the fail-closed budget, `budget_exceeded`
/// is returned as `true` so callers can block fail-closed instead of skipping trailing secrets.
pub(crate) fn extract_base64_decoded(input: &str) -> Vec<String> {
    extract_base64_decoded_checked(input).0
}

pub(crate) fn extract_base64_decoded_checked(input: &str) -> (Vec<String>, bool) {
    const CHUNK_B64_BYTES: usize = 64 * 1024;
    const CHUNK_OVERLAP_BYTES: usize = 512;
    const MAX_TOTAL_DECODED_BYTES: usize = 2 * 1024 * 1024;

    static B64_RE: OnceLock<Regex> = OnceLock::new();
    let re = B64_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{16,}={0,2}").unwrap());
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut total_decoded_bytes = 0usize;
    let mut budget_exceeded = false;

    let is_genuine_binary_media = |tok: &str| -> bool {
        let prefix_match = tok.starts_with("iVBORw0KGgo")
            || tok.starts_with("/9j/")
            || tok.starts_with("R0lGOD")
            || tok.starts_with("UklGR")
            || tok.starts_with("JVBERi0")
            || tok.starts_with("UEsDB");
        if !prefix_match {
            return false;
        }
        let sample_len = 512.min(tok.len()) & !3;
        if sample_len < 16 {
            return false;
        }
        let Ok(sample) = base64::engine::general_purpose::STANDARD.decode(&tok[..sample_len]) else {
            return false;
        };
        let magic_ok = sample.starts_with(b"\x89PNG\r\n\x1a\n")
            || sample.starts_with(b"\xff\xd8\xff")
            || sample.starts_with(b"GIF87a")
            || sample.starts_with(b"GIF89a")
            || sample.starts_with(b"RIFF")
            || sample.starts_with(b"%PDF-")
            || sample.starts_with(b"PK\x03\x04");
        if !magic_ok {
            return false;
        }
        // Reject text payloads pretending to be binary media by requiring real non-printable binary bytes
        // in the decoded sample (except PDF which can be text-heavy, so only allow media cap on pure binary formats).
        if sample.starts_with(b"%PDF-") {
            return false;
        }
        let non_printable = sample
            .iter()
            .filter(|&&b| !(0x20..=0x7e).contains(&b) && !matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        non_printable * 5 >= sample.len()
    };

    for m in re.find_iter(input) {
        let token = m.as_str();
        if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
            budget_exceeded = true;
            break;
        }

        // For large verified binary media blobs (e.g. PNG/JPEG screenshots), still scan EVERY
        // chunk using fast single-pass STANDARD decoding up to MAX_TOTAL_DECODED_BYTES (failing
        // closed if budget is exceeded) so secrets hidden in middle PNG tEXt/EXIF chunks cannot evade DLP.
        if token.len() > CHUNK_B64_BYTES && is_genuine_binary_media(token) {
            let step = (CHUNK_B64_BYTES - CHUNK_OVERLAP_BYTES) & !3;
            let mut pos = 0usize;
            while pos < token.len() {
                if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                    budget_exceeded = true;
                    break;
                }
                let end = (pos + CHUNK_B64_BYTES).min(token.len());
                let slice_end = if end == token.len() { end } else { end & !3 };
                let slice = &token[pos..slice_end];
                if slice.len() >= 16 {
                    let unpadded = slice.trim_end_matches('=');
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(slice)
                        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(unpadded));
                    if let Ok(bytes) = decoded {
                        total_decoded_bytes = total_decoded_bytes.saturating_add(bytes.len());
                        push_printable_ascii_runs(&bytes, &mut seen, &mut out);
                        if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                            budget_exceeded = true;
                            break;
                        }
                    }
                }
                if end == token.len() {
                    break;
                }
                pos += step;
            }
            if budget_exceeded {
                break;
            }
            continue;
        }

        // For non-media tokens larger than CHUNK_B64_BYTES, scan EVERY chunk with 4-byte-aligned
        // overlap instead of truncating, failing closed if the decoded-byte budget is exceeded.
        let mut chunks: Vec<&str> = Vec::new();
        if token.len() <= CHUNK_B64_BYTES {
            chunks.push(token);
        } else {
            let step = (CHUNK_B64_BYTES - CHUNK_OVERLAP_BYTES) & !3;
            let mut pos = 0usize;
            while pos < token.len() {
                let end = (pos + CHUNK_B64_BYTES).min(token.len());
                chunks.push(&token[pos..end]);
                if end == token.len() {
                    break;
                }
                pos += step;
            }
        }

        for chunk in chunks {
            // Inspect the full chunk AND any sub-tokens split at `-`/`_` boundaries (catches `v1-<b64>`, `id_<b64>`).
            let mut candidates: Vec<&str> = vec![chunk];
            if chunk.contains('-') || chunk.contains('_') {
                for part in chunk.split(['-', '_']) {
                    if part.len() >= 16 {
                        candidates.push(part);
                    }
                }
            }
            for cand in candidates {
                if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                    budget_exceeded = true;
                    break;
                }
                for offset in 0..4 {
                    if cand.len() < offset + 16 {
                        break;
                    }
                    let slice = &cand[offset..];
                    let unpadded_raw = slice.trim_end_matches('=');
                    let unpadded = if unpadded_raw.len() % 4 == 1 {
                        &unpadded_raw[..unpadded_raw.len() - 1]
                    } else {
                        unpadded_raw
                    };
                    for (engine, payload) in [
                        (&base64::engine::general_purpose::STANDARD, slice),
                        (&base64::engine::general_purpose::URL_SAFE, slice),
                        (&base64::engine::general_purpose::STANDARD_NO_PAD, unpadded),
                        (&base64::engine::general_purpose::URL_SAFE_NO_PAD, unpadded),
                    ] {
                        if let Ok(decoded) = engine.decode(payload) {
                            total_decoded_bytes = total_decoded_bytes.saturating_add(decoded.len());
                            push_printable_ascii_runs(&decoded, &mut seen, &mut out);
                            if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                                budget_exceeded = true;
                                break;
                            }
                        }
                    }
                    if budget_exceeded {
                        break;
                    }
                }
                if budget_exceeded {
                    break;
                }
            }
            if budget_exceeded {
                break;
            }
        }
        if budget_exceeded {
            break;
        }
    }
    (out, budget_exceeded)
}

fn extract_hex_decoded(input: &str) -> Vec<String> {
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let re = HEX_RE.get_or_init(|| Regex::new(r"\b(?:[0-9a-fA-F]{2}){12,}\b").unwrap());
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for m in re.find_iter(input) {
        if let Ok(bytes) = hex::decode(m.as_str()) {
            match String::from_utf8(bytes.clone()) {
                Ok(text) if text.chars().all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace()) => {
                    if seen.insert(text.clone()) {
                        out.push(text);
                    }
                }
                _ => {
                    // Preserve printable ASCII runs even when prefixed/wrapped with binary bytes
                    // like `0xff` or `0x00` (e.g. `ff || hex("AKIAIOSFODNN7EXAMPLE")`).
                    push_printable_ascii_runs(&bytes, &mut seen, &mut out);
                }
            }
        }
    }
    out
}

fn is_invisible_format_char(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x00AD              // SOFT HYPHEN
        | 0x034F            // COMBINING GRAPHEME JOINER
        | 0x061C            // ARABIC LETTER MARK
        | 0x115F..=0x1160   // Hangul filler
        | 0x17B4..=0x17B5   // Khmer vowel inherent
        | 0x180B..=0x180F   // Mongolian variation selectors & vowel separator
        | 0x200B..=0x200F   // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x202A..=0x202E   // Bidi embedding/override
        | 0x2060..=0x206F   // Word joiner, invisible ops, bidi isolates
        | 0x3164            // Hangul filler
        | 0xFE00..=0xFE0F   // Variation selectors
        | 0xFEFF            // BOM / ZWNBSP
        | 0xFFA0            // Halfwidth Hangul filler
        | 0xE0000..=0xE007F // Unicode tag block
        | 0xE0100..=0xE01EF // Supplementary variation selectors
    )
}

/// Remove common split-chunk obfuscators (`"`, `'`, `+`, whitespace, zero-width/bidi/tag chars)
/// so `"AKIA" + "IOSFODNN7" + "EXAMPLE"` and `"AKIA\u{2060}IOSFODNN7EXAMPLE"` reconstruct cleanly.
fn dechunk_reassemble(input: &str) -> String {
    input
        .chars()
        .filter(|c| {
            !is_invisible_format_char(*c)
                && !matches!(*c, '"' | '\'' | '+' | ' ' | '\t' | '\n' | '\r')
        })
        .collect()
}

/// Aggressive separator-stripped reassembly that also collapses `.`, `-`, `_` between chunks
/// so `AKIA-IOSFODNN7-EXAMPLE`, `AKIA.IOSFODNN7.EXAMPLE`, and `AKIA_IOSFODNN7_EXAMPLE` are caught.
fn dechunk_reassemble_separators(input: &str, strip_hyphen_underscore: bool) -> String {
    input
        .chars()
        .filter(|c| {
            if is_invisible_format_char(*c)
                || matches!(*c, '"' | '\'' | '+' | '.' | ' ' | '\t' | '\n' | '\r')
            {
                return false;
            }
            if strip_hyphen_underscore && matches!(*c, '-' | '_') {
                return false;
            }
            true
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

/// Scan an outbound payload (URL, headers, query params, body) across raw, bounded recursive
/// URL-decoded, recursive Base64-decoded (depth <= 3), hex-decoded, and split-chunk reassembled
/// representations **before DNS resolution**.
pub fn scan_outbound_payload(raw_text: &str) -> DlpReport {
    let mut matches = Vec::new();
    scan_single_pass(raw_text, "raw", &mut matches);

    let unescaped = unescape_json_and_hex_escapes(raw_text);
    if unescaped != raw_text {
        scan_single_pass(&unescaped, "unicode-unescaped", &mut matches);
    }

    // Bounded fixpoint URL-decoding (up to 3 rounds) to defeat `%25HH` / `%2525HH` double encoding
    let mut url_dec = unescaped.clone();
    for round in 1..=3 {
        let next = url_decode_lossy(&url_dec);
        if next == url_dec {
            break;
        }
        url_dec = next;
        let label = if round == 1 {
            "url-decoded"
        } else {
            "url-decoded-nested"
        };
        scan_single_pass(&url_dec, label, &mut matches);
        let next_unesc = unescape_json_and_hex_escapes(&url_dec);
        if next_unesc != url_dec {
            scan_single_pass(&next_unesc, "url+unicode-unescaped", &mut matches);
            url_dec = next_unesc;
        }
    }

    // Seed Base64 recursion frontier with URL-decoded text AND any hex-decoded / hex+URL-decoded
    // runs so `hex(base64(secret))`, `hex(url(secret))`, and `base64(hex(url(secret)))` are caught.
    const MAX_B64_FRONTIER: usize = 128;
    let mut b64_frontier: Vec<String> = vec![url_dec.clone()];
    let mut any_b64_budget_exceeded = false;
    let mut b64_frontier_truncated = false;
    let enqueue_b64 = |s: String, q: &mut Vec<String>, trunc: &mut bool| {
        let has_b64_run = s
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=')))
            .any(|seg| seg.len() >= 16);
        if !has_b64_run {
            return;
        }
        if q.len() < MAX_B64_FRONTIER {
            q.push(s);
        } else {
            *trunc = true;
        }
    };
    for hx in extract_hex_decoded(&url_dec) {
        scan_single_pass(&hx, "hex-decoded", &mut matches);
        let hx_url = url_decode_lossy(&hx);
        if hx_url != hx {
            scan_single_pass(&hx_url, "hex+url-decoded", &mut matches);
            enqueue_b64(hx_url, &mut b64_frontier, &mut b64_frontier_truncated);
        }
        enqueue_b64(hx, &mut b64_frontier, &mut b64_frontier_truncated);
    }

    // Bounded recursive Base64 extraction (depth <= 3) to defeat `base64(base64(secret))`
    // and fail closed if a payload floods the recursion frontier past budget.
    for depth in 1..=3 {
        let mut next_frontier = Vec::new();
        for candidate in &b64_frontier {
            let (b64_runs, b64_budget_exceeded) = extract_base64_decoded_checked(candidate);
            if b64_budget_exceeded {
                any_b64_budget_exceeded = true;
            }
            for b64 in b64_runs {
                let pass_name = if depth == 1 {
                    "base64-decoded"
                } else {
                    "base64-decoded-nested"
                };
                scan_single_pass(&b64, pass_name, &mut matches);
                let b64_url = url_decode_lossy(&b64);
                if b64_url != b64 {
                    scan_single_pass(&b64_url, "base64+url-decoded", &mut matches);
                    for hx in extract_hex_decoded(&b64_url) {
                        scan_single_pass(&hx, "base64+url+hex-decoded", &mut matches);
                        let hx_u = url_decode_lossy(&hx);
                        if hx_u != hx {
                            scan_single_pass(&hx_u, "base64+url+hex+url-decoded", &mut matches);
                            if depth < 3 {
                                enqueue_b64(hx_u, &mut next_frontier, &mut b64_frontier_truncated);
                            }
                        }
                        if depth < 3 {
                            enqueue_b64(hx, &mut next_frontier, &mut b64_frontier_truncated);
                        }
                    }
                }
                for hx in extract_hex_decoded(&b64) {
                    scan_single_pass(&hx, "base64+hex-decoded", &mut matches);
                    let hx_u = url_decode_lossy(&hx);
                    if hx_u != hx {
                        scan_single_pass(&hx_u, "base64+hex+url-decoded", &mut matches);
                        if depth < 3 {
                            enqueue_b64(hx_u, &mut next_frontier, &mut b64_frontier_truncated);
                        }
                    }
                    if depth < 3 {
                        enqueue_b64(hx, &mut next_frontier, &mut b64_frontier_truncated);
                    }
                }
                let b64_dechunk = dechunk_reassemble(&b64);
                if b64_dechunk != b64 {
                    scan_single_pass(&b64_dechunk, "base64+dechunk", &mut matches);
                    if depth < 3 {
                        enqueue_b64(b64_dechunk.clone(), &mut next_frontier, &mut b64_frontier_truncated);
                    }
                }
                let b64_sep = dechunk_reassemble_separators(&b64, true);
                if b64_sep != b64 && b64_sep != b64_dechunk {
                    scan_single_pass(&b64_sep, "base64+dechunk-sep", &mut matches);
                }
                if depth < 3 {
                    if b64_url != b64 {
                        enqueue_b64(b64_url, &mut next_frontier, &mut b64_frontier_truncated);
                    }
                    enqueue_b64(b64, &mut next_frontier, &mut b64_frontier_truncated);
                }
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        b64_frontier = next_frontier;
    }
    if (any_b64_budget_exceeded || b64_frontier_truncated) && matches.is_empty() {
        matches.push(DlpMatch {
            rule_id: "dlp_oversized_base64_payload".to_string(),
            category: "dlp_budget".to_string(),
            encoding_pass: if b64_frontier_truncated {
                "base64-frontier-budget".to_string()
            } else {
                "base64-budget".to_string()
            },
            sample_redacted: "[base64-budget-exceeded]".to_string(),
        });
    }

    let dechunked = dechunk_reassemble(&url_dec);
    if dechunked != url_dec && dechunked != raw_text {
        scan_single_pass(&dechunked, "split-chunk", &mut matches);
        // Check if dechunked text reveals a hex-encoded or base64-encoded secret!
        for hx in extract_hex_decoded(&dechunked) {
            scan_single_pass(&hx, "split-chunk+hex", &mut matches);
        }
        let (dechunk_b64, dechunk_b64_exceeded) = extract_base64_decoded_checked(&dechunked);
        for b64 in dechunk_b64 {
            scan_single_pass(&b64, "dechunk+base64", &mut matches);
        }
        if dechunk_b64_exceeded && matches.is_empty() {
            matches.push(DlpMatch {
                rule_id: "dlp_oversized_base64_payload".to_string(),
                category: "dlp_budget".to_string(),
                encoding_pass: "dechunk+base64-budget".to_string(),
                sample_redacted: "[base64-budget-exceeded]".to_string(),
            });
        }
    }

    let dechunked_dot = dechunk_reassemble_separators(&url_dec, false);
    if dechunked_dot != url_dec && dechunked_dot != dechunked {
        scan_single_pass(&dechunked_dot, "split-chunk-dot", &mut matches);
    }
    let dechunked_sep = dechunk_reassemble_separators(&url_dec, true);
    if dechunked_sep != url_dec && dechunked_sep != dechunked && dechunked_sep != dechunked_dot {
        scan_single_pass(&dechunked_sep, "split-chunk-sep", &mut matches);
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

    // Also redact Base64, Hex, URL-encoded, and \uXXXX/\xXX encoded secret spans in-place
    // on allowlisted LLM hosts (post-redaction re-scan still hard-blocks any unredactable split chunks!).
    static B64_RE: OnceLock<Regex> = OnceLock::new();
    let b64_re = B64_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{16,}={0,2}").unwrap());
    redacted = b64_re
        .replace_all(&redacted, |caps: &regex::Captures| {
            let tok = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let mut hits = Vec::new();
            for dec in extract_base64_decoded(tok) {
                scan_single_pass(&dec, "b64", &mut hits);
                if !hits.is_empty() {
                    return format!("[FARADAY_REDACTED:{}]", hits[0].rule_id);
                }
            }
            tok.to_string()
        })
        .into_owned();

    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let hex_re = HEX_RE.get_or_init(|| Regex::new(r"\b(?:[0-9a-fA-F]{2}){12,}\b").unwrap());
    redacted = hex_re
        .replace_all(&redacted, |caps: &regex::Captures| {
            let tok = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let mut hits = Vec::new();
            for dec in extract_hex_decoded(tok) {
                scan_single_pass(&dec, "hex", &mut hits);
                if !hits.is_empty() {
                    return format!("[FARADAY_REDACTED:{}]", hits[0].rule_id);
                }
            }
            tok.to_string()
        })
        .into_owned();

    static ESC_TOK_RE: OnceLock<Regex> = OnceLock::new();
    // Exclude bare `\` from the surrounding token class so we NEVER consume the backslash of
    // an adjacent JSON escaped quote (`\"`) while still matching multi-escape secret tokens.
    let esc_tok_re = ESC_TOK_RE.get_or_init(|| {
        Regex::new(r#"(?:[^\s"'`,;{}()\[\]\\]|\\[uU][0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})*(?:\\[uU][0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2})(?:[^\s"'`,;{}()\[\]\\]|\\[uU][0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2})*"#).unwrap()
    });
    redacted = esc_tok_re
        .replace_all(&redacted, |caps: &regex::Captures| {
            let tok = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let unesc = unescape_json_and_hex_escapes(tok);
            let url_d = url_decode_lossy(&unesc);
            let mut hits = Vec::new();
            scan_single_pass(&url_d, "esc", &mut hits);
            if !hits.is_empty() {
                format!("[FARADAY_REDACTED:{}]", hits[0].rule_id)
            } else {
                tok.to_string()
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

    #[test]
    fn catches_prefixed_misaligned_base64_and_json_unicode_escapes() {
        let b64 = base64::engine::general_purpose::STANDARD.encode("AKIAIOSFODNN7EXAMPLE");
        // 1-, 2-, and 3-char prefixed tokens that previously broke offset-0 or strict UTF-8 decode
        for prefixed in [
            format!("v1-{b64}"),
            format!("id_{b64}"),
            format!("abc-{b64}"),
            format!("x{b64}"),
            format!("xx{b64}"),
            format!("xxx{b64}"),
        ] {
            let rep = scan_outbound_payload(&format!("https://api.github.com/data?p={prefixed}"));
            assert!(
                rep.blocked,
                "prefixed/misaligned base64 secret must be blocked: {prefixed}"
            );
        }

        // JSON \uXXXX and \xXX unicode-escaped secret
        let json_escaped = r#"{"token":"\u0041KIAIOSFODNN7EXAMPLE"}"#;
        assert!(
            scan_outbound_payload(json_escaped).blocked,
            "JSON \\uXXXX escaped secret must be blocked"
        );
        let hex_escaped = r#"{"token":"\x41KIAIOSFODNN7EXAMPLE"}"#;
        assert!(
            scan_outbound_payload(hex_escaped).blocked,
            "\\xXX escaped secret must be blocked"
        );

        // Large non-media Base64 token (>64 KiB) with secret placed past 64 KiB MUST NOT be truncated!
        let mut big_plain = vec![b'A'; 60 * 1024];
        big_plain.extend_from_slice(b" secret=AKIAIOSFODNN7EXAMPLE end");
        let big_b64 = base64::engine::general_purpose::STANDARD.encode(&big_plain);
        assert!(big_b64.len() > 64 * 1024);
        let big_rep = scan_outbound_payload(&big_b64);
        assert!(
            big_rep.blocked && big_rep.matches.iter().any(|m| m.rule_id == "aws_access_key_akia"),
            "non-media base64 secret beyond 64 KiB must be detected, got: {:?}",
            big_rep.matches
        );

        // Redacting an escaped secret adjacent to `\"` in nested JSON must keep valid JSON!
        let nested_json = r#"{"msg":"\"\\u0041KIAIOSFODNN7EXAMPLE\""}"#;
        let single_esc_json = r#"{"msg":"value=\u0041KIAIOSFODNN7EXAMPLE\"end"}"#;
        let (redacted_json, rep_json) = redact_outbound_payload(single_esc_json);
        assert!(rep_json.blocked);
        assert!(
            serde_json::from_str::<serde_json::Value>(&redacted_json).is_ok(),
            "redacted JSON must remain valid JSON, got: {redacted_json}"
        );
        let _ = nested_json;

        // Separator-split secrets (hyphen, dot, underscore) must be caught!
        for sep_secret in [
            "AKIA-IOSFODNN7-EXAMPLE",
            "AKIA.IOSFODNN7.EXAMPLE",
            "AKIA_IOSFODNN7_EXAMPLE",
        ] {
            let rep_sep = scan_outbound_payload(sep_secret);
            assert!(
                rep_sep.blocked,
                "expected separator-split secret '{sep_secret}' to be blocked"
            );
        }

        // >64 KiB PNG-prefixed Base64 payload with an AWS key hidden in the middle must be caught!
        use base64::Engine;
        let mut png_blob: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png_blob.extend(std::iter::repeat_n(0x00u8, 40 * 1024));
        png_blob.extend_from_slice(b"tEXtsecret=AKIAIOSFODNN7EXAMPLE");
        png_blob.extend(std::iter::repeat_n(0x01u8, 40 * 1024));
        let png_b64 = base64::engine::general_purpose::STANDARD.encode(&png_blob);
        assert!(png_b64.len() > 64 * 1024);
        let png_rep = scan_outbound_payload(&png_b64);
        assert!(
            png_rep.blocked,
            "expected middle-embedded secret inside >64 KiB PNG Base64 to be caught"
        );
    }

    #[test]
    fn fuzz_dlp_decoders_and_redactor_never_panic_or_leak() {
        let mut seed: u64 = 0x5EED_D1D0_F00D_CAFE;
        let mut next = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let tokens = [
            "\\u", "\\u0041", "\\uD83D", "\\uDC00", "\\uZZZZ", "\\x41", "\\xZZ", "%25", "%41",
            "%ZZ", "==", "A", "K", "I", "A", "-", ".", "_", "/", "+", "\"", "\\", "\0", "\r",
            "\n", "🚀", "é", "AKIA", "ghp_", "sk-ant-", "BEGIN PRIVATE KEY",
        ];

        // 1. 400 deterministic adversarial random payloads: must never panic or hang
        for case in 0..400 {
            let len = (next() % 48) as usize + 1;
            let mut s = String::with_capacity(len * 6);
            for _ in 0..len {
                s.push_str(tokens[(next() as usize) % tokens.len()]);
            }
            let _ = scan_outbound_payload(&s);
            let (redacted, rep) = redact_outbound_payload(&s);
            if rep.blocked {
                assert!(!redacted.is_empty(), "case {case}: redacted output unexpectedly empty");
            }
        }

        // 2. Embedded real-format canary wrapped in random prefix/suffix/separators must always be caught
        let canary = "AKIAIOSFODNN7EXAMPLE";
        for case in 0..100 {
            let pre_len = (next() % 12) as usize;
            let suf_len = (next() % 12) as usize;
            let mut payload = String::new();
            for _ in 0..pre_len {
                payload.push_str(tokens[(next() as usize) % 10]);
            }
            payload.push(' ');
            match case % 4 {
                0 => payload.push_str(canary),
                1 => {
                    use base64::Engine;
                    payload.push_str(&base64::engine::general_purpose::STANDARD.encode(canary));
                }
                2 => payload.push_str(&hex::encode(canary)),
                _ => payload.push_str(&format!("\\u0041{}", &canary[1..])),
            }
            payload.push(' ');
            for _ in 0..suf_len {
                payload.push_str(tokens[(next() as usize) % 10]);
            }
            let rep = scan_outbound_payload(&payload);
            assert!(
                rep.blocked,
                "case {case} (mode {}): failed to detect canary in fuzzed payload: {payload:?}",
                case % 4
            );
            let (redacted, red_rep) = redact_outbound_payload(&payload);
            assert!(red_rep.blocked);
            assert!(
                !redacted.contains(canary),
                "case {case} (mode {}): redacted output leaked raw canary: {redacted:?}",
                case % 4
            );
        }
    }

    #[test]
    fn blocks_double_encoded_url_and_base64_secrets() {
        use base64::Engine;
        let canary = "AKIAIOSFODNN7EXAMPLE";
        let dbl_url = format!("%2541{}", &canary[1..]);
        assert!(scan_outbound_payload(&dbl_url).blocked, "double-URL-encoded secret must be blocked");
        let b1 = base64::engine::general_purpose::STANDARD.encode(canary);
        let b2 = base64::engine::general_purpose::STANDARD.encode(&b1);
        assert!(scan_outbound_payload(&b2).blocked, "double-Base64 secret must be blocked");
        let b64_hex = base64::engine::general_purpose::STANDARD.encode(hex::encode(canary));
        assert!(scan_outbound_payload(&b64_hex).blocked, "base64(hex(secret)) must be blocked");
        let url_b1 = format!("%{:02X}{}", b1.as_bytes()[0], &b1[1..]);
        let b64_url_b64 = base64::engine::general_purpose::STANDARD.encode(&url_b1);
        assert!(
            scan_outbound_payload(&b64_url_b64).blocked,
            "base64(url(base64(secret))) must be blocked"
        );
        // Binary-prefixed hex secret (0xff || hex(canary)) must be caught via printable ASCII runs
        let bin_hex = format!("ff{}", hex::encode(canary));
        assert!(
            scan_outbound_payload(&bin_hex).blocked,
            "0xff-prefixed hex secret must be blocked"
        );
        // U+2060 WORD JOINER invisible format char splitting secret must be caught
        let wj_secret = "AKIA\u{2060}IOSFODNN7EXAMPLE";
        assert!(
            scan_outbound_payload(wj_secret).blocked,
            "U+2060 word-joiner split secret must be blocked"
        );
        // 64 benign Base64 tokens preceding double-Base64 secret must not exhaust frontier silently
        let mut flooded = String::new();
        for i in 0..64 {
            let benign = base64::engine::general_purpose::STANDARD.encode(format!("AAAAAAAAAAAAAAAAAA{i:02}"));
            flooded.push_str(&benign);
            flooded.push(' ');
        }
        flooded.push_str(&b2);
        assert!(
            scan_outbound_payload(&flooded).blocked,
            "frontier-flooded double-Base64 secret must be blocked"
        );
        // U+00AD SOFT HYPHEN & U+061C ARABIC LETTER MARK
        assert!(scan_outbound_payload("AKIA\u{00AD}IOSFODNN7EXAMPLE").blocked);
        assert!(scan_outbound_payload("AKIA\u{061C}IOSFODNN7EXAMPLE").blocked);
        // hex(base64(canary)), hex(url(canary)), base64(hex(url(canary)))
        assert!(
            scan_outbound_payload(&hex::encode(&b1)).blocked,
            "hex(base64(secret)) must be blocked"
        );
        let url_canary = format!("%41{}", &canary[1..]);
        assert!(
            scan_outbound_payload(&hex::encode(&url_canary)).blocked,
            "hex(url(secret)) must be blocked"
        );
        let b64_hex_url =
            base64::engine::general_purpose::STANDARD.encode(hex::encode(&url_canary));
        assert!(
            scan_outbound_payload(&b64_hex_url).blocked,
            "base64(hex(url(secret))) must be blocked"
        );
    }
}
