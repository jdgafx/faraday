use faraday_core::{
    collect_live_telemetry, verify_home_receipts, LiveTelemetrySnapshot, Policy, Result,
    SelftestReport, SignedReceipt, VerificationReport,
};
use faraday_hooks::export_mdm_bundle;
use faraday_sandbox::dry_run_summary;
use faraday_sandbox::linux::DryRunReport;
use faraday_wire::tls_inspection_status;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Overview,
    Audit,
    Policy,
    Mdm,
    Selftest,
}

impl TuiTab {
    pub const ALL: [TuiTab; 5] = [
        TuiTab::Overview,
        TuiTab::Audit,
        TuiTab::Policy,
        TuiTab::Mdm,
        TuiTab::Selftest,
    ];

    pub fn index(self) -> usize {
        match self {
            TuiTab::Overview => 0,
            TuiTab::Audit => 1,
            TuiTab::Policy => 2,
            TuiTab::Mdm => 3,
            TuiTab::Selftest => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TuiTab::Overview => "1 Overview",
            TuiTab::Audit => "2 Audit",
            TuiTab::Policy => "3 Policy",
            TuiTab::Mdm => "4 MDM (9)",
            TuiTab::Selftest => "5 Selftest",
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    pub fn parse(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "audit" | "receipts" => Self::Audit,
            "policy" | "sandbox" => Self::Policy,
            "mdm" | "fleet" => Self::Mdm,
            "selftest" | "redteam" => Self::Selftest,
            _ => Self::Overview,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TuiConfig {
    pub faraday_home: PathBuf,
    pub workspace_root: PathBuf,
    pub policy: Policy,
    pub faraday_bin: PathBuf,
    pub initial_tab: TuiTab,
}

#[derive(Debug, Clone)]
pub struct MdmHarnessEntry {
    pub name: String,
    pub files: Vec<(String, String)>,
}

pub struct App {
    pub cfg: TuiConfig,
    pub active_tab: TuiTab,
    pub telemetry: LiveTelemetrySnapshot,
    pub dry_run: Option<DryRunReport>,
    pub tls_status: String,
    pub mdm_harnesses: Vec<MdmHarnessEntry>,
    pub mdm_warnings: Vec<String>,
    pub selftest_report: Option<SelftestReport>,
    pub selftest_running: bool,
    pub verification_override: Option<VerificationReport>,
    pub audit_filter: String,
    pub filter_mode: bool,
    pub selected_receipt_idx: usize,
    pub mdm_selected_harness: usize,
    pub mdm_selected_file: usize,
    pub mdm_scroll: u16,
    pub show_help: bool,
    pub status_message: Option<String>,
    pub should_quit: bool,
}

impl App {
    pub fn new(cfg: TuiConfig) -> Self {
        let telemetry = collect_live_telemetry(&cfg.faraday_home);
        let tls_status = tls_inspection_status(&cfg.faraday_home);
        let dry_run = dry_run_summary(&cfg.policy, &cfg.workspace_root, false)
            .ok()
            .and_then(|s| serde_json::from_str::<DryRunReport>(&s).ok());

        let (mdm_harnesses, mdm_warnings) = load_mdm_in_memory(&cfg.policy, Path::new("faraday"));

        Self {
            active_tab: cfg.initial_tab,
            cfg,
            telemetry,
            dry_run,
            tls_status,
            mdm_harnesses,
            mdm_warnings,
            selftest_report: None,
            selftest_running: false,
            verification_override: None,
            audit_filter: String::new(),
            filter_mode: false,
            selected_receipt_idx: 0,
            mdm_selected_harness: 0,
            mdm_selected_file: 0,
            mdm_scroll: 0,
            show_help: false,
            status_message: None,
            should_quit: false,
        }
    }

    pub fn refresh_live(&mut self) {
        self.telemetry = collect_live_telemetry(&self.cfg.faraday_home);
        self.tls_status = tls_inspection_status(&self.cfg.faraday_home);
        let max_len = self.filtered_receipts().len();
        if max_len == 0 {
            self.selected_receipt_idx = 0;
        } else if self.selected_receipt_idx >= max_len {
            self.selected_receipt_idx = max_len - 1;
        }
    }

    pub fn run_verify_receipts(&mut self) {
        let rep = verify_home_receipts(&self.cfg.faraday_home);
        self.status_message = Some(if rep.total_receipts == 0 {
            "No receipts on disk yet to verify".to_string()
        } else if rep.invalid_receipts == 0 {
            format!("Ed25519 verified: {}/{} valid", rep.valid_receipts, rep.total_receipts)
        } else {
            format!(
                "TAMPER ALERT: {} invalid of {} receipts!",
                rep.invalid_receipts, rep.total_receipts
            )
        });
        self.verification_override = Some(rep);
    }

    pub fn export_mdm_to_home(&mut self) -> Result<()> {
        let out = self.cfg.faraday_home.join("mdm-export");
        let rep = export_mdm_bundle(&out, &self.cfg.policy, Path::new("faraday"))?;
        self.status_message = Some(format!(
            "Exported {} MDM files to {}",
            rep.files_written.len(),
            out.display()
        ));
        Ok(())
    }

    pub fn filtered_receipts(&self) -> Vec<&SignedReceipt> {
        let needle = self.audit_filter.trim().to_ascii_lowercase();
        self.telemetry
            .recent_receipts
            .iter()
            .filter(|r| {
                if needle.is_empty() {
                    return true;
                }
                r.event_type.to_ascii_lowercase().contains(&needle)
                    || r.actor_tool.to_ascii_lowercase().contains(&needle)
                    || r.target.to_ascii_lowercase().contains(&needle)
                    || r.decision.to_ascii_lowercase().contains(&needle)
                    || r.reason.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn active_verification(&self) -> Option<&VerificationReport> {
        self.verification_override
            .as_ref()
            .or(self.telemetry.receipt_verification.as_ref())
    }

    pub fn selected_mdm_file(&self) -> Option<(&str, &str)> {
        let h = self.mdm_harnesses.get(self.mdm_selected_harness)?;
        let (path, content) = h.files.get(self.mdm_selected_file)?;
        Some((path.as_str(), content.as_str()))
    }
}

/// Export all 9 MDM harnesses into an ephemeral TempDir, read contents into memory,
/// and drop the TempDir immediately (zero host pollution).
fn load_mdm_in_memory(policy: &Policy, faraday_bin: &Path) -> (Vec<MdmHarnessEntry>, Vec<String>) {
    let Ok(tmp) = tempfile::tempdir() else {
        return (Vec::new(), vec!["failed to create temp dir for MDM preview".to_string()]);
    };
    let Ok(rep) = export_mdm_bundle(tmp.path(), policy, faraday_bin) else {
        return (Vec::new(), vec!["failed to generate MDM preview".to_string()]);
    };
    let mut entries = Vec::new();
    for harness in &rep.harnesses {
        let prefix = format!("{harness}/");
        let mut files = Vec::new();
        for rel in &rep.files_written {
            if rel.starts_with(&prefix) {
                let content = fs::read_to_string(tmp.path().join(rel)).unwrap_or_default();
                files.push((rel.clone(), content));
            }
        }
        entries.push(MdmHarnessEntry {
            name: harness.clone(),
            files,
        });
    }
    (entries, rep.warnings)
}
