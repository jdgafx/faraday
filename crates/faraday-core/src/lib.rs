pub mod error;
pub mod policy;
pub mod receipt;
pub mod stats;
pub mod telemetry;

pub use error::{FaradayError, Result, EXIT_FAIL_CLOSED};
pub use policy::{
    is_safe_env_template, resolve_faraday_home, AgentPreset, NetworkMode, NetworkRule,
    PhantomEnvSpec, Policy,
};
pub use receipt::{
    append_receipt, load_or_create_signing_key, sha256_hex, sign_receipt,
    sign_test_delete_approval, verify_receipt, verify_receipt_file, verify_test_delete_approval,
    SignedReceipt, VerificationReport,
};
pub use stats::{
    collect_live_telemetry, collect_live_telemetry_at, verify_home_receipts, CategoryCounts,
    LiveTelemetrySnapshot, SelftestCheck, SelftestReport,
};
pub use telemetry::{append_ocsf_event, OcsfEvent};
