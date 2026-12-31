export type NavTab = 'overview' | 'audit' | 'policy' | 'mdm' | 'redteam' | 'setup';

export interface ReceiptVerification {
  total_receipts: number;
  valid_receipts: number;
  invalid_receipts: number;
  errors: string[];
}

export interface OcsfEvent {
  time?: string;
  status?: string;
  activity_name?: string;
  message?: string;
  faraday?: {
    actor_tool?: string;
    target?: string;
    session_id?: string;
    category?: string;
    [key: string]: unknown;
  };
}

export interface SignedReceipt {
  session_id: string;
  timestamp: string;
  event_type: string;
  decision: string;
  actor_tool: string;
  target: string;
  reason: string;
  sha256_payload: string;
  pubkey_hex: string;
  signature_hex: string;
}

export interface BlocksByCategory {
  dlp?: number;
  ssrf?: number;
  policy?: number;
  mcp_rug_pull?: number;
  lethal_trifecta?: number;
  hooks?: number;
  budget?: number;
  other?: number;
}

export interface TelemetrySnapshot {
  total_events: number;
  blocked_events: number;
  redacted_events: number;
  allowed_events: number;
  tainted_sessions: number;
  buckets_60s: number[];
  blocks_by_category: BlocksByCategory;
  receipt_verification?: ReceiptVerification;
  recent_events?: OcsfEvent[];
  recent_receipts?: SignedReceipt[];
}

export interface DryRunSummary {
  backend: string;
  namespaces: string[];
  landlock_abi: number | null;
  unset_sockets: string[];
  masked_secret_files: string[];
  pid_limit_note: string;
  seccomp_blocked_syscalls: string[];
  read_only_subpaths: string[];
}

export interface NetworkRule {
  host: string;
  tools?: string[];
  methods?: string[];
  write_paths_allow?: string[];
}

export interface PolicyLimits {
  max_session_usd?: number;
  max_requests_per_session?: number | null;
  max_mcp_retries_per_tool?: number;
  max_memory_mb?: number;
  max_pids?: number;
}

export interface FaradayPolicy {
  version?: number;
  network?: {
    mode?: string;
    rules?: NetworkRule[];
  };
  limits?: PolicyLimits;
  workspace?: {
    read_only_subpaths?: string[];
  };
}

export interface SelftestCheck {
  id: number;
  name: string;
  passed: boolean;
  detail: string;
}

export interface SelftestReport {
  total: number;
  passed: number;
  failed: number;
  checks: SelftestCheck[];
}

export interface OverviewResponse {
  version: string;
  faraday_home: string;
  workspace_root: string;
  tls_status: string;
  dry_run: DryRunSummary | null;
  policy: FaradayPolicy;
  telemetry: TelemetrySnapshot;
  selftest: {
    running: boolean;
    report: SelftestReport | null;
  };
}

export interface PolicyResponse {
  yaml: string;
  policy: FaradayPolicy;
}

export interface PolicyValidateResponse {
  valid: boolean;
  policy?: FaradayPolicy;
  error?: string;
}

export interface PolicySaveResponse {
  saved: boolean;
  policy_path?: string;
  policy?: FaradayPolicy;
  yaml?: string;
  error?: string;
}

export interface MdmFile {
  path: string;
  name: string;
  content: string;
}

export interface MdmHarness {
  name: string;
  files: MdmFile[];
}

export interface MdmResponse {
  harnesses: MdmHarness[];
  total_files: number;
  warnings: string[];
}

export interface HookDecision {
  allow: boolean;
  reason?: string;
  rule_id?: string;
  redacted_output?: string;
  [key: string]: unknown;
}

export interface HookTestResponse {
  mode: 'pre' | 'post';
  elapsed_us: number;
  decision: HookDecision;
  adapters: Record<string, unknown>;
  error?: string;
}

export interface SetupAgentInfo {
  id: string;
  display_name: string;
  preset: string;
  installed: boolean;
  binary_path: string | null;
  auth_status:
    | 'overlay-ready'
    | 'api-key-phantom-ready'
    | 'needs-isolated-login'
    | 'unconfigured'
    | 'not-installed'
    | string;
  hook_format: string | null;
  run_example: string;
}

export interface SetupStatusResponse {
  workspace_root: string;
  faraday_home: string;
  policy_exists: boolean;
  policy_path: string;
  tests_locked: boolean;
  tls_status: string;
  shims_dir: string;
  shims_installed_count: number;
  shims_total_supported: number;
  hooks: {
    claude?: boolean;
    cursor?: boolean;
    agy?: boolean;
    omp?: boolean;
  };
  agents: SetupAgentInfo[];
}

export interface SetupApplyResponse {
  saved: boolean;
  policy_path?: string;
  applied_presets?: string[];
  lock_tests?: boolean;
  yaml?: string;
  policy?: FaradayPolicy;
  error?: string;
}

export interface SetupTlsInitResponse {
  ok: boolean;
  ca_cert_pem?: string;
  tls_status?: string;
  error?: string;
}

export interface SetupControlsResponse {
  ok: boolean;
  installed_hooks?: string[];
  warnings?: string[];
  shims_installed?: number;
  shims_dir?: string | null;
  error?: string;
}
