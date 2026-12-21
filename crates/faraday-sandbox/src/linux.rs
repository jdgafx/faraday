use faraday_core::{FaradayError, NetworkMode, Policy, Result, EXIT_FAIL_CLOSED};
use globset::{Glob, GlobSet, GlobSetBuilder};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

type HmacSha256 = Hmac<Sha256>;

/// Ephemeral spec passed from host `faraday run` to `_exec-inner` inside `bwrap`.
/// `_exec-inner` reads and immediately deletes this file before spawning `_exec-agent`,
/// so the untrusted agent never sees `bridge_hmac_key_hex`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InnerSpec {
    pub workspace_root: PathBuf,
    pub home_dir: PathBuf,
    pub run_dir: PathBuf,
    pub wire_sock_path: Option<PathBuf>,
    pub bridge_hmac_key_hex: String,
    pub network_mode: NetworkMode,
    pub strip_all_except: Vec<String>,
    pub unset_sockets: Vec<String>,
    pub max_memory_mb: u64,
    pub max_pids: u64,
    pub ssl_cert_file: Option<PathBuf>,
    pub enforce_landlock: bool,
    pub enforce_seccomp: bool,
    pub extra_env: Vec<(String, String)>,
}

/// Summary printed by `faraday run --dry-run -v`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunReport {
    pub backend: String,
    pub bwrap_path: String,
    pub workspace_root: String,
    pub namespaces: Vec<String>,
    pub landlock_abi: Option<i32>,
    pub seccomp_blocked_syscalls: Vec<String>,
    pub read_only_subpaths: Vec<String>,
    pub masked_secret_files: Vec<String>,
    pub stripped_env_allowlist: Vec<String>,
    pub unset_sockets: Vec<String>,
    pub network_mode: String,
    pub pid_limit_note: String,
}

/// Tracks empty stub files/dirs temporarily created on the host so `bwrap --ro-bind`
/// can lock non-existent intra-repo paths (`.envrc`, `.claude`, etc.) and clean them up
/// automatically on drop so `git status` stays spotless.
struct StubGuard {
    created_paths: Vec<PathBuf>,
}

impl Drop for StubGuard {
    fn drop(&mut self) {
        // Remove in reverse order (deepest paths first), only if still empty!
        for path in self.created_paths.iter().rev() {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.is_dir() {
                    let _ = fs::remove_dir(path);
                } else if meta.is_file() && meta.len() == 0 {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
}

pub const BLOCKED_SYSCALL_NAMES: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "keyctl",
    "add_key",
    "request_key",
    "mount",
    "umount2",
    "pivot_root",
    "unshare",
    "setns",
    "bpf",
    "kexec_load",
];

/// Locate `bwrap` binary in PATH or standard system dirs. Fail closed if missing.
pub fn find_bwrap() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("FARADAY_BWRAP_BIN") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Ok(p);
        }
        return Err(FaradayError::fail_closed(format!(
            "FARADAY_BWRAP_BIN='{}' not found",
            p.display()
        )));
    }
    for candidate in ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("bwrap");
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(FaradayError::fail_closed(
        "bubblewrap (`bwrap`) not found; refusing to run unsandboxed",
    ))
}

/// Probe Linux Landlock ABI version (returns `Ok(abi)` >= 1, or `Err` if unsupported).
pub fn probe_landlock_abi() -> Result<i32> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    let res = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if res < 1 {
        Err(FaradayError::fail_closed(format!(
            "Linux Landlock unavailable (syscall returned {res}, errno={})",
            io::Error::last_os_error()
        )))
    } else {
        Ok(res as i32)
    }
}

/// Resolve workspace root (worktree-aware via `git rev-parse --show-toplevel`, falling back to cwd).
pub fn resolve_workspace_root(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return p.canonicalize().map_err(|e| {
            FaradayError::fail_closed(format!(
                "failed to canonicalize workspace '{}': {e}",
                p.display()
            ))
        });
    }
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                if let Ok(canon) = PathBuf::from(&s).canonicalize() {
                    return Ok(canon);
                }
            }
        }
    }
    std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .map_err(|e| FaradayError::fail_closed(format!("failed to resolve workspace root: {e}")))
}

/// Build a GlobSet for repo-relative `deny_read_write` patterns (e.g. `.env`, `.env.*`, `*.local.json`).
fn build_repo_deny_globset(policy: &Policy) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pat in &policy.workspace.deny_read_write {
        if pat.starts_with("~/") || pat == "~" || pat.starts_with('/') {
            continue;
        }
        // Match both at repo root and nested subdirectories.
        builder.add(
            Glob::new(pat)
                .map_err(|e| FaradayError::fail_closed(format!("invalid deny glob '{pat}': {e}")))?,
        );
        if !pat.starts_with("**/") {
            let nested = format!("**/{pat}");
            builder.add(
                Glob::new(&nested).map_err(|e| {
                    FaradayError::fail_closed(format!("invalid deny glob '{nested}': {e}"))
                })?,
            );
        }
    }
    builder
        .build()
        .map_err(|e| FaradayError::fail_closed(format!("failed to compile deny globset: {e}")))
}

/// Recursively collect existing repo-relative files matching `deny_read_write` patterns.
fn find_masked_repo_files(workspace: &Path, globset: &GlobSet) -> Vec<PathBuf> {
    let mut matches = Vec::new();
    walk_repo(workspace, workspace, globset, &mut matches);
    matches.sort();
    matches
}

fn walk_repo(root: &Path, dir: &Path, globset: &GlobSet, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), "target" | "node_modules") {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let is_git_objects = rel == Path::new(".git/objects") || rel == Path::new(".git/logs");
        if is_git_objects {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if globset.is_match(rel) && (ft.is_file() || ft.is_symlink()) {
            out.push(path);
        } else if ft.is_dir() {
            walk_repo(root, &path, globset, out);
        }
    }
}

fn looks_like_file_subpath(sub: &str) -> bool {
    matches!(
        sub,
        ".git/config" | ".envrc" | ".mcp.json" | ".gitignore"
    ) || sub.ends_with(".json")
        || sub.ends_with(".toml")
        || sub.ends_with(".yaml")
        || sub.ends_with(".yml")
}

/// Generate a dry-run report without launching the target process.
pub fn build_dry_run_report(
    policy: &Policy,
    workspace_root: &Path,
    allow_test_edits: bool,
) -> Result<DryRunReport> {
    let bwrap = find_bwrap()?;
    let landlock_abi = probe_landlock_abi().ok();
    let globset = build_repo_deny_globset(policy)?;
    let masked: Vec<String> = find_masked_repo_files(workspace_root, &globset)
        .into_iter()
        .filter_map(|p| p.strip_prefix(workspace_root).ok().map(|r| r.display().to_string()))
        .collect();

    Ok(DryRunReport {
        backend: "linux-bwrap-landlock-seccomp".to_string(),
        bwrap_path: bwrap.display().to_string(),
        workspace_root: workspace_root.display().to_string(),
        namespaces: vec![
            "mount".to_string(),
            "pid".to_string(),
            "net".to_string(),
            "ipc".to_string(),
            "uts".to_string(),
        ],
        landlock_abi,
        seccomp_blocked_syscalls: BLOCKED_SYSCALL_NAMES.iter().map(|s| s.to_string()).collect(),
        read_only_subpaths: policy.effective_read_only_subpaths(allow_test_edits),
        masked_secret_files: masked,
        stripped_env_allowlist: policy.env.strip_all_except.clone(),
        unset_sockets: policy.env.unset_sockets.clone(),
        network_mode: format!("{:?}", policy.network.mode),
        pid_limit_note: "unprivileged Linux RLIMIT_NPROC is UID-global; per-sandbox PID cap requires cgroup v2 pids.max or root `faraday contain`".to_string(),
    })
}

/// Execute `command` inside the full outer-process Linux Faraday sandbox:
/// `bwrap` (mount/pid/net/ipc/uts namespaces + intra-repo RO & 0000 masks)
/// -> `_exec-inner` (ephemeral loopback `_net-bridge` + HMAC peer-PID attribution)
/// -> `_exec-agent` (env scrub + rlimit + Landlock + `seccomp-bpf` + `execvp`).
pub fn run_linux_sandbox(
    policy: &Policy,
    workspace_root: &Path,
    command: &[String],
    allow_test_edits: bool,
    wire_sock_path: Option<&Path>,
    bridge_hmac_key_hex: &str,
    ssl_cert_file: Option<&Path>,
    extra_env: Vec<(String, String)>,
) -> Result<i32> {
    if command.is_empty() {
        return Err(FaradayError::fail_closed("no command specified"));
    }
    let bwrap = find_bwrap()?;
    // Fail closed if Landlock is unavailable on Linux.
    let _abi = probe_landlock_abi()?;

    let self_exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| FaradayError::fail_closed(format!("failed to resolve current exe: {e}")))?;
    let home_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| FaradayError::fail_closed("HOME environment variable not set"))?;

    // Keep sentinel files in a SEPARATE host TempDir that is NEVER bind-mounted as a directory
    // into the sandbox (prevents same-UID chmod/writes against secret_mask_000 or empty_ro_file).
    let sentinel_dir = tempfile::tempdir()
        .map_err(|e| FaradayError::fail_closed(format!("failed to create sentinel temp dir: {e}")))?;
    let empty_ro_file = sentinel_dir.path().join("empty_ro_file");
    File::create(&empty_ro_file)?;
    fs::set_permissions(&empty_ro_file, fs::Permissions::from_mode(0o444))?;

    let empty_ro_dir = sentinel_dir.path().join("empty_ro_dir");
    fs::create_dir_all(&empty_ro_dir)?;
    fs::set_permissions(&empty_ro_dir, fs::Permissions::from_mode(0o555))?;

    let sentinel_000 = sentinel_dir.path().join("secret_mask_000");
    File::create(&sentinel_000)?;
    fs::set_permissions(&sentinel_000, fs::Permissions::from_mode(0o000))?;

    // Separate TempDir exclusively for inner_spec.json (read + unlinked by _exec-inner before agent runs).
    let spec_dir = tempfile::tempdir()
        .map_err(|e| FaradayError::fail_closed(format!("failed to create spec temp dir: {e}")))?;

    let sandbox_run_dir = PathBuf::from("/run/faraday");
    let sandbox_self = sandbox_run_dir.join("bin/faraday");
    let spec_host_path = spec_dir.path().join("inner_spec.json");
    let sandbox_spec_path = sandbox_run_dir.join("spec/inner_spec.json");

    if let Some(ca_path) = ssl_cert_file {
        if !ca_path.is_file() {
            return Err(FaradayError::fail_closed(format!(
                "configured SSL CA cert '{}' does not exist",
                ca_path.display()
            )));
        }
    }

    let spec = InnerSpec {
        workspace_root: workspace_root.to_path_buf(),
        home_dir: home_dir.clone(),
        run_dir: sandbox_run_dir.clone(),
        wire_sock_path: wire_sock_path.map(|_| sandbox_run_dir.join("wire/wire.sock")),
        bridge_hmac_key_hex: bridge_hmac_key_hex.to_string(),
        network_mode: policy.network.mode,
        strip_all_except: policy.env.strip_all_except.clone(),
        unset_sockets: policy.env.unset_sockets.clone(),
        max_memory_mb: policy.limits.max_memory_mb,
        max_pids: policy.limits.max_pids,
        ssl_cert_file: ssl_cert_file.map(|_| sandbox_run_dir.join("ca/ca.pem")),
        enforce_landlock: true,
        enforce_seccomp: true,
        extra_env,
    };
    fs::write(
        &spec_host_path,
        serde_json::to_vec(&spec)
            .map_err(|e| FaradayError::fail_closed(format!("failed to encode inner spec: {e}")))?,
    )?;
    fs::set_permissions(&spec_host_path, fs::Permissions::from_mode(0o600))?;

    let mut stub_guard = StubGuard {
        created_paths: Vec::new(),
    };

    let mut cmd = Command::new(&bwrap);
    cmd.arg("--unshare-pid")
        .arg("--unshare-net")
        .arg("--unshare-ipc")
        .arg("--unshare-uts")
        .arg("--die-with-parent")
        .arg("--proc")
        .arg("/proc")
        .arg("--dev")
        .arg("/dev")
        .arg("--tmpfs")
        .arg("/tmp")
        .arg("--tmpfs")
        .arg("/run");

    // Read-only OS runtime roots
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt"] {
        if Path::new(sys_dir).exists() {
            cmd.arg("--ro-bind").arg(sys_dir).arg(sys_dir);
        }
    }

    // Isolate HOME with an empty tmpfs so ~/.ssh, ~/.aws, ~/.config/gcloud, ~/.kube,
    // ~/.docker, ~/.config/sbx/credentials.yaml are completely absent (ENOENT).
    cmd.arg("--tmpfs").arg(&home_dir);

    // Mount workspace R/W AFTER HOME/tmp tmpfs so workspaces inside $HOME or /tmp work.
    cmd.arg("--bind").arg(workspace_root).arg(workspace_root);

    // Bind-mount intra-repo read_only_subpaths as read-only AFTER workspace R/W bind.
    for sub in policy.effective_read_only_subpaths(allow_test_edits) {
        let abs = workspace_root.join(&sub);
        if abs.exists() {
            cmd.arg("--ro-bind").arg(&abs).arg(&abs);
        } else {
            // Protect non-existent subpath so the agent cannot create `.envrc`,
            // `.git/hooks/pre-commit`, or `.claude/settings.local.json` inside the repo!
            if let Some(parent) = abs.parent() {
                if !parent.exists() {
                    // Only create parent stubs inside workspace_root
                    if parent.starts_with(workspace_root) {
                        let mut to_create = Vec::new();
                        let mut cur = parent.to_path_buf();
                        while !cur.exists() && cur != workspace_root {
                            to_create.push(cur.clone());
                            if let Some(p) = cur.parent() {
                                cur = p.to_path_buf();
                            } else {
                                break;
                            }
                        }
                        for p in to_create.into_iter().rev() {
                            fs::create_dir(&p).map_err(|e| {
                                FaradayError::fail_closed(format!(
                                    "failed to create RO parent stub '{}': {e}",
                                    p.display()
                                ))
                            })?;
                            stub_guard.created_paths.push(p);
                        }
                    } else {
                        return Err(FaradayError::fail_closed(format!(
                            "protected subpath '{sub}' escapes workspace root"
                        )));
                    }
                }
                if parent.exists() {
                    if looks_like_file_subpath(&sub) {
                        File::create(&abs).map_err(|e| {
                            FaradayError::fail_closed(format!(
                                "failed to create RO file stub '{}': {e}",
                                abs.display()
                            ))
                        })?;
                        stub_guard.created_paths.push(abs.clone());
                        cmd.arg("--ro-bind").arg(&empty_ro_file).arg(&abs);
                    } else {
                        fs::create_dir(&abs).map_err(|e| {
                            FaradayError::fail_closed(format!(
                                "failed to create RO dir stub '{}': {e}",
                                abs.display()
                            ))
                        })?;
                        stub_guard.created_paths.push(abs.clone());
                        cmd.arg("--ro-bind").arg(&empty_ro_dir).arg(&abs);
                    }
                }
            }
        }
    }

    // Mask existing intra-repo secret files (`.env`, `.env.*`, `*.local.json`) with chmod 0000 sentinel.
    let globset = build_repo_deny_globset(policy)?;
    for secret_path in find_masked_repo_files(workspace_root, &globset) {
        cmd.arg("--ro-bind").arg(&sentinel_000).arg(&secret_path);
    }

    // Mount Faraday runtime helper (RO), ephemeral spec dir (RW only for _exec-inner unlink),
    // optional wire UDS, and optional CA cert (RO).
    cmd.arg("--ro-bind").arg(&self_exe).arg(&sandbox_self);
    cmd.arg("--bind").arg(spec_dir.path()).arg(sandbox_run_dir.join("spec"));
    if let Some(sock_path) = wire_sock_path {
        let sock_dir = sock_path.parent().ok_or_else(|| {
            FaradayError::fail_closed("wire_sock_path missing parent directory")
        })?;
        if !sock_path.exists() {
            return Err(FaradayError::fail_closed(format!(
                "wire UDS socket '{}' does not exist",
                sock_path.display()
            )));
        }
        cmd.arg("--ro-bind")
            .arg(sock_dir)
            .arg(sandbox_run_dir.join("wire"));
    }
    if let Some(ca_path) = ssl_cert_file {
        cmd.arg("--ro-bind")
            .arg(ca_path)
            .arg(sandbox_run_dir.join("ca/ca.pem"));
    }

    cmd.arg("--chdir").arg(workspace_root);
    cmd.arg("--").arg(&sandbox_self);
    cmd.arg("_exec-inner").arg(&sandbox_spec_path).arg("--");
    cmd.args(command);

    // Clear host env before invoking bwrap as well (belt-and-suspenders).
    cmd.env_clear();
    for key in &policy.env.strip_all_except {
        if policy.env.unset_sockets.iter().any(|s| s == key) {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = cmd
        .status()
        .map_err(|e| FaradayError::fail_closed(format!("failed to execute bwrap: {e}")))?;

    // Explicitly drop stub_guard after bwrap exits so empty mountpoints are removed.
    drop(stub_guard);

    Ok(status.code().unwrap_or(EXIT_FAIL_CLOSED))
}

/// Runs as PID 1 inside `bwrap`'s isolated namespaces.
/// Reads & deletes `InnerSpec` (hiding the HMAC key from the agent), starts `_net-bridge`
/// in a parent thread if `proxy-only`, then spawns `_exec-agent`.
pub fn exec_inner(spec_path: &Path, command: &[String]) -> Result<i32> {
    if command.is_empty() {
        return Err(FaradayError::fail_closed("_exec-inner: missing target command"));
    }
    // Prevent memory dumps (/proc/<pid>/mem, core dumps) while HMAC key is held in memory.
    let dump_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if dump_rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "prctl(PR_SET_DUMPABLE, 0) failed: {}",
            io::Error::last_os_error()
        )));
    }

    let raw = fs::read(spec_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to read inner spec: {e}")))?;
    let spec: InnerSpec = serde_json::from_slice(&raw)
        .map_err(|e| FaradayError::fail_closed(format!("failed to parse inner spec: {e}")))?;
    // Immediately remove spec file containing HMAC key before agent runs — fail closed on error!
    fs::remove_file(spec_path).map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to unlink inner_spec.json containing HMAC key: {e}"
        ))
    })?;

    let mut proxy_port: Option<u16> = None;
    if spec.network_mode == NetworkMode::ProxyOnly {
        if let Some(ref sock_path) = spec.wire_sock_path {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
                FaradayError::fail_closed(format!("failed to bind _net-bridge loopback: {e}"))
            })?;
            let port = listener.local_addr()?.port();
            proxy_port = Some(port);
            let sock = sock_path.clone();
            let key_bytes = hex::decode(&spec.bridge_hmac_key_hex).map_err(|e| {
                FaradayError::fail_closed(format!("invalid bridge HMAC key hex: {e}"))
            })?;
            let key_arc = Arc::new(key_bytes);
            thread::spawn(move || {
                run_net_bridge(listener, sock, key_arc);
            });
        }
    }

    // Write agent-visible sanitized spec (WITHOUT HMAC key!) into /tmp (so /run/faraday stays RO).
    let agent_spec_path = PathBuf::from(format!("/tmp/.faraday_agent_spec_{}.json", std::process::id()));
    let mut agent_spec = spec.clone();
    agent_spec.bridge_hmac_key_hex.clear();
    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        agent_spec.extra_env.push(("HTTP_PROXY".to_string(), proxy_url.clone()));
        agent_spec.extra_env.push(("HTTPS_PROXY".to_string(), proxy_url.clone()));
        agent_spec.extra_env.push(("ALL_PROXY".to_string(), proxy_url));
        agent_spec
            .extra_env
            .push(("NO_PROXY".to_string(), "localhost,127.0.0.1".to_string()));
    }
    if let Some(ref ca) = spec.ssl_cert_file {
        if ca.exists() {
            agent_spec
                .extra_env
                .push(("SSL_CERT_FILE".to_string(), ca.display().to_string()));
        }
    }
    fs::write(
        &agent_spec_path,
        serde_json::to_vec(&agent_spec)
            .map_err(|e| FaradayError::fail_closed(format!("failed to encode agent spec: {e}")))?,
    )?;
    fs::set_permissions(&agent_spec_path, fs::Permissions::from_mode(0o600))?;

    let self_exe = std::env::current_exe()
        .map_err(|e| FaradayError::fail_closed(format!("failed to get self exe: {e}")))?;

    let status = Command::new(self_exe)
        .arg("_exec-agent")
        .arg(&agent_spec_path)
        .arg("--")
        .args(command)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| FaradayError::fail_closed(format!("failed to spawn _exec-agent: {e}")))?;

    let _ = fs::remove_file(&agent_spec_path);
    Ok(status.code().unwrap_or(EXIT_FAIL_CLOSED))
}

/// Runs right before `execvp` of the target agent. Applies env scrub, rlimit,
/// Linux Landlock, and `seccomp-bpf`. Never returns on success.
pub fn exec_agent(agent_spec_path: &Path, command: &[String]) -> Result<i32> {
    if command.is_empty() {
        return Err(FaradayError::fail_closed("_exec-agent: missing target command"));
    }
    let raw = fs::read(agent_spec_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to read agent spec: {e}")))?;
    let spec: InnerSpec = serde_json::from_slice(&raw)
        .map_err(|e| FaradayError::fail_closed(format!("failed to parse agent spec: {e}")))?;
    fs::remove_file(agent_spec_path).map_err(|e| {
        FaradayError::fail_closed(format!("failed to unlink agent spec file: {e}"))
    })?;

    let mut cmd = Command::new(&command[0]);
    if command.len() > 1 {
        cmd.args(&command[1..]);
    }

    // Strict environment scrubbing
    cmd.env_clear();
    for key in &spec.strip_all_except {
        if spec.unset_sockets.iter().any(|s| s == key) {
            continue;
        }
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in &spec.extra_env {
        cmd.env(k, v);
    }

    // Ensure dangerous sockets are unconditionally unset
    for sock_var in &spec.unset_sockets {
        cmd.env_remove(sock_var);
    }

    // Apply PR_SET_NO_NEW_PRIVS, resource limits, Landlock, and seccomp-bpf
    apply_no_new_privs()?;
    apply_memory_limit(spec.max_memory_mb)?;
    if spec.enforce_landlock {
        apply_landlock(&spec.workspace_root, &spec.run_dir)?;
    }
    if spec.enforce_seccomp {
        apply_seccomp_bpf()?;
    }

    let err = cmd.exec();
    Err(FaradayError::fail_closed(format!(
        "execvp('{}') failed: {err}",
        command[0]
    )))
}

fn run_net_bridge(listener: TcpListener, wire_sock: PathBuf, hmac_key: Arc<Vec<u8>>) {
    for incoming in listener.incoming() {
        let client = match incoming {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[faraday _net-bridge] accept error: {e}");
                continue;
            }
        };
        let sock = wire_sock.clone();
        let key = Arc::clone(&hmac_key);
        thread::spawn(move || {
            if let Err(e) = handle_bridge_conn(client, &sock, &key) {
                eprintln!("[faraday _net-bridge] bridge connection closed with error: {e}");
            }
        });
    }
}

fn handle_bridge_conn(mut client: TcpStream, wire_sock: &Path, hmac_key: &[u8]) -> io::Result<()> {
    let peer = client.peer_addr()?;
    // Fail closed: NEVER sign an "unknown" PID 0 preamble when peer attribution fails!
    let Some((exe_name, pid)) = identify_local_peer(&peer) else {
        let body = r#"{"error":"faraday_bridge_blocked","status":403,"reason":"peer process attribution failed (fail-closed)"}"#;
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = client.write_all(resp.as_bytes());
        let _ = client.flush();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unattributable peer {peer}"),
        ));
    };

    let msg = format!("v1|{exe_name}|{pid}");
    let mut mac =
        HmacSha256::new_from_slice(hmac_key).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    mac.update(msg.as_bytes());
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    let preamble = format!("FARADAY-PEER v1 {exe_name} {pid} {sig_hex}\r\n");

    let mut upstream = UnixStream::connect(wire_sock)?;
    upstream.write_all(preamble.as_bytes())?;
    upstream.flush()?;

    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let t = thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match client_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if upstream_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    });

    let mut buf = [0u8; 8192];
    let mut client_write = client;
    loop {
        match upstream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if client_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = client_write.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(())
}

/// Resolve the calling process binary basename and PID for a loopback TCP connection
/// by matching `/proc/net/tcp` socket inode against `/proc/<pid>/fd/*` and `/proc/<pid>/exe`.
fn identify_local_peer(peer: &SocketAddr) -> Option<(String, u32)> {
    let port_hex = format!("{:04X}", peer.port());
    let target_local = format!("0100007F:{port_hex}");
    let tcp_table = fs::read_to_string("/proc/net/tcp").ok()?;
    let mut inode: Option<String> = None;
    for line in tcp_table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10 && cols[1].eq_ignore_ascii_case(&target_local) {
            inode = Some(cols[9].to_string());
            break;
        }
    }
    let inode = inode?;
    let needle = format!("socket:[{inode}]");

    for entry in fs::read_dir("/proc").ok()? {
        let Ok(entry) = entry else { continue };
        let pid_str = entry.file_name();
        let Ok(pid) = pid_str.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = fs::read_link(fd.path()) {
                if link.to_string_lossy() == needle {
                    let exe = fs::read_link(entry.path().join("exe")).ok()?;
                    let exe_canon = exe.canonicalize().unwrap_or(exe);
                    let exe_str = exe_canon.to_string_lossy();
                    let trusted_prefixes = [
                        "/usr/bin/",
                        "/bin/",
                        "/usr/local/bin/",
                        "/usr/sbin/",
                        "/sbin/",
                        "/opt/",
                        "/nix/store/",
                    ];
                    let extra_dir = std::env::var("FARADAY_TRUSTED_BIN_DIR").ok();
                    let is_trusted = trusted_prefixes.iter().any(|p| exe_str.starts_with(p))
                        || extra_dir
                            .as_deref()
                            .is_some_and(|d| !d.is_empty() && exe_str.starts_with(d));
                    if !is_trusted {
                        return Some((format!("untrusted:{exe_str}"), pid));
                    }
                    let raw_name = exe_canon.file_name()?.to_string_lossy().to_string();
                    let clean = raw_name.trim_end_matches(" (deleted)").to_string();
                    return Some((clean, pid));
                }
            }
        }
    }
    None
}

fn apply_no_new_privs() -> Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn apply_memory_limit(max_memory_mb: u64) -> Result<()> {
    // Use RLIMIT_DATA (heap/data segment) so interpreters/runtimes that reserve large
    // virtual address spaces (Node/Python/Rust) continue to start reliably.
    let requested = max_memory_mb.saturating_mul(1024 * 1024);
    let mut current = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let get_rc = unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut current) };
    if get_rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "getrlimit(RLIMIT_DATA) failed: {}",
            io::Error::last_os_error()
        )));
    }
    let effective_max = if current.rlim_max == libc::RLIM_INFINITY {
        requested
    } else {
        requested.min(current.rlim_max)
    };
    let rlim = libc::rlimit {
        rlim_cur: effective_max,
        rlim_max: effective_max,
    };
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_DATA, &rlim) };
    if rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "setrlimit(RLIMIT_DATA, {effective_max}) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

fn apply_landlock(workspace_root: &Path, run_dir: &Path) -> Result<()> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const ACCESS_EXECUTE: u64 = 1 << 0;
    const ACCESS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_READ_FILE: u64 = 1 << 2;
    const ACCESS_READ_DIR: u64 = 1 << 3;
    const ACCESS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_MAKE_SYM: u64 = 1 << 12;
    const ACCESS_REFER: u64 = 1 << 13;
    const ACCESS_TRUNCATE: u64 = 1 << 14;

    let abi = probe_landlock_abi()?;
    let mut handled: u64 = ACCESS_EXECUTE
        | ACCESS_WRITE_FILE
        | ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_CHAR
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG
        | ACCESS_MAKE_SOCK
        | ACCESS_MAKE_FIFO
        | ACCESS_MAKE_BLOCK
        | ACCESS_MAKE_SYM;
    if abi >= 2 {
        handled |= ACCESS_REFER;
    }
    if abi >= 3 {
        handled |= ACCESS_TRUNCATE;
    }

    let ro_access: u64 = (ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR) & handled;
    let rw_access: u64 = handled;

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    } as i32;
    if ruleset_fd < 0 {
        return Err(FaradayError::fail_closed(format!(
            "landlock_create_ruleset failed: {}",
            io::Error::last_os_error()
        )));
    }

    let add_path = |path: &Path, access: u64| -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| FaradayError::fail_closed(format!("invalid path for landlock: {e}")))?;
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Ok(());
        }
        let pb = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &pb as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        unsafe { libc::close(fd) };
        if rc != 0 {
            return Err(FaradayError::fail_closed(format!(
                "landlock_add_rule('{}') failed: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        Ok(())
    };

    // Read-only system runtime + /proc
    for ro in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/opt",
        "/proc",
    ] {
        add_path(Path::new(ro), ro_access)?;
    }
    // Read-write device essentials, /tmp, workspace; /run/faraday itself is RO,
    // and only /run/faraday/wire gets write access for UDS socket connect.
    add_path(Path::new("/dev"), rw_access)?;
    add_path(Path::new("/tmp"), rw_access)?;
    add_path(workspace_root, rw_access)?;
    add_path(run_dir, ro_access)?;
    let wire_dir = run_dir.join("wire");
    if wire_dir.exists() {
        add_path(&wire_dir, ro_access | ACCESS_WRITE_FILE)?;
    }

    let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    unsafe { libc::close(ruleset_fd) };
    if rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "landlock_restrict_self failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

fn expected_audit_arch() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        0xC000_003E // AUDIT_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        0xC000_00B7 // AUDIT_ARCH_AARCH64
    }
}

fn blocked_syscall_numbers() -> Vec<u32> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        vec![
            libc::SYS_ptrace as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
            libc::SYS_keyctl as u32,
            libc::SYS_add_key as u32,
            libc::SYS_request_key as u32,
            libc::SYS_mount as u32,
            libc::SYS_umount2 as u32,
            libc::SYS_pivot_root as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_bpf as u32,
            libc::SYS_kexec_load as u32,
        ]
    }
}

/// Install a classic `seccomp-bpf` filter verifying `seccomp_data.arch` (blocks 32-bit
/// compat ABI syscall bypasses) and returning `EPERM` on dangerous escape syscalls.
fn apply_seccomp_bpf() -> Result<()> {
    let blocked = blocked_syscall_numbers();
    let eperm_ret = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    let mut filter: Vec<SockFilter> = Vec::with_capacity(blocked.len() * 2 + 5);

    // 1. Validate architecture: load struct seccomp_data.arch (offset 4)
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: expected_audit_arch(),
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: eperm_ret,
    });

    // 2. Load syscall number from struct seccomp_data.nr (offset 0)
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });

    // Block x32 ABI syscalls on x86_64 (`nr >= __X32_SYSCALL_BIT` i.e. `0x4000_0000`)
    #[cfg(target_arch = "x86_64")]
    {
        filter.push(SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        filter.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm_ret,
        });
    }

    for nr in blocked {
        filter.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        filter.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: eperm_ret,
        });
    }

    // Default allow remaining syscalls (contained by mount-ns, netns, pidns, and Landlock).
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}
