use crate::DryRunReport;
use faraday_core::{
    is_safe_env_template, FaradayError, NetworkMode, Policy, Result, EXIT_FAIL_CLOSED,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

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
    #[serde(default)]
    pub extra_ro_paths: Vec<PathBuf>,
    #[serde(default)]
    pub extra_rw_paths: Vec<PathBuf>,
    #[serde(default)]
    pub workspace_read_only: bool,
    /// Pinned `(relative_subpath, st_dev, st_ino)` for `workspace.allow_write` RW bind-mounts,
    /// re-verified via `openat(..., O_NOFOLLOW)` + `/proc/self/mountinfo` inside `_exec-inner`
    /// before launching the agent to eliminate pathname TOCTOU symlink-swap races.
    #[serde(default)]
    pub allowed_write_inodes: Vec<(String, u64, u64)>,
}

static TERM_SIGNAL_RECEIVED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term_signal(_sig: libc::c_int) {
    TERM_SIGNAL_RECEIVED.store(true, Ordering::SeqCst);
}

/// RAII guard that ignores `SIGINT`/`SIGQUIT` (so Ctrl-C interrupts only the foreground child)
/// and traps `SIGTERM`/`SIGHUP` so the parent forwards termination to `bwrap` and runs
/// `StubGuard` cleanup cleanly without leaving empty placeholder files in the host repo.
struct SignalIgnoreGuard {
    old_int: libc::sighandler_t,
    old_quit: libc::sighandler_t,
    old_term: libc::sighandler_t,
    old_hup: libc::sighandler_t,
}

impl SignalIgnoreGuard {
    fn install() -> Self {
        TERM_SIGNAL_RECEIVED.store(false, Ordering::SeqCst);
        let handler = handle_term_signal as *const () as libc::sighandler_t;
        let old_int = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        let old_quit = unsafe { libc::signal(libc::SIGQUIT, libc::SIG_IGN) };
        let old_term = unsafe { libc::signal(libc::SIGTERM, handler) };
        let old_hup = unsafe { libc::signal(libc::SIGHUP, handler) };
        Self {
            old_int,
            old_quit,
            old_term,
            old_hup,
        }
    }
}

impl Drop for SignalIgnoreGuard {
    fn drop(&mut self) {
        unsafe {
            libc::signal(libc::SIGINT, self.old_int);
            libc::signal(libc::SIGQUIT, self.old_quit);
            libc::signal(libc::SIGTERM, self.old_term);
            libc::signal(libc::SIGHUP, self.old_hup);
        }
    }
}

fn stub_coord_dir(workspace_root: &Path) -> PathBuf {
    use sha2::Digest;
    let uid = unsafe { libc::getuid() };
    let mut h = Sha256::new();
    h.update(workspace_root.as_os_str().as_bytes());
    let key = &hex::encode(h.finalize())[..16];
    std::env::temp_dir().join(format!("faraday-stubs-{uid}-{key}"))
}

fn is_pid_alive(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

fn ensure_owned_private_dir(dir: &Path) -> Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(FaradayError::Io(e)),
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(FaradayError::fail_closed(format!(
            "refusing non-directory or symlink stub coordination path '{}'",
            dir.display()
        )));
    }
    let my_uid = unsafe { libc::getuid() };
    if meta.uid() != my_uid {
        return Err(FaradayError::fail_closed(format!(
            "refusing stub coordination dir '{}' owned by uid {} (expected {my_uid})",
            dir.display(),
            meta.uid()
        )));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to chmod 0700 stub coordination dir '{}': {e}",
            dir.display()
        ))
    })?;
    Ok(())
}

fn with_stub_lock<T, F: FnOnce() -> Result<T>>(coord_dir: &Path, f: F) -> Result<T> {
    ensure_owned_private_dir(coord_dir)?;
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(coord_dir.join("lock"))?;
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(FaradayError::fail_closed(format!(
            "flock('{}') failed: {}",
            coord_dir.display(),
            io::Error::last_os_error()
        )));
    }
    let res = f();
    let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
    res
}

fn prune_dead_pids(coord_dir: &Path) -> usize {
    let mut alive = 0usize;
    if let Ok(entries) = fs::read_dir(coord_dir) {
        for e in entries.flatten() {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if let Some(pid_str) = s.strip_suffix(".pid") {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    if is_pid_alive(pid) {
                        alive += 1;
                    } else {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
        }
    }
    alive
}

fn read_manifest_stubs(coord_dir: &Path) -> std::collections::BTreeSet<PathBuf> {
    let manifest = coord_dir.join("stubs.manifest");
    fs::read_to_string(&manifest)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn cleanup_manifest_stubs(coord_dir: &Path) {
    let manifest = coord_dir.join("stubs.manifest");
    if let Ok(raw) = fs::read_to_string(&manifest) {
        let mut paths: Vec<PathBuf> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(PathBuf::from)
            .collect();
        paths.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for path in paths {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_dir() {
                    let _ = fs::remove_dir(&path);
                } else if meta.is_file() && meta.len() == 0 {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        let _ = fs::remove_file(&manifest);
    }
}

/// Refcounted, `flock`-coordinated guard for temporary 0-byte RO mount stubs.
/// - Safe for concurrent `faraday run` processes in the same workspace (no `EEXIST` collision).
/// - Automatically recovers and cleans stale stubs left by a prior `SIGKILL`.
/// - Only the last active `faraday run` on the workspace removes the empty stubs.
struct StubGuard {
    coord_dir: PathBuf,
    pid_file: PathBuf,
    cleaned: bool,
}

impl StubGuard {
    fn acquire(workspace_root: &Path) -> Result<Self> {
        let coord_dir = stub_coord_dir(workspace_root);
        let pid_file = coord_dir.join(format!("{}.pid", std::process::id()));
        with_stub_lock(&coord_dir, || {
            if prune_dead_pids(&coord_dir) == 0 {
                cleanup_manifest_stubs(&coord_dir);
            }
            let mut pf = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&pid_file)?;
            pf.write_all(b"active")?;
            Ok(())
        })?;
        Ok(Self {
            coord_dir,
            pid_file,
            cleaned: false,
        })
    }

    fn record_created(&self, path: &Path) -> Result<()> {
        let manifest = self.coord_dir.join("stubs.manifest");
        let existing = fs::read_to_string(&manifest).unwrap_or_default();
        let line = path.display().to_string();
        if !existing.lines().any(|l| l == line) {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&manifest)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }

    /// Release this session's PID under `with_stub_lock`, clean up stubs if this was the last
    /// active session, and run `post_check` with the set of any still-active manifest stubs
    /// held by concurrent peer sessions (so we never false-positive or quarantine peer stubs).
    fn finish_and_check<F>(&mut self, post_check: F) -> Result<()>
    where
        F: FnOnce(&std::collections::BTreeSet<PathBuf>) -> Result<()>,
    {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        with_stub_lock(&self.coord_dir, || {
            let _ = fs::remove_file(&self.pid_file);
            if prune_dead_pids(&self.coord_dir) == 0 {
                cleanup_manifest_stubs(&self.coord_dir);
            }
            let active_stubs = read_manifest_stubs(&self.coord_dir);
            post_check(&active_stubs)
        })
    }
}

/// Run `f` under the workspace's `StubGuard` lock with the exact set of currently active
/// manifest stub paths (canonicalized under `workspace_root`) held by live peer sessions.
/// Prevents CLI post-run nested-Git / secret-file quarantine from clobbering active peer stubs.
pub fn with_workspace_active_stubs<T, F>(workspace_root: &Path, f: F) -> Result<T>
where
    F: FnOnce(&std::collections::BTreeSet<PathBuf>) -> Result<T>,
{
    let canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let coord_dir = stub_coord_dir(&canon);
    with_stub_lock(&coord_dir, || {
        if prune_dead_pids(&coord_dir) == 0 {
            cleanup_manifest_stubs(&coord_dir);
        }
        let active_stubs = read_manifest_stubs(&coord_dir);
        f(&active_stubs)
    })
}

impl Drop for StubGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        let _ = with_stub_lock(&self.coord_dir, || {
            let _ = fs::remove_file(&self.pid_file);
            if prune_dead_pids(&self.coord_dir) == 0 {
                cleanup_manifest_stubs(&self.coord_dir);
            }
            Ok(())
        });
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
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "unshare",
    "setns",
    "bpf",
    "kexec_load",
    "kexec_file_load",
    "userfaultfd",
    "perf_event_open",
    "clone(CLONE_NEWUSER)",
    "clone3(ENOSYS)",
    "ioctl(TIOCSTI)",
    "ioctl(TIOCLINUX)",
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
fn find_masked_repo_files(
    workspace: &Path,
    globset: &GlobSet,
) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut matches = Vec::new();
    let mut denied_dirs = Vec::new();
    let mut symlink_matches = Vec::new();
    walk_repo(
        workspace,
        workspace,
        globset,
        false,
        &mut matches,
        &mut denied_dirs,
        &mut symlink_matches,
    );
    matches.sort();
    denied_dirs.sort();
    symlink_matches.sort();
    (matches, denied_dirs, symlink_matches)
}

fn walk_repo(
    root: &Path,
    dir: &Path,
    globset: &GlobSet,
    force_deny: bool,
    out: &mut Vec<PathBuf>,
    denied_dirs: &mut Vec<PathBuf>,
    symlinks: &mut Vec<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !force_deny
            && matches!(
                name_str.as_ref(),
                "target" | "node_modules" | ".venv" | "venv" | "vendor"
            )
        {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let is_git_objects = rel == Path::new(".git/objects") || rel == Path::new(".git/logs");
        if !force_deny && is_git_objects {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let matched = force_deny || (globset.is_match(rel) && !is_safe_env_template(&name_str));
        if matched {
            if ft.is_symlink() {
                symlinks.push(path);
            } else if ft.is_file() {
                out.push(path);
            } else if ft.is_dir() {
                if !force_deny {
                    denied_dirs.push(path.clone());
                }
                walk_repo(root, &path, globset, true, out, denied_dirs, symlinks);
            }
        } else if ft.is_dir() {
            walk_repo(root, &path, globset, false, out, denied_dirs, symlinks);
        }
    }
}

fn looks_like_file_subpath(sub: &str) -> bool {
    matches!(
        sub,
        ".git/config"
            | ".git/config.worktree"
            | ".gitmodules"
            | ".gitattributes"
            | ".cargo/config"
            | ".clinerules"
            | ".cursorrules"
            | ".windsurfrules"
            | ".envrc"
            | ".npmrc"
            | ".pypirc"
            | ".mcp.json"
            | ".gitignore"
    ) || sub.ends_with(".json")
        || sub.ends_with(".toml")
        || sub.ends_with(".yaml")
        || sub.ends_with(".yml")
}

/// Validate a workspace-relative `read_only_subpath` component-by-component without following
/// symlinks, ensuring no `..`/root escape and no symlinked intermediate parent escapes `workspace_root`.
fn validate_and_resolve_subpath_no_symlink(workspace_root: &Path, sub: &str) -> Result<PathBuf> {
    let rel = Path::new(sub);
    let mut cur = workspace_root.to_path_buf();
    let mut saw_component = false;
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(seg) => {
                saw_component = true;
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(FaradayError::fail_closed(format!(
                                "refusing symlink component '{}' while resolving protected subpath '{sub}'",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(FaradayError::Io(e)),
                }
            }
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(FaradayError::fail_closed(format!(
                    "protected subpath '{sub}' escapes workspace root"
                )));
            }
        }
    }
    if !saw_component {
        return Err(FaradayError::fail_closed(format!(
            "protected subpath '{sub}' is empty"
        )));
    }
    Ok(cur)
}

/// Race-free `openat`/`mkdirat` + `O_NOFOLLOW` resolver & inode pinner for `workspace.allow_write`:
/// traverses every component from `workspace_root` via dir-fds without following symlinks,
/// creates nonexistent directories atomically with `mkdirat`, pins the final target inode as an
/// `OwnedFd` (passed to `bwrap --bind /proc/self/fd/<fd> <dest>`), and returns `(abs, rel, fd, dev, ino)`
/// so `_exec-inner` can also verify the mounted inode & mountpoint before starting the agent.
fn resolve_and_pin_allow_write_subpath(
    workspace_root: &Path,
    sub: &str,
    stub_guard: &mut StubGuard,
) -> Result<(PathBuf, String, std::os::unix::io::OwnedFd, u64, u64)> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let rel_path = Path::new(sub);
    let mut comps: Vec<String> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    FaradayError::fail_closed(format!(
                        "non-UTF8 component in workspace.allow_write '{sub}'"
                    ))
                })?;
                comps.push(s.to_string());
            }
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(FaradayError::fail_closed(format!(
                    "workspace.allow_write entry '{sub}' escapes workspace root"
                )));
            }
        }
    }
    if comps.is_empty() {
        return Err(FaradayError::fail_closed(format!(
            "workspace.allow_write entry '{sub}' is empty"
        )));
    }

    let ws_c = CString::new(workspace_root.as_os_str().as_bytes()).map_err(|e| {
        FaradayError::fail_closed(format!("invalid workspace_root for allow_write: {e}"))
    })?;
    let root_fd_raw = unsafe {
        libc::open(
            ws_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "failed to open workspace_root '{}' with O_NOFOLLOW: {}",
            workspace_root.display(),
            io::Error::last_os_error()
        )));
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd_raw) };
    let mut cur_abs = workspace_root.to_path_buf();

    // Traverse/create all intermediate parent directories strictly via `openat`/`mkdirat` + `O_NOFOLLOW`.
    for seg in &comps[..comps.len() - 1] {
        cur_abs.push(seg);
        let seg_c = CString::new(seg.as_bytes()).map_err(|e| {
            FaradayError::fail_closed(format!("invalid allow_write segment '{seg}': {e}"))
        })?;
        let mut next_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            let mk_rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), seg_c.as_ptr(), 0o755) };
            if mk_rc == 0 {
                let _ = with_stub_lock(&stub_guard.coord_dir, || stub_guard.record_created(&cur_abs));
            } else if io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                return Err(FaradayError::fail_closed(format!(
                    "mkdirat failed for workspace.allow_write parent '{}': {}",
                    cur_abs.display(),
                    io::Error::last_os_error()
                )));
            }
            next_raw = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
        }
        if next_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlink or inaccessible parent '{}' in workspace.allow_write '{sub}': {}",
                cur_abs.display(),
                io::Error::last_os_error()
            )));
        }
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    // Open or create the final target component strictly via `openat(..., O_PATH | O_NOFOLLOW)`.
    let last = &comps[comps.len() - 1];
    cur_abs.push(last);
    let last_c = CString::new(last.as_bytes()).map_err(|e| {
        FaradayError::fail_closed(format!("invalid allow_write final segment '{last}': {e}"))
    })?;
    let mut final_raw = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            last_c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if final_raw < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        let mk_rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), last_c.as_ptr(), 0o755) };
        if mk_rc == 0 {
            let _ = with_stub_lock(&stub_guard.coord_dir, || stub_guard.record_created(&cur_abs));
        } else if io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err(FaradayError::fail_closed(format!(
                "mkdirat failed for workspace.allow_write target '{}': {}",
                cur_abs.display(),
                io::Error::last_os_error()
            )));
        }
        final_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                last_c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
    }
    if final_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "failed to pin workspace.allow_write target '{}' with O_NOFOLLOW: {}",
            cur_abs.display(),
            io::Error::last_os_error()
        )));
    }
    let final_fd = unsafe { OwnedFd::from_raw_fd(final_raw) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(final_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(FaradayError::fail_closed(format!(
            "fstat failed on pinned workspace.allow_write target '{}': {}",
            cur_abs.display(),
            io::Error::last_os_error()
        )));
    }
    if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked workspace.allow_write target '{}'",
            cur_abs.display()
        )));
    }
    let norm_rel = comps.join("/");
    Ok((
        cur_abs,
        norm_rel,
        final_fd,
        st.st_dev as u64,
        st.st_ino as u64,
    ))
}

/// Verify inside `_exec-inner` (after `bwrap` finished setting up the private mount namespace,
/// BEFORE spawning the agent) that every `workspace.allow_write` target resolves strictly with
/// `O_NOFOLLOW` to its pinned `(st_dev, st_ino)` AND is an active mountpoint in `/proc/self/mountinfo`.
fn verify_allow_write_inodes(
    workspace_root: &Path,
    expected: &[(String, u64, u64)],
) -> Result<()> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    if expected.is_empty() {
        return Ok(());
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to read /proc/self/mountinfo to verify allow_write mounts: {e}"
        ))
    })?;
    let mount_points: std::collections::HashSet<String> = mountinfo
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4).map(String::from))
        .collect();

    let ws_c = CString::new(workspace_root.as_os_str().as_bytes()).map_err(|e| {
        FaradayError::fail_closed(format!("invalid workspace_root in _exec-inner: {e}"))
    })?;
    let root_raw = unsafe {
        libc::open(
            ws_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "failed to open workspace_root '{}' in _exec-inner: {}",
            workspace_root.display(),
            io::Error::last_os_error()
        )));
    }
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for (rel, exp_dev, exp_ino) in expected {
        let comps: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if comps.is_empty() {
            return Err(FaradayError::fail_closed(
                "empty allow_write relative path in _exec-inner",
            ));
        }
        let mut cur_fd_owned: Option<OwnedFd> = None;
        for seg in &comps[..comps.len() - 1] {
            let parent_fd = cur_fd_owned
                .as_ref()
                .map(|f| f.as_raw_fd())
                .unwrap_or_else(|| root_fd.as_raw_fd());
            let seg_c = CString::new(seg.as_bytes()).map_err(|e| {
                FaradayError::fail_closed(format!("invalid allow_write component '{seg}': {e}"))
            })?;
            let next_raw = unsafe {
                libc::openat(
                    parent_fd,
                    seg_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return Err(FaradayError::fail_closed(format!(
                    "TOCTOU/symlink violation verifying allow_write parent '{rel}': {}",
                    io::Error::last_os_error()
                )));
            }
            cur_fd_owned = Some(unsafe { OwnedFd::from_raw_fd(next_raw) });
        }
        let parent_fd = cur_fd_owned
            .as_ref()
            .map(|f| f.as_raw_fd())
            .unwrap_or_else(|| root_fd.as_raw_fd());
        let last_c = CString::new(comps[comps.len() - 1].as_bytes()).map_err(|e| {
            FaradayError::fail_closed(format!("invalid allow_write target '{rel}': {e}"))
        })?;
        let final_raw = unsafe {
            libc::openat(
                parent_fd,
                last_c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if final_raw < 0 {
            return Err(FaradayError::fail_closed(format!(
                "TOCTOU/symlink violation verifying allow_write target '{rel}': {}",
                io::Error::last_os_error()
            )));
        }
        let final_fd = unsafe { OwnedFd::from_raw_fd(final_raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(final_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(FaradayError::fail_closed(format!(
                "fstat failed verifying allow_write target '{rel}': {}",
                io::Error::last_os_error()
            )));
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(FaradayError::fail_closed(format!(
                "TOCTOU symlink detected at workspace.allow_write target '{rel}'"
            )));
        }
        if (st.st_dev as u64) != *exp_dev || (st.st_ino as u64) != *exp_ino {
            return Err(FaradayError::fail_closed(format!(
                "TOCTOU inode mismatch at workspace.allow_write target '{rel}' (expected {exp_dev}:{exp_ino}, got {}:{})",
                st.st_dev, st.st_ino
            )));
        }
        let abs_str = workspace_root.join(rel).display().to_string();
        if !mount_points.contains(&abs_str) {
            return Err(FaradayError::fail_closed(format!(
                "workspace.allow_write target '{abs_str}' is not an active bind mountpoint in /proc/self/mountinfo"
            )));
        }
    }
    Ok(())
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
    let (masked_paths, denied_dirs, _) = find_masked_repo_files(workspace_root, &globset);
    let mut masked: Vec<String> = masked_paths
        .into_iter()
        .chain(denied_dirs)
        .filter_map(|p| p.strip_prefix(workspace_root).ok().map(|r| r.display().to_string()))
        .collect();
    masked.sort();
    masked.dedup();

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

/// Discover standard read-only toolchain directories on the host (`/nix`, `~/.local/bin`,
/// `~/.cargo/bin`, `~/.rustup`, `~/.nvm`, `~/.bun`, etc.) plus the resolved parent directory
/// of the target agent binary so real agents & compilers can execute inside the cage.
/// Every candidate is canonicalized and strictly validated against sensitive host roots and
/// secret directories so symlinks or commands under `/tmp` / `$HOME` can NEVER expose host secrets.
fn discover_ro_toolchains(
    home_dir: &Path,
    workspace_root: &Path,
    command: &[String],
) -> Vec<PathBuf> {
    let home_canon = home_dir.canonicalize().unwrap_or_else(|_| home_dir.to_path_buf());
    let ws_canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let faraday_home_canon = faraday_core::resolve_faraday_home(None)
        .ok()
        .map(|p| p.canonicalize().unwrap_or(p));

    let sensitive_home_dirs: Vec<PathBuf> = [
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".faraday",
        ".config/gcloud",
        ".config/gh",
        ".config/hub",
        ".config/stripe",
        ".config/openai",
        ".config/anthropic",
        ".config/ndai",
        ".netrc",
        ".git-credentials",
    ]
    .iter()
    .flat_map(|rel| {
        let p = home_canon.join(rel);
        let mut v = vec![p.clone()];
        if let Ok(c) = p.canonicalize() {
            v.push(c);
        }
        v
    })
    .collect();

    let is_safe_ro_toolchain_dir = |canon: &Path| -> bool {
        if !canon.is_dir() {
            return false;
        }
        if canon == home_canon || home_canon.starts_with(canon) {
            return false;
        }
        if canon.starts_with(&ws_canon) || ws_canon.starts_with(canon) {
            return false;
        }
        // Never bind-mount host /tmp, /var/tmp, /etc, /run, /dev, /proc, /sys, /root, /home, or /
        for forbidden_prefix in [
            "/tmp", "/var/tmp", "/etc", "/run", "/dev", "/proc", "/sys", "/root",
        ] {
            let fp = Path::new(forbidden_prefix);
            if canon == fp || canon.starts_with(fp) || fp.starts_with(canon) {
                return false;
            }
        }
        for exact_forbidden in ["/", "/var", "/home", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"] {
            if canon == Path::new(exact_forbidden) {
                return false;
            }
        }
        if let Some(ref fh) = faraday_home_canon {
            if canon.starts_with(fh) || fh.starts_with(canon) {
                return false;
            }
        }
        for sens in &sensitive_home_dirs {
            if canon.starts_with(sens) || sens.starts_with(canon) {
                return false;
            }
        }
        true
    };

    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_if_exists = |p: PathBuf| {
        let Ok(canon) = p.canonicalize() else {
            return;
        };
        if !is_safe_ro_toolchain_dir(&canon) {
            return;
        }
        if !dirs.contains(&canon) {
            dirs.push(canon);
        }
    };

    push_if_exists(PathBuf::from("/nix"));
    for rel in [
        ".local/bin",
        ".local/share/mise",
        ".local/share/uv",
        ".local/share/fnm",
        ".local/share/pnpm",
        ".opencode/bin",
        ".claude/local",
        ".cargo/bin",
        ".rustup",
        ".nvm",
        ".pyenv",
        ".bun",
        ".volta",
        ".asdf",
        ".npm-global",
        "go/bin",
    ] {
        push_if_exists(home_canon.join(rel));
    }

    if let Some(cmd0) = command.first() {
        let resolved = if cmd0.contains('/') {
            Some(PathBuf::from(cmd0))
        } else if let Some(path_var) = std::env::var_os("PATH") {
            std::env::split_paths(&path_var)
                .map(|d| d.join(cmd0))
                .find(|p| p.is_file())
        } else {
            None
        };
        if let Some(bin_path) = resolved {
            for candidate in [Some(bin_path.clone()), bin_path.canonicalize().ok()]
                .into_iter()
                .flatten()
            {
                if let Some(parent) = candidate.parent() {
                    if !matches!(
                        parent.to_str(),
                        Some("/usr/bin" | "/bin" | "/sbin" | "/usr/sbin" | "/usr/local/bin")
                    ) {
                        push_if_exists(parent.to_path_buf());
                    }
                }
            }
        }
    }
    dirs
}

/// Validate that a candidate git metadata directory (`gitdir` or `commondir`) is genuine git
/// metadata and does not overlap with `$HOME`, `$FARADAY_HOME`, `deny_read_write`, or system roots.
fn validate_git_meta_dir(
    dir: &Path,
    require_objects_and_refs: bool,
    workspace_root: &Path,
    home_dir: &Path,
    policy: &Policy,
) -> Result<()> {
    let home_canon = home_dir.canonicalize().unwrap_or_else(|_| home_dir.to_path_buf());
    let ws_canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());

    if !dir.is_dir() {
        return Err(FaradayError::fail_closed(format!(
            "refusing non-directory git metadata path '{}'",
            dir.display()
        )));
    }
    // Never allow mounting /, /tmp, /etc, /usr, /var, /run, $HOME, or any ancestor of $HOME or workspace.
    for forbidden_root in ["/", "/tmp", "/etc", "/usr", "/var", "/run", "/dev", "/proc", "/sys"] {
        if dir == Path::new(forbidden_root) {
            return Err(FaradayError::fail_closed(format!(
                "refusing git metadata path '{}' pointing to system root",
                dir.display()
            )));
        }
    }
    // Never allow mounting $HOME, any ancestor of $HOME, or any host $HOME descendant outside
    // the workspace itself (prevents a malicious `.git` gitdir from mounting another host $HOME
    // directory or private repository read-write inside the cage).
    if dir == home_canon
        || home_canon.starts_with(dir)
        || (dir.starts_with(&home_canon) && !dir.starts_with(&ws_canon))
    {
        return Err(FaradayError::fail_closed(format!(
            "refusing git metadata path '{}' overlapping host $HOME '{}'",
            dir.display(),
            home_canon.display()
        )));
    }
    if ws_canon.starts_with(dir) {
        return Err(FaradayError::fail_closed(format!(
            "refusing git metadata path '{}' containing workspace '{}'",
            dir.display(),
            ws_canon.display()
        )));
    }

    // Reject overlap with FARADAY_HOME (env or default ~/.faraday)
    let mut forbidden_overlaps: Vec<PathBuf> = vec![home_canon.join(".faraday")];
    if let Ok(fh) = faraday_core::resolve_faraday_home(None) {
        forbidden_overlaps.push(fh.canonicalize().unwrap_or(fh));
    }
    // Reject overlap with ALL deny_read_write entries (host `~/...`, absolute `/...`, AND
    // relative workspace paths / glob patterns like `secrets`, `secrets/**`, `.env.*`, `*.pem`).
    fn glob_matches(pattern: &str, text: &str) -> bool {
        let (p, t) = (pattern.as_bytes(), text.as_bytes());
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_pi, mut star_ti) = (None, 0usize);
        while ti < t.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_pi = Some(pi);
                star_ti = ti;
                pi += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        pi == p.len()
    }

    for pat in &policy.workspace.deny_read_write {
        let trimmed = pat.trim().trim_end_matches("/**").trim_end_matches("/*");
        if trimmed.is_empty() {
            continue;
        }
        let has_glob = trimmed.contains('*') || trimmed.contains('?');
        let p = if let Some(rest) = trimmed.strip_prefix("~/") {
            if !has_glob {
                Some(home_canon.join(rest))
            } else {
                None
            }
        } else if trimmed == "~" {
            Some(home_canon.clone())
        } else if trimmed.starts_with('/') {
            if !has_glob {
                Some(PathBuf::from(trimmed))
            } else {
                None
            }
        } else if !has_glob {
            let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
            Some(ws_canon.join(rel))
        } else {
            // Static directory prefix before any wildcard (e.g. `secrets/*.key` -> `<ws>/secrets`)
            let static_prefix = trimmed
                .split(['*', '?'])
                .next()
                .unwrap_or("")
                .trim_end_matches('/');
            if !static_prefix.is_empty() && trimmed.contains('/') {
                let rel = static_prefix.strip_prefix("./").unwrap_or(static_prefix);
                Some(ws_canon.join(rel))
            } else {
                None
            }
        };
        if let Some(raw_p) = p {
            if let Ok(c) = raw_p.canonicalize() {
                forbidden_overlaps.push(c);
            }
            forbidden_overlaps.push(raw_p);
        }
        if has_glob {
            let rel_pat = trimmed.strip_prefix("./").unwrap_or(trimmed);
            let rel_dir = dir
                .strip_prefix(&ws_canon)
                .ok()
                .map(|r| r.to_string_lossy().to_string());
            let matched = rel_dir.as_deref().is_some_and(|r| glob_matches(rel_pat, r))
                || dir.components().any(|c| {
                    matches!(c, std::path::Component::Normal(n) if glob_matches(rel_pat, &n.to_string_lossy()))
                });
            if matched {
                return Err(FaradayError::fail_closed(format!(
                    "refusing git metadata path '{}' matching deny_read_write pattern '{}'",
                    dir.display(),
                    pat
                )));
            }
        }
    }
    // Also reject overlap with protected host $HOME config/hook directories
    for &(sub, _) in crate::PROTECTED_HOME_OVERLAY_SUBPATHS {
        let hp = home_canon.join(sub);
        if let Ok(c) = hp.canonicalize() {
            forbidden_overlaps.push(c);
        }
        forbidden_overlaps.push(hp);
    }

    for denied in &forbidden_overlaps {
        if dir.starts_with(denied) || denied.starts_with(dir) {
            return Err(FaradayError::fail_closed(format!(
                "refusing git metadata path '{}' overlapping protected host path '{}'",
                dir.display(),
                denied.display()
            )));
        }
    }

    // Structural git metadata check: must have non-symlink `HEAD` file, and either
    // (`objects` + `refs` dirs) or (when !require_objects_and_refs) a non-symlink `commondir` file.
    let head_meta = fs::symlink_metadata(dir.join("HEAD")).map_err(|_| {
        FaradayError::fail_closed(format!(
            "refusing git metadata dir '{}' missing HEAD file",
            dir.display()
        ))
    })?;
    if head_meta.file_type().is_symlink() || !head_meta.is_file() {
        return Err(FaradayError::fail_closed(format!(
            "refusing git metadata dir '{}' with invalid/symlink HEAD",
            dir.display()
        )));
    }
    let has_objects = fs::symlink_metadata(dir.join("objects"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
    let has_refs = fs::symlink_metadata(dir.join("refs"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
    let has_commondir = fs::symlink_metadata(dir.join("commondir"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
    if require_objects_and_refs {
        if !(has_objects && has_refs) {
            return Err(FaradayError::fail_closed(format!(
                "refusing git commondir '{}' missing objects/ and refs/ directories",
                dir.display()
            )));
        }
    } else if !((has_objects && has_refs) || has_commondir) {
        return Err(FaradayError::fail_closed(format!(
            "refusing gitdir '{}' missing valid git metadata (objects/refs or commondir)",
            dir.display()
        )));
    }
    Ok(())
}

/// If `workspace_root` is a git worktree (`.git` is a regular file with `gitdir: ...`),
/// strictly validate and return `(gitdir, commondir)` so git operations work inside the cage
/// while keeping `<commondir>/config`, `config.worktree`, and `<commondir>/hooks` read-only.
/// Fails closed if `.git` is a symlink or points to non-git / sensitive host directories.
fn discover_git_worktree_dirs(
    workspace_root: &Path,
    home_dir: &Path,
    policy: &Policy,
) -> Result<Option<(PathBuf, Option<PathBuf>)>> {
    let dot_git = workspace_root.join(".git");
    let meta = match fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(FaradayError::fail_closed(format!(
                "failed to stat root .git '{}': {e}",
                dot_git.display()
            )))
        }
    };
    if meta.file_type().is_symlink() {
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked root .git '{}' (potential gitdir escape)",
            dot_git.display()
        )));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&dot_git).map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to read root .git file '{}': {e}",
            dot_git.display()
        ))
    })?;
    let gitdir_str = raw
        .lines()
        .find_map(|l| l.trim().strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            FaradayError::fail_closed(format!(
                "root .git file '{}' does not contain a valid 'gitdir:' directive",
                dot_git.display()
            ))
        })?;
    let gitdir_raw = {
        let p = PathBuf::from(gitdir_str);
        if p.is_absolute() {
            p
        } else {
            workspace_root.join(p)
        }
    };
    let gitdir = gitdir_raw.canonicalize().map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to canonicalize gitdir '{}': {e}",
            gitdir_raw.display()
        ))
    })?;
    validate_git_meta_dir(&gitdir, false, workspace_root, home_dir, policy)?;

    // Require bidirectional ownership proof whenever `gitdir` is outside `workspace_root`
    // so a malicious `.git` file cannot point to and mount an unrelated host repository RW.
    let ws_canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    if !gitdir.starts_with(&ws_canon) {
        let dot_git_canon = dot_git
            .canonicalize()
            .unwrap_or_else(|_| ws_canon.join(".git"));
        let worktree_backptr_ok = fs::symlink_metadata(gitdir.join("gitdir"))
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .and_then(|_| fs::read_to_string(gitdir.join("gitdir")).ok())
            .and_then(|s| {
                let p = PathBuf::from(s.trim());
                let resolved = if p.is_absolute() { p } else { gitdir.join(p) };
                resolved.canonicalize().ok()
            })
            .is_some_and(|back| back == dot_git_canon);

        let submodule_backptr_ok = fs::symlink_metadata(gitdir.join("config"))
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .and_then(|_| fs::read_to_string(gitdir.join("config")).ok())
            .and_then(|cfg| {
                cfg.lines().find_map(|line| {
                    let trimmed = line.trim();
                    let rest = trimmed.strip_prefix("worktree")?;
                    let rhs = rest.trim_start().strip_prefix('=')?.trim();
                    if rhs.is_empty() {
                        return None;
                    }
                    let p = PathBuf::from(rhs);
                    let resolved = if p.is_absolute() { p } else { gitdir.join(p) };
                    resolved.canonicalize().ok()
                })
            })
            .is_some_and(|back| back == ws_canon);

        if !worktree_backptr_ok && !submodule_backptr_ok {
            return Err(FaradayError::fail_closed(format!(
                "refusing external gitdir '{}' lacking bidirectional worktree/submodule back-pointer to '{}'",
                gitdir.display(),
                ws_canon.display()
            )));
        }
    }

    let commondir_file = gitdir.join("commondir");
    let commondir = match fs::symlink_metadata(&commondir_file) {
        Ok(cm) => {
            if cm.file_type().is_symlink() || !cm.is_file() {
                return Err(FaradayError::fail_closed(format!(
                    "refusing invalid/symlink commondir file '{}'",
                    commondir_file.display()
                )));
            }
            let c = fs::read_to_string(&commondir_file).map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to read commondir file '{}': {e}",
                    commondir_file.display()
                ))
            })?;
            let trimmed = c.trim();
            if trimmed.is_empty() {
                return Err(FaradayError::fail_closed(format!(
                    "empty commondir file '{}'",
                    commondir_file.display()
                )));
            }
            let p = PathBuf::from(trimmed);
            let joined = if p.is_absolute() { p } else { gitdir.join(p) };
            let canon = joined.canonicalize().map_err(|e| {
                FaradayError::fail_closed(format!(
                    "failed to canonicalize commondir '{}': {e}",
                    joined.display()
                ))
            })?;
            validate_git_meta_dir(&canon, true, workspace_root, home_dir, policy)?;
            if !gitdir.starts_with(canon.join("worktrees"))
                && !gitdir.starts_with(canon.join("modules"))
            {
                return Err(FaradayError::fail_closed(format!(
                    "refusing commondir '{}' that is not the parent worktrees/modules repo of gitdir '{}'",
                    canon.display(),
                    gitdir.display()
                )));
            }
            Some(canon)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(FaradayError::fail_closed(format!(
                "failed to stat commondir '{}': {e}",
                commondir_file.display()
            )))
        }
    };
    Ok(Some((gitdir, commondir)))
}

/// Execute `command` inside the full outer-process Linux Faraday sandbox.
#[allow(clippy::too_many_arguments)]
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
    run_linux_sandbox_with_home(
        policy,
        workspace_root,
        command,
        allow_test_edits,
        wire_sock_path,
        bridge_hmac_key_hex,
        ssl_cert_file,
        extra_env,
        None,
        None,
    )
}

/// Full Linux sandbox launcher supporting an optional persistent per-agent `$HOME` overlay
/// (stored under `FARADAY_HOME/homes/<preset>`), read-only host approvals directory
/// (`/run/faraday/approvals`), and host-mediated MCP control UDS (`/run/faraday/mcp_ctl/mcp.sock`).
#[allow(clippy::too_many_arguments)]
pub fn run_linux_sandbox_with_home(
    policy: &Policy,
    workspace_root: &Path,
    command: &[String],
    allow_test_edits: bool,
    wire_sock_path: Option<&Path>,
    bridge_hmac_key_hex: &str,
    ssl_cert_file: Option<&Path>,
    extra_env: Vec<(String, String)>,
    sandbox_home_overlay: Option<&Path>,
    approvals_dir: Option<&Path>,
) -> Result<i32> {
    run_linux_sandbox_full(
        policy,
        workspace_root,
        command,
        allow_test_edits,
        wire_sock_path,
        bridge_hmac_key_hex,
        ssl_cert_file,
        extra_env,
        sandbox_home_overlay,
        approvals_dir,
        None,
    )
}

/// Validate and safely create (without following symlinks) a sandbox/login `$HOME` overlay,
/// returning its canonical path only after verifying it is not a symlink, does not escape its
/// parent directory, and does not overlap host `$HOME` or host credential directories.
fn ensure_safe_overlay_path(overlay: &Path, host_home: &Path) -> Result<PathBuf> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let Some(parent) = overlay.parent() else {
        return Err(FaradayError::fail_closed(format!(
            "refusing root path as sandbox overlay '{}'",
            overlay.display()
        )));
    };
    let Some(leaf) = overlay.file_name() else {
        return Err(FaradayError::fail_closed(format!(
            "refusing overlay path without leaf name '{}'",
            overlay.display()
        )));
    };
    match fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(FaradayError::fail_closed(format!(
                "refusing symlinked overlay parent '{}'",
                parent.display()
            )));
        }
        Ok(m) if !m.is_dir() => {
            return Err(FaradayError::fail_closed(format!(
                "overlay parent '{}' is not a directory",
                parent.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(gp) = parent.parent() {
                if let Ok(gm) = fs::symlink_metadata(gp) {
                    if gm.file_type().is_symlink() {
                        return Err(FaradayError::fail_closed(format!(
                            "refusing symlinked overlay ancestor '{}'",
                            gp.display()
                        )));
                    }
                }
            }
            fs::create_dir_all(parent).map_err(|err| {
                FaradayError::fail_closed(format!(
                    "failed to create overlay parent '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        Err(e) => {
            return Err(FaradayError::fail_closed(format!(
                "failed to inspect overlay parent '{}': {e}",
                parent.display()
            )));
        }
    }

    let parent_c = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| FaradayError::fail_closed("NUL byte in overlay parent path"))?;
    let parent_raw = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if parent_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked or invalid overlay parent '{}': {}",
            parent.display(),
            std::io::Error::last_os_error()
        )));
    }
    let parent_fd = unsafe { OwnedFd::from_raw_fd(parent_raw) };

    let leaf_c = CString::new(leaf.as_bytes())
        .map_err(|_| FaradayError::fail_closed("NUL byte in overlay name"))?;
    let mk = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf_c.as_ptr(), 0o700) };
    if mk != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(FaradayError::fail_closed(format!(
                "failed to create sandbox overlay '{}': {err}",
                overlay.display()
            )));
        }
    }
    let ov_raw = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if ov_raw < 0 {
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked or non-directory sandbox overlay '{}': {}",
            overlay.display(),
            std::io::Error::last_os_error()
        )));
    }
    let ov_fd = unsafe { OwnedFd::from_raw_fd(ov_raw) };
    let _ = unsafe { libc::fchmod(ov_fd.as_raw_fd(), 0o700) };

    let parent_canon = parent.canonicalize().map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to canonicalize overlay parent '{}': {e}",
            parent.display()
        ))
    })?;
    let overlay_canon = overlay.canonicalize().map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to canonicalize sandbox overlay '{}': {e}",
            overlay.display()
        ))
    })?;
    if !overlay_canon.starts_with(&parent_canon) || overlay_canon == parent_canon {
        return Err(FaradayError::fail_closed(format!(
            "refusing sandbox overlay '{}' escaping parent '{}'",
            overlay_canon.display(),
            parent_canon.display()
        )));
    }
    let host_home_canon = host_home.canonicalize().unwrap_or_else(|_| host_home.to_path_buf());
    if overlay_canon == host_home_canon || host_home_canon.starts_with(&overlay_canon) {
        return Err(FaradayError::fail_closed(format!(
            "refusing sandbox overlay '{}' overlapping host $HOME '{}'",
            overlay_canon.display(),
            host_home_canon.display()
        )));
    }
    for secret_rel in [
        ".ssh",
        ".aws",
        ".config/gcloud",
        ".kube",
        ".docker",
        ".gnupg",
        ".azure",
        ".config/gh",
        ".local/share/keyrings",
    ] {
        let sp = host_home_canon.join(secret_rel);
        if overlay_canon.starts_with(&sp) || sp.starts_with(&overlay_canon) {
            return Err(FaradayError::fail_closed(format!(
                "refusing sandbox overlay '{}' overlapping host secret directory '{}'",
                overlay_canon.display(),
                sp.display()
            )));
        }
    }
    Ok(overlay_canon)
}

#[allow(clippy::too_many_arguments)]
pub fn run_linux_sandbox_full(
    policy: &Policy,
    workspace_root: &Path,
    command: &[String],
    allow_test_edits: bool,
    wire_sock_path: Option<&Path>,
    bridge_hmac_key_hex: &str,
    ssl_cert_file: Option<&Path>,
    extra_env: Vec<(String, String)>,
    sandbox_home_overlay: Option<&Path>,
    approvals_dir: Option<&Path>,
    mcp_ctl_sock_path: Option<&Path>,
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
    let ws_canon_check = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let home_canon_check = home_dir
        .canonicalize()
        .unwrap_or_else(|_| home_dir.clone());
    if home_canon_check.starts_with(&ws_canon_check) {
        return Err(FaradayError::fail_closed(format!(
            "refusing to run with workspace '{}' equal to or containing host HOME '{}' (would shadow $HOME isolation and expose host credentials/startup files)",
            ws_canon_check.display(),
            home_canon_check.display()
        )));
    }

    // Canonicalize sandbox_home_overlay ONCE up front (rejecting symlinks & host-credential overlap)
    // so StubGuard coordination, pre-run snapshots, stub creation, bwrap `--bind`, and post-run
    // integrity checks all use the exact same verified directory.
    let sandbox_home_overlay_canon: Option<PathBuf> = if let Some(overlay) = sandbox_home_overlay {
        Some(ensure_safe_overlay_path(overlay, &home_dir)?)
    } else {
        None
    };
    let sandbox_home_overlay = sandbox_home_overlay_canon.as_deref();

    let ro_toolchains = discover_ro_toolchains(&home_dir, workspace_root, command);
    let worktree_dirs = discover_git_worktree_dirs(workspace_root, &home_dir, policy)?;

    // Determine whether full workspace is writable (ONLY exact `["."]`) or RO root + RW subpaths.
    let workspace_rw_all =
        policy.workspace.allow_write.len() == 1 && policy.workspace.allow_write[0].trim() == ".";
    let mut stub_guard = StubGuard::acquire(workspace_root)?;
    let mut allowed_write_paths: Vec<PathBuf> = Vec::new();
    let mut pinned_allow_write_fds: Vec<(PathBuf, std::os::unix::io::OwnedFd)> = Vec::new();
    let mut allowed_write_inodes: Vec<(String, u64, u64)> = Vec::new();
    if !workspace_rw_all {
        for sub in &policy.workspace.allow_write {
            let (abs, norm_rel, fd, dev, ino) =
                resolve_and_pin_allow_write_subpath(workspace_root, sub, &mut stub_guard)?;
            allowed_write_paths.push(abs.clone());
            pinned_allow_write_fds.push((abs, fd));
            allowed_write_inodes.push((norm_rel, dev, ino));
        }
    }

    let mut extra_rw_paths: Vec<PathBuf> = vec![home_dir.clone()];
    if !workspace_rw_all {
        extra_rw_paths.extend(allowed_write_paths.iter().cloned());
    }
    if let Some((ref gd, ref cd)) = worktree_dirs {
        extra_rw_paths.push(gd.clone());
        if let Some(c) = cd {
            extra_rw_paths.push(c.clone());
        }
    }

    // Keep sentinel files in a SEPARATE host TempDir that is NEVER bind-mounted as a directory
    // into the sandbox (prevents same-UID chmod/writes against secret_mask_000 or empty_ro_file).
    let sentinel_dir = tempfile::tempdir()
        .map_err(|e| FaradayError::fail_closed(format!("failed to create sentinel temp dir: {e}")))?;
    let empty_ro_file = sentinel_dir.path().join("empty_ro_file");
    File::create(&empty_ro_file)?;
    fs::set_permissions(&empty_ro_file, fs::Permissions::from_mode(0o444))?;

    let empty_ro_json = sentinel_dir.path().join("empty_ro_json");
    fs::write(&empty_ro_json, "{}\n")?;
    fs::set_permissions(&empty_ro_json, fs::Permissions::from_mode(0o444))?;

    let empty_ro_dir = sentinel_dir.path().join("empty_ro_dir");
    fs::create_dir_all(&empty_ro_dir)?;
    fs::set_permissions(&empty_ro_dir, fs::Permissions::from_mode(0o555))?;

    let sentinel_000 = sentinel_dir.path().join("secret_mask_000");
    File::create(&sentinel_000)?;
    fs::set_permissions(&sentinel_000, fs::Permissions::from_mode(0o000))?;
    let sentinel_000_dir = sentinel_dir.path().join("secret_dir_mask_000");
    fs::create_dir(&sentinel_000_dir)?;
    fs::set_permissions(&sentinel_000_dir, fs::Permissions::from_mode(0o000))?;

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
        extra_ro_paths: ro_toolchains.clone(),
        extra_rw_paths,
        workspace_read_only: !workspace_rw_all,
        allowed_write_inodes,
    };
    fs::write(
        &spec_host_path,
        serde_json::to_vec(&spec)
            .map_err(|e| FaradayError::fail_closed(format!("failed to encode inner spec: {e}")))?,
    )?;
    fs::set_permissions(&spec_host_path, fs::Permissions::from_mode(0o600))?;

    let effective_ro_subpaths = policy.effective_read_only_subpaths(allow_test_edits);
    let overlay_subpaths = crate::overlay_protected_subpath_strings();

    // Use the already-acquired per-workspace StubGuard so pre-run snapshots run under
    // `with_stub_lock` and ignore any active mount stubs belonging to concurrent peer sessions.
    let (before_ro_digests, before_secret_digests) = with_stub_lock(&stub_guard.coord_dir, || {
        let active_stubs = read_manifest_stubs(&stub_guard.coord_dir);
        let ro = crate::snapshot_protected_subpaths_excluding(
            workspace_root,
            &effective_ro_subpaths,
            &active_stubs,
        );
        let sec = crate::snapshot_workspace_secret_digests_for_policy(
            workspace_root,
            policy,
            &active_stubs,
        );
        Ok((ro, sec))
    })?;

    let mut overlay_stub_guard = if let Some(overlay) = sandbox_home_overlay {
        Some(StubGuard::acquire(overlay)?)
    } else {
        None
    };
    let before_overlay_digests = match (sandbox_home_overlay, &overlay_stub_guard) {
        (Some(ov), Some(ov_guard)) => Some(with_stub_lock(&ov_guard.coord_dir, || {
            let active_stubs = read_manifest_stubs(&ov_guard.coord_dir);
            Ok(crate::snapshot_protected_subpaths_excluding(
                ov,
                &overlay_subpaths,
                &active_stubs,
            ))
        })?),
        _ => None,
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

    // Isolate HOME with either a persistent Faraday-managed per-agent overlay or an empty tmpfs
    // so host ~/.ssh, ~/.aws, ~/.config/gcloud, ~/.kube, ~/.docker are completely absent (ENOENT).
    if let Some(overlay) = sandbox_home_overlay {
        cmd.arg("--bind").arg(overlay).arg(&home_dir);
    } else {
        cmd.arg("--tmpfs").arg(&home_dir);
    }

    // Bind non-secret host ~/.gitconfig read-only so `git commit` preserves author identity.
    let host_gitconfig = home_dir.join(".gitconfig");
    let bound_host_gitconfig = host_gitconfig.is_file();
    if bound_host_gitconfig {
        cmd.arg("--ro-bind").arg(&host_gitconfig).arg(&host_gitconfig);
    }

    // Lock dangerous user-scope execution hooks & configs RO inside `$HOME` (persistent overlay or
    // tmpfs) so a sandboxed session in an untrusted repo cannot poison `~/.claude/settings.json`,
    // `~/.gemini/settings.json`, `~/.config/git`, `~/.cargo/config.toml`, `~/.npmrc`, or shell rc files
    // used by `faraday login` or subsequent sessions in other repos.
    if let (Some(overlay), Some(ref ov_guard)) = (sandbox_home_overlay, &overlay_stub_guard) {
        let overlay_canon = overlay.canonicalize().map_err(|e| {
            FaradayError::fail_closed(format!(
                "failed to canonicalize $HOME overlay '{}': {e}",
                overlay.display()
            ))
        })?;
        with_stub_lock(&ov_guard.coord_dir, || {
            let active_stubs = read_manifest_stubs(&ov_guard.coord_dir);
            for &(sub, is_file) in crate::PROTECTED_HOME_OVERLAY_SUBPATHS {
                let host_target = validate_and_resolve_subpath_no_symlink(&overlay_canon, sub)?;
                if sub == ".gitconfig" && bound_host_gitconfig {
                    if fs::symlink_metadata(&host_target).is_err() {
                        match fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(&host_target)
                        {
                            Ok(_) => ov_guard.record_created(&host_target)?,
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(e) => {
                                return Err(FaradayError::fail_closed(format!(
                                    "failed to create $HOME overlay .gitconfig mountpoint stub '{}': {e}",
                                    host_target.display()
                                )));
                            }
                        }
                    }
                    continue;
                }
                let mount_dst = home_dir.join(sub);
                if let Ok(meta) = fs::symlink_metadata(&host_target) {
                    if meta.is_file() && meta.len() == 0 && sub.ends_with(".json") {
                        cmd.arg("--ro-bind").arg(&empty_ro_json).arg(&mount_dst);
                    } else if active_stubs.contains(&host_target) {
                        let stub_src = if meta.is_dir() {
                            &empty_ro_dir
                        } else if sub.ends_with(".json") {
                            &empty_ro_json
                        } else {
                            &empty_ro_file
                        };
                        cmd.arg("--ro-bind").arg(stub_src).arg(&mount_dst);
                    } else {
                        cmd.arg("--ro-bind").arg(&host_target).arg(&mount_dst);
                    }
                } else {
                    if let Some(parent) = host_target.parent() {
                        if fs::symlink_metadata(parent).is_err() {
                            let mut to_create = Vec::new();
                            let mut cur = parent.to_path_buf();
                            while fs::symlink_metadata(&cur).is_err() && cur != overlay_canon {
                                to_create.push(cur.clone());
                                if let Some(p) = cur.parent() {
                                    cur = p.to_path_buf();
                                } else {
                                    break;
                                }
                            }
                            for p in to_create.into_iter().rev() {
                                match fs::create_dir(&p) {
                                    Ok(()) => ov_guard.record_created(&p)?,
                                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                                    Err(e) => {
                                        return Err(FaradayError::fail_closed(format!(
                                            "failed to create $HOME overlay RO stub dir '{}': {e}",
                                            p.display()
                                        )));
                                    }
                                }
                            }
                        }
                    }
                    if is_file {
                        match fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(&host_target)
                        {
                            Ok(_) => ov_guard.record_created(&host_target)?,
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(e) => {
                                return Err(FaradayError::fail_closed(format!(
                                    "failed to create $HOME overlay RO stub file '{}': {e}",
                                    host_target.display()
                                )));
                            }
                        }
                        let stub_src = if sub.ends_with(".json") {
                            &empty_ro_json
                        } else {
                            &empty_ro_file
                        };
                        cmd.arg("--ro-bind").arg(stub_src).arg(&mount_dst);
                    } else {
                        match fs::create_dir(&host_target) {
                            Ok(()) => ov_guard.record_created(&host_target)?,
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(e) => {
                                return Err(FaradayError::fail_closed(format!(
                                    "failed to create $HOME overlay RO dir '{}': {e}",
                                    host_target.display()
                                )));
                            }
                        }
                        cmd.arg("--ro-bind").arg(&empty_ro_dir).arg(&mount_dst);
                    }
                }
            }
            Ok(())
        })?;
    } else {
        for &(sub, is_file) in crate::PROTECTED_HOME_OVERLAY_SUBPATHS {
            if sub == ".gitconfig" && bound_host_gitconfig {
                continue;
            }
            let mount_dst = home_dir.join(sub);
            let stub_src = if !is_file {
                &empty_ro_dir
            } else if sub.ends_with(".json") {
                &empty_ro_json
            } else {
                &empty_ro_file
            };
            cmd.arg("--ro-bind").arg(stub_src).arg(&mount_dst);
        }
    }

    // Bind discovered read-only host toolchains (~/.local/bin, ~/.cargo/bin, ~/.nvm, /nix, etc.)
    // AFTER $HOME mount so user-installed agents & compilers resolve transparently in PATH.
    for tc_dir in &ro_toolchains {
        cmd.arg("--ro-bind").arg(tc_dir).arg(tc_dir);
    }

    // Mount Git worktree metadata if workspace is a worktree, while locking config, config.worktree, & hooks RO.
    if let Some((ref gd, ref cd)) = worktree_dirs {
        cmd.arg("--bind").arg(gd).arg(gd);
        let mut wt_dirs_to_lock: Vec<&PathBuf> = vec![gd];
        if let Some(c) = cd {
            cmd.arg("--bind").arg(c).arg(c);
            wt_dirs_to_lock.push(c);
        }
        with_stub_lock(&stub_guard.coord_dir, || {
            for dir in wt_dirs_to_lock {
                for (name, is_file) in [("config", true), ("config.worktree", true), ("hooks", false)] {
                    let protected = dir.join(name);
                    match fs::symlink_metadata(&protected) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(FaradayError::fail_closed(format!(
                                    "refusing symlinked git worktree metadata '{}'",
                                    protected.display()
                                )));
                            }
                            cmd.arg("--ro-bind").arg(&protected).arg(&protected);
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            if is_file {
                                match fs::OpenOptions::new()
                                    .write(true)
                                    .create_new(true)
                                    .custom_flags(libc::O_NOFOLLOW)
                                    .open(&protected)
                                {
                                    Ok(_) => stub_guard.record_created(&protected)?,
                                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                                    Err(e) => {
                                        return Err(FaradayError::fail_closed(format!(
                                            "failed to create git worktree RO stub '{}': {e}",
                                            protected.display()
                                        )));
                                    }
                                }
                                cmd.arg("--ro-bind").arg(&empty_ro_file).arg(&protected);
                            } else {
                                match fs::create_dir(&protected) {
                                    Ok(()) => stub_guard.record_created(&protected)?,
                                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                                    Err(e) => {
                                        return Err(FaradayError::fail_closed(format!(
                                            "failed to create git worktree RO hooks stub '{}': {e}",
                                            protected.display()
                                        )));
                                    }
                                }
                                cmd.arg("--ro-bind").arg(&empty_ro_dir).arg(&protected);
                            }
                        }
                        Err(e) => {
                            return Err(FaradayError::fail_closed(format!(
                                "failed to stat git worktree metadata '{}': {e}",
                                protected.display()
                            )));
                        }
                    }
                }
            }
            Ok(())
        })?;
    }

    // Mount workspace AFTER HOME/tmp tmpfs so workspaces inside $HOME or /tmp work.
    // Enforce `workspace.allow_write`: full RW when `["."]` is present, otherwise RO root +
    // RW bind-mounts sourced from pinned `O_PATH | O_NOFOLLOW` `/proc/self/fd/<N>` descriptors
    // (100% immune to pathname symlink-swap TOCTOU races).
    let mut inherited_bind_fds: Vec<libc::c_int> = Vec::new();
    if workspace_rw_all {
        cmd.arg("--bind").arg(workspace_root).arg(workspace_root);
    } else {
        use std::os::unix::io::AsRawFd;
        cmd.arg("--ro-bind").arg(workspace_root).arg(workspace_root);
        for (rw_abs, fd) in &pinned_allow_write_fds {
            let raw_fd = fd.as_raw_fd();
            inherited_bind_fds.push(raw_fd);
            cmd.arg("--bind")
                .arg(format!("/proc/self/fd/{raw_fd}"))
                .arg(rw_abs);
        }
    }
    // Pin root `.git` directory or worktree gitfile as a mountpoint FIRST so an agent inside a RW
    // workspace cannot `mv .git .git_old && mkdir .git` or `rm -rf .git` to bypass leaf RO mounts
    // on `.git/config`, `.git/hooks`, `.git/info`, `.git/modules`, or `.git/worktrees` (Linux
    // `vfs_rename` / `vfs_unlink` return `EBUSY` on any mountpoint, including RW bind mounts).
    // For directories in a RW workspace, `--bind` preserves `git add`/`git commit` lockfiles
    // (`.git/index.lock`, `.git/HEAD.lock`), while gitfiles and non-RW workspaces stay `--ro-bind`.
    {
        let root_dot_git = workspace_root.join(".git");
        if let Ok(gmeta) = fs::symlink_metadata(&root_dot_git) {
            if gmeta.file_type().is_symlink() {
                return Err(FaradayError::fail_closed(format!(
                    "refusing symlinked '.git' path '{}'",
                    root_dot_git.display()
                )));
            }
            if gmeta.is_dir() && workspace_rw_all {
                cmd.arg("--bind").arg(&root_dot_git).arg(&root_dot_git);
            } else {
                cmd.arg("--ro-bind").arg(&root_dot_git).arg(&root_dot_git);
            }
        }
    }

    // Recursively lock git submodule & worktree configs AND hooks (`.git/modules/**/config`,
    // `.git/modules/**/hooks`, `.git/worktrees/*/config`, `config.worktree`) read-only.
    // Never follow symlinks during traversal (prevents binding host files or symlink-cycle hangs).
    let mut git_sub_queue: Vec<PathBuf> = Vec::new();
    for root_sub in [
        workspace_root.join(".git/modules"),
        workspace_root.join(".git/worktrees"),
    ] {
        if let Ok(meta) = fs::symlink_metadata(&root_sub) {
            if meta.file_type().is_symlink() {
                return Err(FaradayError::fail_closed(format!(
                    "refusing symlinked git metadata directory '{}'",
                    root_sub.display()
                )));
            }
            if meta.is_dir() {
                git_sub_queue.push(root_sub);
            }
        }
    }
    let mut visited_git_dirs: std::collections::HashSet<(u64, u64)> =
        std::collections::HashSet::new();
    while let Some(dir) = git_sub_queue.pop() {
        let Ok(dmeta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            continue;
        }
        {
            use std::os::unix::fs::MetadataExt;
            if !visited_git_dirs.insert((dmeta.dev(), dmeta.ino())) {
                continue;
            }
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else {
                continue;
            };
            let name = e.file_name();
            let name_s = name.to_string_lossy();
            if ft.is_symlink() {
                return Err(FaradayError::fail_closed(format!(
                    "refusing symlinked git metadata path '{}'",
                    p.display()
                )));
            }
            if matches!(name_s.as_ref(), "config" | "config.worktree" | "hooks" | "info") {
                cmd.arg("--ro-bind").arg(&p).arg(&p);
            } else if ft.is_dir() && !matches!(name_s.as_ref(), "objects" | "logs" | "refs") {
                git_sub_queue.push(p);
            }
        }
    }

    // Bind-mount intra-repo read_only_subpaths as read-only AFTER workspace R/W bind.
    // Coordinated under per-workspace flock so parallel `faraday run` sessions never collide.
    with_stub_lock(&stub_guard.coord_dir, || {
        use std::os::unix::fs::MetadataExt;
        let active_stubs = read_manifest_stubs(&stub_guard.coord_dir);
        for sub in policy.effective_read_only_subpaths(allow_test_edits) {
            let abs = validate_and_resolve_subpath_no_symlink(workspace_root, &sub)?;
            if let Ok(meta) = fs::symlink_metadata(&abs) {
                if meta.is_file() && meta.nlink() > 1 {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing hardlinked protected file '{}' (nlink={}): hardlink aliases bypass path-based RO mounts",
                        abs.display(),
                        meta.nlink()
                    )));
                }
                if meta.is_file() && meta.len() == 0 && sub.ends_with(".json") {
                    cmd.arg("--ro-bind").arg(&empty_ro_json).arg(&abs);
                } else if active_stubs.contains(&abs) {
                    let stub_src = if meta.is_dir() {
                        &empty_ro_dir
                    } else if sub.ends_with(".json") {
                        &empty_ro_json
                    } else {
                        &empty_ro_file
                    };
                    cmd.arg("--ro-bind").arg(stub_src).arg(&abs);
                } else {
                    cmd.arg("--ro-bind").arg(&abs).arg(&abs);
                }
            } else if let Some(parent) = abs.parent() {
                // If workspace root is RO and this protected subpath does not exist outside any
                // allow_write subpath, the agent already cannot create it (skip creating host stubs).
                if !workspace_rw_all
                    && !allowed_write_paths
                        .iter()
                        .any(|rw| abs.starts_with(rw) || rw.starts_with(&abs))
                {
                    continue;
                }
                if fs::symlink_metadata(parent).is_err() {
                    let mut to_create = Vec::new();
                    let mut cur = parent.to_path_buf();
                    while fs::symlink_metadata(&cur).is_err() && cur != workspace_root {
                        to_create.push(cur.clone());
                        if let Some(p) = cur.parent() {
                            cur = p.to_path_buf();
                        } else {
                            break;
                        }
                    }
                    // Verify deepest existing ancestor is inside canonical workspace_root (never symlinked outside).
                    let deepest_canon = cur.canonicalize().map_err(|e| {
                        FaradayError::fail_closed(format!(
                            "failed to canonicalize RO stub ancestor '{}': {e}",
                            cur.display()
                        ))
                    })?;
                    if !deepest_canon.starts_with(workspace_root) {
                        return Err(FaradayError::fail_closed(format!(
                            "protected subpath '{sub}' ancestor escapes workspace root via symlink"
                        )));
                    }
                    for p in to_create.into_iter().rev() {
                        match fs::create_dir(&p) {
                            Ok(()) => stub_guard.record_created(&p)?,
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                                if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                                    return Err(FaradayError::fail_closed(format!(
                                        "symlink race detected at RO parent stub '{}'",
                                        p.display()
                                    )));
                                }
                            }
                            Err(e) => {
                                return Err(FaradayError::fail_closed(format!(
                                    "failed to create RO parent stub '{}': {e}",
                                    p.display()
                                )))
                            }
                        }
                    }
                }
                let parent_canon = parent.canonicalize().map_err(|e| {
                    FaradayError::fail_closed(format!(
                        "failed to canonicalize RO stub parent '{}': {e}",
                        parent.display()
                    ))
                })?;
                if !parent_canon.starts_with(workspace_root) {
                    return Err(FaradayError::fail_closed(format!(
                        "protected subpath '{sub}' parent escapes workspace root"
                    )));
                }
                if looks_like_file_subpath(&sub) {
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&abs)
                    {
                        Ok(_) => stub_guard.record_created(&abs)?,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(FaradayError::fail_closed(format!(
                                "failed to create RO file stub '{}': {e}",
                                abs.display()
                            )))
                        }
                    }
                    let stub_src = if sub.ends_with(".json") {
                        &empty_ro_json
                    } else {
                        &empty_ro_file
                    };
                    cmd.arg("--ro-bind").arg(stub_src).arg(&abs);
                } else {
                    match fs::create_dir(&abs) {
                        Ok(()) => stub_guard.record_created(&abs)?,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(FaradayError::fail_closed(format!(
                                "failed to create RO dir stub '{}': {e}",
                                abs.display()
                            )))
                        }
                    }
                    cmd.arg("--ro-bind").arg(&empty_ro_dir).arg(&abs);
                }
            }
        }
        Ok(())
    })?;

    // Mask existing intra-repo secret files (`.env`, `.env.*`, `*.local.json`) with chmod 0000 sentinel.
    // Absent `.env` files are NOT pre-stubbed with 0000 (avoids breaking Vite/Next.js/dotenv);
    // any newly planted secret file is caught and quarantined by post-run integrity verification.
    // Fail closed if any matched secret path is a symlink (MS_BIND follows symlinks and would crash or mask the wrong target).
    let globset = build_repo_deny_globset(policy)?;
    let (secret_paths, denied_dirs, symlink_secrets) =
        find_masked_repo_files(workspace_root, &globset);
    if !symlink_secrets.is_empty() {
        let listed: Vec<String> = symlink_secrets
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        return Err(FaradayError::fail_closed(format!(
            "refusing symlinked secret file(s) matching deny_read_write: {} (remove or replace symlinks before running)",
            listed.join(", ")
        )));
    }
    {
        use std::os::unix::fs::MetadataExt;
        for secret_path in &secret_paths {
            if let Ok(smeta) = fs::symlink_metadata(secret_path) {
                if smeta.is_file() && smeta.nlink() > 1 {
                    return Err(FaradayError::fail_closed(format!(
                        "refusing hardlinked secret file '{}' (nlink={}): hardlink aliases expose masked secret inodes",
                        secret_path.display(),
                        smeta.nlink()
                    )));
                }
            }
            if denied_dirs.iter().any(|d| secret_path.starts_with(d)) {
                continue;
            }
            cmd.arg("--ro-bind").arg(&sentinel_000).arg(secret_path);
        }
    }
    for denied_dir in &denied_dirs {
        cmd.arg("--ro-bind").arg(&sentinel_000_dir).arg(denied_dir);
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
    if let Some(adir) = approvals_dir {
        if adir.is_dir() {
            cmd.arg("--ro-bind")
                .arg(adir)
                .arg(sandbox_run_dir.join("approvals"));
        }
    }
    if let Some(mcp_sock) = mcp_ctl_sock_path {
        if let Some(mcp_dir) = mcp_sock.parent() {
            if mcp_sock.exists() {
                cmd.arg("--ro-bind")
                    .arg(mcp_dir)
                    .arg(sandbox_run_dir.join("mcp_ctl"));
            }
        }
    }

    cmd.arg("--setenv").arg("FARADAY_CAGED").arg("1");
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

    // Clear FD_CLOEXEC ONLY on pinned `allow_write` fds in the forked child right before exec'ing
    // `bwrap` so `/proc/self/fd/<N>` stays valid for `bwrap --bind` without leaking across threads.
    if !inherited_bind_fds.is_empty() {
        use std::os::unix::process::CommandExt;
        let fds_to_inherit = inherited_bind_fds.clone();
        unsafe {
            cmd.pre_exec(move || {
                for &fd in &fds_to_inherit {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }

    // Ignore SIGINT/SIGQUIT and trap SIGTERM/SIGHUP so child termination always returns
    // through `StubGuard::drop()` and cleans up empty host mount stubs.
    let _sig_guard = SignalIgnoreGuard::install();
    let mut child = cmd
        .spawn()
        .map_err(|e| FaradayError::fail_closed(format!("failed to execute bwrap: {e}")))?;
    // Parent no longer needs the pinned `allow_write` fds once `bwrap` has been spawned.
    drop(pinned_allow_write_fds);
    let mut forwarded_term = false;
    let status = loop {
        if let Some(st) = child
            .try_wait()
            .map_err(|e| FaradayError::fail_closed(format!("failed waiting on bwrap: {e}")))?
        {
            break st;
        }
        if !forwarded_term && TERM_SIGNAL_RECEIVED.load(Ordering::SeqCst) {
            forwarded_term = true;
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
        }
        thread::sleep(Duration::from_millis(20));
    };

    // Release stub guards and run post-run VFS parent-directory rename / unmask integrity checks
    // atomically under `with_stub_lock`, ignoring any stubs still actively held by concurrent sessions
    // and never quarantining manifest stubs.
    let mut integrity_errors: Vec<String> = Vec::new();
    if let (Some(ov), Some(ref before_ov), Some(ref mut ov_guard)) = (
        sandbox_home_overlay,
        &before_overlay_digests,
        &mut overlay_stub_guard,
    ) {
        if let Err(e) = ov_guard.finish_and_check(|active_stubs| {
            let tampered_ov: Vec<PathBuf> = crate::detect_tampered_protected_subpaths_excluding(
                ov,
                &overlay_subpaths,
                before_ov,
                active_stubs,
            )
            .into_iter()
            .filter(|rel| !active_stubs.contains(&ov.join(rel)))
            .collect();
            if !tampered_ov.is_empty() {
                let quarantined = crate::quarantine_nested_git_entries(ov, &tampered_ov);
                let listed: Vec<String> = tampered_ov
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                return Err(FaradayError::fail_closed(format!(
                    "POST-RUN OVERLAY INTEGRITY FAILURE: sandboxed process modified protected $HOME config(s): {} (quarantined: {})",
                    listed.join(", "),
                    quarantined.join(", ")
                )));
            }
            Ok(())
        }) {
            integrity_errors.push(e.to_string());
        }
    }
    if let Err(e) = stub_guard.finish_and_check(|active_stubs| {
        let mut ws_errors: Vec<String> = Vec::new();
        let tampered_ro: Vec<PathBuf> = crate::detect_tampered_protected_subpaths_excluding(
            workspace_root,
            &effective_ro_subpaths,
            &before_ro_digests,
            active_stubs,
        )
        .into_iter()
        .filter(|rel| !active_stubs.contains(&workspace_root.join(rel)))
        .collect();
        if !tampered_ro.is_empty() {
            let quarantined = crate::quarantine_nested_git_entries(workspace_root, &tampered_ro);
            let listed: Vec<String> = tampered_ro
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            ws_errors.push(format!(
                "POST-RUN INTEGRITY FAILURE: sandboxed process modified read-only workspace path(s): {} (quarantined: {}; roll back with `faraday undo`)",
                listed.join(", "),
                quarantined.join(", ")
            ));
        }
        let tampered_secrets: Vec<PathBuf> = crate::detect_tampered_workspace_secret_files_for_policy(
            workspace_root,
            policy,
            &before_secret_digests,
            active_stubs,
        )
        .into_iter()
        .filter(|rel| !active_stubs.contains(&workspace_root.join(rel)))
        .collect();
        if !tampered_secrets.is_empty() {
            let quarantined = crate::quarantine_nested_git_entries(workspace_root, &tampered_secrets);
            let listed: Vec<String> = tampered_secrets
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            ws_errors.push(format!(
                "POST-RUN INTEGRITY FAILURE: sandboxed process created or replaced workspace secret file(s): {} (quarantined: {}; roll back with `faraday undo`)",
                listed.join(", "),
                quarantined.join(", ")
            ));
        }
        if !ws_errors.is_empty() {
            return Err(FaradayError::fail_closed(ws_errors.join(" | ")));
        }
        Ok(())
    }) {
        integrity_errors.push(e.to_string());
    }
    if !integrity_errors.is_empty() {
        return Err(FaradayError::fail_closed(integrity_errors.join(" | ")));
    }

    Ok(status.code().unwrap_or(EXIT_FAIL_CLOSED))
}

/// Execute an isolated OAuth login flow on Linux inside `bwrap` (never falls back unsandboxed).
/// Uses `StubGuard` cleanup, `env_clear()` + safe allowlist, RO `/run/systemd/resolve`, and mounts
/// `PROTECTED_HOME_OVERLAY_SUBPATHS` BEFORE host toolchains so `~/.local/bin` etc. stay accessible.
pub fn run_linux_login_sandbox(overlay: &Path, login_cmd: &[String]) -> Result<i32> {
    if login_cmd.is_empty() {
        return Err(FaradayError::fail_closed("no login command specified"));
    }
    let bwrap = find_bwrap()?;
    let host_home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| FaradayError::fail_closed("HOME environment variable not set"))?;
    let overlay_canon = ensure_safe_overlay_path(overlay, &host_home)?;

    let sentinel_dir = tempfile::tempdir().map_err(|e| {
        FaradayError::fail_closed(format!("failed to create login sentinel dir: {e}"))
    })?;
    let empty_ro_file = sentinel_dir.path().join("empty_ro_file");
    let empty_ro_json = sentinel_dir.path().join("empty_ro_json");
    let empty_ro_dir = sentinel_dir.path().join("empty_ro_dir");
    fs::write(&empty_ro_file, "")?;
    fs::write(&empty_ro_json, "{}\n")?;
    fs::create_dir_all(&empty_ro_dir)?;
    fs::set_permissions(&empty_ro_file, fs::Permissions::from_mode(0o444))?;
    fs::set_permissions(&empty_ro_json, fs::Permissions::from_mode(0o444))?;
    fs::set_permissions(&empty_ro_dir, fs::Permissions::from_mode(0o555))?;

    let ro_toolchains = discover_ro_toolchains(&host_home, &overlay_canon, login_cmd);
    let mut ov_guard = StubGuard::acquire(&overlay_canon)?;

    let mut c = Command::new(&bwrap);
    c.arg("--unshare-pid")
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
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt"] {
        if Path::new(sys_dir).exists() {
            c.arg("--ro-bind").arg(sys_dir).arg(sys_dir);
        }
    }
    // Preserve systemd-resolved stub-resolv.conf (target of /etc/resolv.conf symlink on Ubuntu 24.04+).
    if Path::new("/run/systemd/resolve").exists() {
        c.arg("--ro-bind")
            .arg("/run/systemd/resolve")
            .arg("/run/systemd/resolve");
    }

    // Mount ONLY the agent overlay at `$HOME` (real host ~/.ssh, ~/.aws, workspace hidden).
    c.arg("--bind").arg(&overlay_canon).arg(&host_home);

    // Lock protected user-scope hook/config subpaths inside the overlay RO BEFORE mounting host toolchains
    // (otherwise `.local/bin` / `.cargo/bin` RO empty stubs would hide user-installed agent binaries!).
    with_stub_lock(&ov_guard.coord_dir, || {
        let active_stubs = read_manifest_stubs(&ov_guard.coord_dir);
        for &(sub, is_file) in crate::PROTECTED_HOME_OVERLAY_SUBPATHS {
            let host_target = validate_and_resolve_subpath_no_symlink(&overlay_canon, sub)?;
            let dst = host_home.join(sub);
            if let Ok(meta) = fs::symlink_metadata(&host_target) {
                if meta.is_file() && meta.len() == 0 && sub.ends_with(".json") {
                    c.arg("--ro-bind").arg(&empty_ro_json).arg(&dst);
                } else if active_stubs.contains(&host_target) {
                    let src = if meta.is_dir() {
                        &empty_ro_dir
                    } else if sub.ends_with(".json") {
                        &empty_ro_json
                    } else {
                        &empty_ro_file
                    };
                    c.arg("--ro-bind").arg(src).arg(&dst);
                } else {
                    c.arg("--ro-bind").arg(&host_target).arg(&dst);
                }
            } else {
                if let Some(parent) = host_target.parent() {
                    if fs::symlink_metadata(parent).is_err() {
                        let mut to_create = Vec::new();
                        let mut cur = parent.to_path_buf();
                        while fs::symlink_metadata(&cur).is_err() && cur != overlay_canon {
                            to_create.push(cur.clone());
                            if let Some(p) = cur.parent() {
                                cur = p.to_path_buf();
                            } else {
                                break;
                            }
                        }
                        for p in to_create.into_iter().rev() {
                            match fs::create_dir(&p) {
                                Ok(()) => ov_guard.record_created(&p)?,
                                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                                Err(e) => {
                                    return Err(FaradayError::fail_closed(format!(
                                        "failed to create login overlay stub dir '{}': {e}",
                                        p.display()
                                    )));
                                }
                            }
                        }
                    }
                }
                if is_file {
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&host_target)
                    {
                        Ok(_) => ov_guard.record_created(&host_target)?,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(FaradayError::fail_closed(format!(
                                "failed to create login overlay stub file '{}': {e}",
                                host_target.display()
                            )));
                        }
                    }
                    let src = if sub.ends_with(".json") {
                        &empty_ro_json
                    } else {
                        &empty_ro_file
                    };
                    c.arg("--ro-bind").arg(src).arg(&dst);
                } else {
                    match fs::create_dir(&host_target) {
                        Ok(()) => ov_guard.record_created(&host_target)?,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(FaradayError::fail_closed(format!(
                                "failed to create login overlay stub dir '{}': {e}",
                                host_target.display()
                            )));
                        }
                    }
                    c.arg("--ro-bind").arg(&empty_ro_dir).arg(&dst);
                }
            }
        }
        Ok(())
    })?;

    // Expose read-only host toolchains AFTER overlay protected locks so agent CLIs resolve.
    for tc in &ro_toolchains {
        c.arg("--ro-bind").arg(tc).arg(tc);
    }

    c.arg("--chdir").arg(&host_home);
    c.arg("--").args(login_cmd);

    // Strict env_clear() + safe login allowlist (never leak AWS/API/SSH/GPG/Docker env vars).
    c.env_clear();
    for key in [
        "PATH",
        "USER",
        "LOGNAME",
        "TERM",
        "COLORTERM",
        "LANG",
        "LC_ALL",
        "EDITOR",
        "VISUAL",
        "BROWSER",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "RUSTUP_HOME",
        "CARGO_HOME",
    ] {
        if let Ok(val) = std::env::var(key) {
            c.env(key, val);
        }
    }
    c.env("HOME", &host_home);
    c.env("XDG_CONFIG_HOME", host_home.join(".config"));
    c.env("XDG_DATA_HOME", host_home.join(".local/share"));
    c.env("XDG_CACHE_HOME", host_home.join(".cache"));
    c.env("XDG_STATE_HOME", host_home.join(".local/state"));

    let _sig_guard = SignalIgnoreGuard::install();
    let mut child = c.spawn().map_err(|e| {
        FaradayError::fail_closed(format!(
            "failed to launch caged login command '{}': {e}",
            login_cmd.join(" ")
        ))
    })?;
    let mut forwarded_term = false;
    let status = loop {
        if let Some(st) = child
            .try_wait()
            .map_err(|e| FaradayError::fail_closed(format!("failed waiting on login bwrap: {e}")))?
        {
            break st;
        }
        if !forwarded_term && TERM_SIGNAL_RECEIVED.load(Ordering::SeqCst) {
            forwarded_term = true;
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
        }
        thread::sleep(Duration::from_millis(20));
    };
    ov_guard.finish_and_check(|_| Ok(()))?;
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

    // Verify all `workspace.allow_write` bind mounts inside the private mount namespace match
    // their pinned `(st_dev, st_ino)` with zero symlinks BEFORE launching the agent.
    if spec.workspace_read_only && !spec.allowed_write_inodes.is_empty() {
        verify_allow_write_inodes(&spec.workspace_root, &spec.allowed_write_inodes)?;
    }

    let mut proxy_port: Option<u16> = None;
    if spec.network_mode == NetworkMode::ProxyOnly {
        if let Some(ref sock_path) = spec.wire_sock_path {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
                FaradayError::fail_closed(format!("failed to bind _net-bridge loopback: {e}"))
            })?;
            let port = listener.local_addr()?.port();
            proxy_port = Some(port);
            let sock = sock_path.clone();
            let ws_for_bridge = spec.workspace_root.clone();
            let ro_for_bridge = spec.extra_ro_paths.clone();
            let key_bytes = hex::decode(&spec.bridge_hmac_key_hex).map_err(|e| {
                FaradayError::fail_closed(format!("invalid bridge HMAC key hex: {e}"))
            })?;
            let key_arc = Arc::new(key_bytes);
            thread::spawn(move || {
                run_net_bridge(listener, sock, key_arc, ws_for_bridge, ro_for_bridge);
            });
        }
    }

    // Write agent-visible sanitized spec (WITHOUT HMAC key!) into /tmp (so /run/faraday stays RO).
    let agent_spec_path = PathBuf::from(format!("/tmp/.faraday_agent_spec_{}.json", std::process::id()));
    let mut agent_spec = spec.clone();
    agent_spec.bridge_hmac_key_hex.clear();
    // Ensure stable `/run/faraday/bin` is on PATH so hooks & mcp-wrap always find `faraday`.
    let current_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
    agent_spec.extra_env.push((
        "PATH".to_string(),
        format!("/run/faraday/bin:{current_path}"),
    ));
    // Disable nested inner agent sandboxes (bwrap/userns) because Faraday is already the outer cage.
    agent_spec.extra_env.push(("CLAUDE_CODE_DISABLE_SANDBOX".to_string(), "1".to_string()));
    agent_spec.extra_env.push(("AGY_DISABLE_TERMINAL_SANDBOX".to_string(), "1".to_string()));
    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            agent_spec.extra_env.push((k.to_string(), proxy_url.clone()));
        }
        for k in ["NO_PROXY", "no_proxy"] {
            agent_spec
                .extra_env
                .push((k.to_string(), "localhost,127.0.0.1".to_string()));
        }
    }
    if let Some(ref ca) = spec.ssl_cert_file {
        if ca.exists() {
            let ca_str = ca.display().to_string();
            for k in [
                "SSL_CERT_FILE",
                "NODE_EXTRA_CA_CERTS",
                "REQUESTS_CA_BUNDLE",
                "CARGO_HTTP_CAINFO",
                "GIT_SSL_CAINFO",
                "PIP_CERT",
            ] {
                agent_spec.extra_env.push((k.to_string(), ca_str.clone()));
            }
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
        apply_landlock(
            &spec.workspace_root,
            &spec.run_dir,
            &spec.extra_ro_paths,
            &spec.extra_rw_paths,
            spec.workspace_read_only,
        )?;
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

fn run_net_bridge(
    listener: TcpListener,
    wire_sock: PathBuf,
    hmac_key: Arc<Vec<u8>>,
    workspace_root: PathBuf,
    ro_toolchains: Vec<PathBuf>,
) {
    let ws_arc = Arc::new(workspace_root);
    let ro_arc = Arc::new(ro_toolchains);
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
        let ws = Arc::clone(&ws_arc);
        let ro = Arc::clone(&ro_arc);
        thread::spawn(move || {
            if let Err(e) = handle_bridge_conn(client, &sock, &key, &ws, &ro) {
                eprintln!("[faraday _net-bridge] bridge connection closed with error: {e}");
            }
        });
    }
}

fn handle_bridge_conn(
    mut client: TcpStream,
    wire_sock: &Path,
    hmac_key: &[u8],
    workspace_root: &Path,
    ro_toolchains: &[PathBuf],
) -> io::Result<()> {
    let peer = client.peer_addr()?;
    let local = client.local_addr()?;
    // Fail closed: NEVER sign an "unknown" PID 0 preamble when peer attribution fails!
    let Some((raw_exe_name, pid)) = identify_local_peer(&peer, &local, workspace_root, ro_toolchains) else {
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
    let exe_name: String = if raw_exe_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
        && !raw_exe_name.is_empty()
    {
        raw_exe_name
    } else {
        "untrusted:sanitized".to_string()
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

fn format_proc_net_ipv4(addr: &SocketAddr) -> Option<String> {
    let SocketAddr::V4(v4) = addr else {
        return None;
    };
    let oct = v4.ip().octets();
    let ip_le = u32::from_le_bytes(oct);
    Some(format!("{ip_le:08X}:{:04X}", v4.port()))
}

/// Resolve the calling process binary basename and PID for a loopback TCP connection
/// by matching `/proc/net/tcp` exact ESTABLISHED 4-tuple socket inode against `/proc/<pid>/fd/*` and `/proc/<pid>/exe`.
fn identify_local_peer(
    peer: &SocketAddr,
    local: &SocketAddr,
    workspace_root: &Path,
    ro_toolchains: &[PathBuf],
) -> Option<(String, u32)> {
    let target_local = format_proc_net_ipv4(peer)?;
    let target_remote = format_proc_net_ipv4(local)?;
    let tcp_table = fs::read_to_string("/proc/net/tcp").ok()?;
    let mut inode: Option<String> = None;
    for line in tcp_table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10
            && cols[1].eq_ignore_ascii_case(&target_local)
            && cols[2].eq_ignore_ascii_case(&target_remote)
            && cols[3] == "01"
            && cols[9] != "0"
        {
            if inode.is_some() {
                // Ambiguous 4-tuple in /proc/net/tcp: fail closed.
                return None;
            }
            inode = Some(cols[9].to_string());
        }
    }
    let inode = inode?;
    let needle = format!("socket:[{inode}]");

    // Scan ALL PIDs holding `socket:[inode]`: if more than one distinct executable shares the
    // socket FD (cross-exec FD inheritance spoofing), fail closed by returning `None` (HTTP 403).
    let mut holders: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    let mut matched_pid: Option<u32> = None;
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
                    holders.insert(exe_canon);
                    matched_pid = Some(pid);
                    if holders.len() > 1 {
                        return None;
                    }
                    break;
                }
            }
        }
    }
    let exe_canon = holders.into_iter().next()?;
    let pid = matched_pid?;
    // NEVER trust binaries residing inside the writable workspace (even if workspace is under /opt!)
    if exe_canon.starts_with(workspace_root) {
        return Some((format!("untrusted:{}", exe_canon.display()), pid));
    }
    let exe_str = exe_canon.to_string_lossy();
    let trusted_prefixes = [
        "/usr/bin/",
        "/bin/",
        "/usr/local/bin/",
        "/usr/sbin/",
        "/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/lib/",
        "/usr/lib64/",
        "/lib64/",
        "/opt/",
        "/nix/store/",
        "/run/faraday/bin/",
    ];
    let extra_dir: Option<PathBuf> = std::env::var("FARADAY_TRUSTED_BIN_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())
        .map(PathBuf::from)
        .map(|p| p.canonicalize().unwrap_or(p));
    let is_path_trusted = |p: &Path| -> bool {
        if p.starts_with(workspace_root) {
            return false;
        }
        let s = p.to_string_lossy();
        trusted_prefixes.iter().any(|pref| s.starts_with(pref))
            || ro_toolchains.iter().any(|d| p.starts_with(d))
            || extra_dir.as_deref().is_some_and(|d| p.starts_with(d))
    };
    if !is_path_trusted(&exe_canon) {
        return Some((format!("untrusted:{exe_str}"), pid));
    }

    // Defend against LD_PRELOAD / LD_AUDIT shared-library injection into trusted binaries
    // (e.g. `LD_PRELOAD=/work/evil.so git ...` or `unsetenv` after constructor load).
    if is_pid_ld_preload_tainted(pid, &is_path_trusted) {
        return Some((format!("untrusted:ld_preload:{exe_str}"), pid));
    }

    let raw_name = exe_canon.file_name()?.to_string_lossy().to_string();
    let clean = raw_name.trim_end_matches(" (deleted)").to_string();
    Some((clean, pid))
}

fn is_pid_ld_preload_tainted<F: Fn(&Path) -> bool>(pid: u32, is_path_trusted: &F) -> bool {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    // 1. Check /proc/<pid>/environ for non-empty LD_PRELOAD or LD_AUDIT
    let Ok(environ_bytes) = fs::read(proc_dir.join("environ")) else {
        // Fail closed if we cannot inspect the peer process's environment (e.g. PR_SET_DUMPABLE=0)
        return true;
    };
    for entry in environ_bytes.split(|&b| b == 0) {
        if let Some(val) = entry
            .strip_prefix(b"LD_PRELOAD=")
            .or_else(|| entry.strip_prefix(b"LD_AUDIT="))
        {
            if !val.is_empty() {
                return true;
            }
        }
    }
    // 2. Check /proc/<pid>/maps for any file-backed executable mapping from an untrusted/deleted path
    let Ok(maps) = fs::read_to_string(proc_dir.join("maps")) else {
        return true;
    };
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let _addr = parts.next();
        let Some(perms) = parts.next() else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let rest: String = parts.collect::<Vec<_>>().join(" ");
        if !rest.starts_with('/') {
            continue;
        }
        if rest.ends_with(" (deleted)") {
            return true;
        }
        let mapped = Path::new(&rest);
        let canon = mapped.canonicalize().unwrap_or_else(|_| mapped.to_path_buf());
        if !is_path_trusted(&canon) {
            return true;
        }
    }
    false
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

fn apply_landlock(
    workspace_root: &Path,
    run_dir: &Path,
    extra_ro_paths: &[PathBuf],
    extra_rw_paths: &[PathBuf],
    workspace_read_only: bool,
) -> Result<()> {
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
        let Ok(meta) = fs::metadata(path) else {
            return Ok(());
        };
        // Landlock returns EINVAL if directory-only access flags (e.g. READ_DIR, MAKE_REG)
        // are attached to a non-directory rule (such as `workspace.allow_write: ["README.md"]`).
        let file_only_mask = (ACCESS_EXECUTE
            | ACCESS_WRITE_FILE
            | ACCESS_READ_FILE
            | ACCESS_TRUNCATE)
            & handled;
        let effective_access = if meta.is_dir() {
            access
        } else {
            access & file_only_mask
        };
        if effective_access == 0 {
            return Ok(());
        }
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| FaradayError::fail_closed(format!("invalid path for landlock: {e}")))?;
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Ok(());
        }
        let pb = LandlockPathBeneathAttr {
            allowed_access: effective_access,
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

    // Read-only system runtime + /proc + discovered toolchains
    for ro in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/opt",
        "/proc",
        "/nix",
    ] {
        add_path(Path::new(ro), ro_access)?;
    }
    for ro in extra_ro_paths {
        add_path(ro, ro_access)?;
    }
    // Read-write device essentials, /tmp, workspace (unless allow_write restricted it to RO root),
    // isolated $HOME overlay, and git worktree dirs; /run/faraday stays RO for `_exec-agent`.
    add_path(Path::new("/dev"), rw_access)?;
    add_path(Path::new("/tmp"), rw_access)?;
    if workspace_read_only {
        add_path(workspace_root, ro_access)?;
    } else {
        add_path(workspace_root, rw_access)?;
    }
    for rw in extra_rw_paths {
        add_path(rw, rw_access)?;
    }
    // `/run/faraday` is strictly read-only for `_exec-agent` (only `_exec-inner` connects to `wire.sock`).
    // Grant write/connect permission ONLY to the host-mediated `mcp.sock` file if present.
    add_path(run_dir, ro_access)?;
    let mcp_sock = run_dir.join("mcp_ctl/mcp.sock");
    if mcp_sock.exists() {
        add_path(&mcp_sock, (ACCESS_READ_FILE | ACCESS_WRITE_FILE) & handled)?;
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
#[cfg(target_arch = "x86_64")]
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const CLONE_NEW_ANY_NS: u32 = 0x0002_0000
    | 0x0200_0000
    | 0x0400_0000
    | 0x0800_0000
    | 0x1000_0000
    | 0x2000_0000
    | 0x4000_0000;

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
    #[cfg(target_arch = "x86_64")]
    const SYS_KEXEC_FILE_LOAD: u32 = 320;
    #[cfg(target_arch = "aarch64")]
    const SYS_KEXEC_FILE_LOAD: u32 = 294;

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
            428, // open_tree
            429, // move_mount
            430, // fsopen
            431, // fsconfig
            432, // fsmount
            433, // fspick
            442, // mount_setattr
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_bpf as u32,
            libc::SYS_kexec_load as u32,
            SYS_KEXEC_FILE_LOAD,
            libc::SYS_userfaultfd as u32,
            libc::SYS_perf_event_open as u32,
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

    // Block clone3 with ENOSYS so glibc cleanly falls back to clone(), where we can inspect
    // flags & CLONE_NEWUSER (clone3 passes flags via user pointer).
    const SYS_CLONE3: u32 = 435;
    let enosys_ret = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k: SYS_CLONE3,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: enosys_ret,
    });

    // Block clone() with ANY Linux namespace creation flag so processes cannot bypass
    // unshare()/clone3() via raw syscall(SYS_clone, CLONE_NEW* | SIGCHLD, ...):
    //   CLONE_NEWNS (0x0002_0000) | CLONE_NEWCGROUP (0x0200_0000) | CLONE_NEWUTS (0x0400_0000)
    // | CLONE_NEWIPC (0x0800_0000) | CLONE_NEWUSER (0x1000_0000) | CLONE_NEWPID (0x2000_0000)
    // | CLONE_NEWNET (0x4000_0000) = 0x7E02_0000.
    // On both x86_64 and aarch64, flags is arg0 (struct seccomp_data.args[0], offset 16).
    const BPF_JSET: u16 = 0x40;
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 4,
        k: libc::SYS_clone as u32,
    });
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 16, // struct seccomp_data.args[0] (clone flags) low 32 bits
    });
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt: 0,
        jf: 1,
        k: CLONE_NEW_ANY_NS,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: eperm_ret,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    // Block terminal keystroke injection ioctls (TIOCSTI=0x5412, TIOCLINUX=0x541C)
    // without breaking interactive TUIs (keeps controlling TTY intact unlike --new-session).
    const TIOCSTI: u32 = 0x5412;
    const TIOCLINUX: u32 = 0x541C;
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 4,
        k: libc::SYS_ioctl as u32,
    });
    // Load struct seccomp_data.args[1] (offset 24, low 32 bits of ioctl request on LE)
    filter.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 24,
    });
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: TIOCSTI,
    });
    filter.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: 1,
        k: TIOCLINUX,
    });
    filter.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: eperm_ret,
    });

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

#[cfg(test)]
mod seccomp_tests {
    use super::*;

    #[test]
    fn clone_namespace_mask_covers_all_seven_linux_namespaces() {
        let expected: u32 = (libc::CLONE_NEWNS
            | libc::CLONE_NEWCGROUP
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUSER
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET) as u32;
        assert_eq!(CLONE_NEW_ANY_NS, 0x7E02_0000);
        assert_eq!(CLONE_NEW_ANY_NS, expected);
    }
}
