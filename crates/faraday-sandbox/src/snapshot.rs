use chrono::Utc;
use faraday_core::{is_safe_env_template, sha256_hex, FaradayError, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SNAPSHOTS_PER_WORKSPACE: usize = 10;
static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_at: String,
    pub workspace: String,
    #[serde(default)]
    pub workspace_key: String,
    pub snapshot_dir: String,
    pub mode: String,
    /// Workspace-relative paths of pre-existing secret files (`.env`, `.env.*`, `.npmrc`, `.pypirc`,
    /// `*.local.json`) recorded at snapshot time (paths only, never contents) so `faraday undo`
    /// deletes newly agent-planted secret files while preserving pre-existing host secrets.
    #[serde(default)]
    pub preserved_secret_paths: Vec<String>,
    #[serde(default)]
    pub preserved_secret_digests: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub tracks_secret_paths: bool,
}

fn snapshots_root(faraday_home: &Path) -> PathBuf {
    faraday_home.join("snapshots")
}

fn workspace_key(workspace: &Path) -> String {
    let canon = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let hash = sha256_hex(canon.to_string_lossy().as_bytes());
    hash[..12].to_string()
}

/// Capture a fast, secret-free, workspace-scoped copy-on-write snapshot before running an agent.
/// - Excludes `.git`, `.env`, `.env.*` (except safe templates), `*.local.json`, `target`, `node_modules`, `.venv`, `vendor`
/// - Uses zero-subprocess native `FICLONE` CoW ioctl on Linux (fallback `fs::copy`), avoiding per-file `cp` fork storms
/// - Automatically prunes older snapshots beyond `MAX_SNAPSHOTS_PER_WORKSPACE`
pub fn capture_snapshot(faraday_home: &Path, workspace: &Path) -> Result<SnapshotMeta> {
    let ws_key = workspace_key(workspace);
    let root = snapshots_root(faraday_home);
    fs::create_dir_all(&root)
        .map_err(|e| FaradayError::fail_closed(format!("failed to create snapshots root: {e}")))?;

    let pid = std::process::id();
    let mut attempts = 0u32;
    let (id, snap_dir) = loop {
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate_id = format!(
            "snap-{ws_key}-{}-p{pid}-{seq:04}",
            Utc::now().format("%Y%m%dT%H%M%S%3fZ")
        );
        let candidate_dir = root.join(&candidate_id);
        match fs::create_dir(&candidate_dir) {
            Ok(()) => break (candidate_id, candidate_dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 64 => {
                attempts += 1;
                continue;
            }
            Err(e) => {
                return Err(FaradayError::fail_closed(format!(
                    "failed to create snapshot dir: {e}"
                )));
            }
        }
    };
    let tree_dir = snap_dir.join("tree");
    fs::create_dir(&tree_dir)
        .map_err(|e| FaradayError::fail_closed(format!("failed to create snapshot tree dir: {e}")))?;

    let mut copied_any = false;
    copy_dir_cow(workspace, &tree_dir, None, &mut copied_any)?;

    let preserved_secret_paths: Vec<String> = crate::snapshot_workspace_secret_files(workspace)
        .into_iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    let preserved_secret_digests: std::collections::BTreeMap<String, String> =
        crate::snapshot_workspace_secret_digests(workspace)
            .into_iter()
            .map(|(p, h)| (p.to_string_lossy().replace('\\', "/"), h))
            .collect();

    let meta = SnapshotMeta {
        id: id.clone(),
        created_at: Utc::now().to_rfc3339(),
        workspace: workspace.display().to_string(),
        workspace_key: ws_key.clone(),
        snapshot_dir: snap_dir.display().to_string(),
        mode: if cfg!(target_os = "macos") {
            "apfs-copy".to_string()
        } else if cfg!(target_os = "linux") {
            "linux-ficlone-cow".to_string()
        } else {
            "fast-copy".to_string()
        },
        preserved_secret_paths,
        preserved_secret_digests,
        tracks_secret_paths: true,
    };
    let meta_json = serde_json::to_string_pretty(&meta)
        .map_err(|e| FaradayError::fail_closed(format!("snapshot metadata error: {e}")))?;
    fs::write(snap_dir.join("meta.json"), meta_json)
        .map_err(|e| FaradayError::fail_closed(format!("failed to write snapshot meta: {e}")))?;
    fs::write(
        snapshots_root(faraday_home).join(format!("LATEST-{ws_key}")),
        format!("{id}\n"),
    )
    .map_err(|e| FaradayError::fail_closed(format!("failed to update workspace LATEST: {e}")))?;
    fs::write(snapshots_root(faraday_home).join("LATEST"), format!("{id}\n"))
        .map_err(|e| FaradayError::fail_closed(format!("failed to update LATEST snapshot: {e}")))?;

    let _ = prune_old_snapshots(faraday_home, &ws_key);
    Ok(meta)
}

fn is_unconditionally_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".venv" | "venv" | "vendor" | ".faraday-tmp"
    ) || name.eq_ignore_ascii_case(".git")
}

fn should_skip_entry(name: &str) -> bool {
    if is_unconditionally_skipped_dir(name) {
        return true;
    }
    if crate::is_sensitive_workspace_secret_name(name) {
        return true;
    }
    let _ = is_safe_env_template;
    false
}

/// Open `dst` for exclusive/non-following write (`O_NOFOLLOW`), removing any pre-existing
/// file or symlink at `dst` first so a workspace symlink can NEVER redirect host writes outside `ws`.
#[cfg(not(unix))]
fn create_file_nofollow(dst: &Path) -> std::io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            fs::remove_file(dst)?;
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("refusing to overwrite directory '{}' with file", dst.display()),
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    opts.open(dst)
}

/// Fast in-process CoW file copy (non-Unix fallback).
#[cfg(not(unix))]
fn copy_file_fast(src: &Path, dst: &Path) -> Result<()> {
    let mut in_f = fs::OpenOptions::new().read(true).open(src)?;
    let mut out_f = create_file_nofollow(dst)?;
    std::io::copy(&mut in_f, &mut out_f)?;
    if let Ok(meta) = in_f.metadata() {
        let _ = out_f.set_permissions(meta.permissions());
    }
    Ok(())
}

#[cfg(unix)]
mod unix_dirfd {
    use super::*;
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    pub fn cstring_os(s: &OsStr) -> std::io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in filename")
        })
    }

    pub fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
        let c_path = cstring_os(path.as_os_str())?;
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub fn openat_dir_nofollow(parent_fd: RawFd, name: &OsStr) -> std::io::Result<OwnedFd> {
        let c_name = cstring_os(name)?;
        let raw = unsafe {
            libc::openat(
                parent_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub fn fstatat_nofollow(parent_fd: RawFd, name: &OsStr) -> std::io::Result<libc::stat> {
        let c_name = cstring_os(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(parent_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(st)
    }

    pub fn read_dir_names_fd(dir_fd: RawFd) -> std::io::Result<Vec<OsString>> {
        let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(dup_fd) };
            return Err(err);
        }
        let mut names = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                break;
            }
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = c_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(OsString::from_vec(bytes.to_vec()));
        }
        unsafe { libc::closedir(dirp) };
        Ok(names)
    }

    pub fn readlinkat_os(parent_fd: RawFd, name: &OsStr) -> std::io::Result<PathBuf> {
        let c_name = cstring_os(name)?;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = unsafe {
                libc::readlinkat(
                    parent_fd,
                    c_name.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_char,
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let n = n as usize;
            if n < buf.len() {
                buf.truncate(n);
                return Ok(PathBuf::from(OsString::from_vec(buf)));
            }
            if buf.len() >= 65536 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "symlink target too long",
                ));
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    pub fn remove_dir_all_at(parent_fd: RawFd, name: &OsStr) -> std::io::Result<()> {
        let child_fd = openat_dir_nofollow(parent_fd, name)?;
        for entry_name in read_dir_names_fd(child_fd.as_raw_fd())? {
            let st = fstatat_nofollow(child_fd.as_raw_fd(), &entry_name)?;
            let mode = st.st_mode & libc::S_IFMT;
            if mode == libc::S_IFDIR {
                remove_dir_all_at(child_fd.as_raw_fd(), &entry_name)?;
            } else {
                let c_child = cstring_os(&entry_name)?;
                if unsafe { libc::unlinkat(child_fd.as_raw_fd(), c_child.as_ptr(), 0) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        drop(child_fd);
        let c_name = cstring_os(name)?;
        if unsafe { libc::unlinkat(parent_fd, c_name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn copy_file_fast_at(
        src_dir_fd: RawFd,
        dst_dir_fd: RawFd,
        name: &OsStr,
    ) -> Result<()> {
        let c_name = cstring_os(name)?;
        let in_raw = unsafe {
            libc::openat(
                src_dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if in_raw < 0 {
            return Err(FaradayError::Io(std::io::Error::last_os_error()));
        }
        let mut in_f = unsafe { File::from_raw_fd(in_raw) };

        // Remove any pre-existing non-directory (file or symlink) strictly via dst_dir_fd.
        match fstatat_nofollow(dst_dir_fd, name) {
            Ok(st) => {
                if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                    return Err(FaradayError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to overwrite directory '{}' with file",
                            name.to_string_lossy()
                        ),
                    )));
                }
                if unsafe { libc::unlinkat(dst_dir_fd, c_name.as_ptr(), 0) } != 0 {
                    return Err(FaradayError::Io(std::io::Error::last_os_error()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(FaradayError::Io(e)),
        }

        let out_raw = unsafe {
            libc::openat(
                dst_dir_fd,
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if out_raw < 0 {
            return Err(FaradayError::Io(std::io::Error::last_os_error()));
        }
        let mut out_f = unsafe { File::from_raw_fd(out_raw) };

        #[cfg(target_os = "linux")]
        {
            const FICLONE: libc::c_ulong = 0x4004_9409;
            let rc = unsafe { libc::ioctl(out_f.as_raw_fd(), FICLONE as _, in_f.as_raw_fd()) };
            if rc == 0 {
                if let Ok(meta) = in_f.metadata() {
                    let _ = out_f.set_permissions(meta.permissions());
                }
                return Ok(());
            }
        }
        std::io::copy(&mut in_f, &mut out_f)?;
        if let Ok(meta) = in_f.metadata() {
            let _ = out_f.set_permissions(meta.permissions());
        }
        Ok(())
    }

    pub fn copy_dir_cow_at(
        src_fd: RawFd,
        dst_fd: RawFd,
        logical_dst: &Path,
        allowed_root: Option<&Path>,
        copied_any: &mut bool,
    ) -> Result<()> {
        for name in read_dir_names_fd(src_fd)? {
            let name_str = name.to_string_lossy();
            if should_skip_entry(&name_str) {
                continue;
            }
            let st = fstatat_nofollow(src_fd, &name)?;
            let mode = st.st_mode & libc::S_IFMT;
            let child_logical = logical_dst.join(&name);

            if mode == libc::S_IFDIR {
                let orig_perms = (st.st_mode & 0o777) as libc::mode_t;
                let c_name = cstring_os(&name)?;
                // Create with owner-only `0o700` first so private directories are never briefly
                // group/world-accessible, then restore exact `orig_perms` after populating children.
                let mk = unsafe { libc::mkdirat(dst_fd, c_name.as_ptr(), 0o700) };
                if mk != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        let existing = fstatat_nofollow(dst_fd, &name)?;
                        if (existing.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                            if unsafe { libc::unlinkat(dst_fd, c_name.as_ptr(), 0) } != 0 {
                                return Err(FaradayError::Io(std::io::Error::last_os_error()));
                            }
                            if unsafe { libc::mkdirat(dst_fd, c_name.as_ptr(), 0o700) } != 0 {
                                return Err(FaradayError::Io(std::io::Error::last_os_error()));
                            }
                        }
                    } else {
                        return Err(FaradayError::Io(err));
                    }
                }
                let child_src_fd = openat_dir_nofollow(src_fd, &name)?;
                let child_dst_fd = openat_dir_nofollow(dst_fd, &name)?;
                let _ = unsafe { libc::fchmod(child_dst_fd.as_raw_fd(), orig_perms | 0o700) };
                copy_dir_cow_at(
                    child_src_fd.as_raw_fd(),
                    child_dst_fd.as_raw_fd(),
                    &child_logical,
                    allowed_root,
                    copied_any,
                )?;
                let _ = unsafe { libc::fchmod(child_dst_fd.as_raw_fd(), orig_perms) };
            } else if mode == libc::S_IFREG {
                copy_file_fast_at(src_fd, dst_fd, &name)?;
                *copied_any = true;
            } else if mode == libc::S_IFLNK {
                let target = readlinkat_os(src_fd, &name)?;
                if let Some(root) = allowed_root {
                    if !symlink_target_stays_within(logical_dst, &target, root) {
                        return Err(FaradayError::fail_closed(format!(
                            "refusing to restore symlink '{}' -> '{}' escaping workspace '{}'",
                            child_logical.display(),
                            target.display(),
                            root.display()
                        )));
                    }
                }
                match fstatat_nofollow(dst_fd, &name) {
                    Ok(existing) => {
                        if (existing.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                            remove_dir_all_at(dst_fd, &name)?;
                        } else {
                            let c_name = cstring_os(&name)?;
                            if unsafe { libc::unlinkat(dst_fd, c_name.as_ptr(), 0) } != 0 {
                                return Err(FaradayError::Io(std::io::Error::last_os_error()));
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(FaradayError::Io(e)),
                }
                let c_target = cstring_os(target.as_os_str())?;
                let c_name = cstring_os(&name)?;
                if unsafe { libc::symlinkat(c_target.as_ptr(), dst_fd, c_name.as_ptr()) } != 0 {
                    return Err(FaradayError::Io(std::io::Error::last_os_error()));
                }
                *copied_any = true;
            }
        }
        Ok(())
    }

    pub fn read_file_fd_nofollow(dir_fd: RawFd, name: &OsStr) -> std::io::Result<Vec<u8>> {
        use std::io::Read;
        let c_name = cstring_os(name)?;
        let raw = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut f = unsafe { File::from_raw_fd(raw) };
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn remove_extra_entries_at(
        ws_dir_fd: RawFd,
        snap_dir_fd: RawFd,
        rel_prefix: &Path,
        preserved_secrets: Option<&std::collections::HashSet<String>>,
        preserved_digests: &std::collections::BTreeMap<String, String>,
        secret_backup_dir: &Path,
    ) -> Result<()> {
        for name in read_dir_names_fd(ws_dir_fd)? {
            let name_str = name.to_string_lossy();
            if is_unconditionally_skipped_dir(&name_str) {
                continue;
            }
            let rel_path = if rel_prefix.as_os_str().is_empty() {
                PathBuf::from(&name)
            } else {
                rel_prefix.join(&name)
            };
            let rel_str = rel_path.to_string_lossy().replace('\\', "/");

            let ws_st = fstatat_nofollow(ws_dir_fd, &name)?;
            let ws_mode = ws_st.st_mode & libc::S_IFMT;
            let ws_is_symlink = ws_mode == libc::S_IFLNK;
            let ws_is_dir = ws_mode == libc::S_IFDIR;
            let ws_is_reg = ws_mode == libc::S_IFREG;

            if crate::is_sensitive_workspace_secret_name(&name_str) {
                match preserved_secrets {
                    None => continue,
                    Some(set) => {
                        if set.contains(&rel_str) {
                            let digest_matches = match preserved_digests.get(&rel_str) {
                                Some(expected) => {
                                    if ws_is_reg {
                                        read_file_fd_nofollow(ws_dir_fd, &name)
                                            .ok()
                                            .map(|b| format!("file:{}", sha256_hex(&b)))
                                            .as_ref()
                                            == Some(expected)
                                    } else {
                                        false
                                    }
                                }
                                None => true,
                            };
                            if digest_matches {
                                continue;
                            }
                            if ws_is_reg {
                                let bytes = read_file_fd_nofollow(ws_dir_fd, &name)?;
                                write_secret_backup_bytes(&rel_path, &bytes, secret_backup_dir)?;
                                let c_name = cstring_os(&name)?;
                                if unsafe { libc::unlinkat(ws_dir_fd, c_name.as_ptr(), 0) } != 0 {
                                    return Err(FaradayError::Io(std::io::Error::last_os_error()));
                                }
                                continue;
                            }
                        }
                    }
                }
            }

            if ws_is_symlink {
                let c_name = cstring_os(&name)?;
                if unsafe { libc::unlinkat(ws_dir_fd, c_name.as_ptr(), 0) } != 0 {
                    return Err(FaradayError::Io(std::io::Error::last_os_error()));
                }
                continue;
            }

            match fstatat_nofollow(snap_dir_fd, &name) {
                Err(_) => {
                    if ws_is_dir {
                        remove_dir_all_at(ws_dir_fd, &name)?;
                    } else {
                        let c_name = cstring_os(&name)?;
                        if unsafe { libc::unlinkat(ws_dir_fd, c_name.as_ptr(), 0) } != 0 {
                            return Err(FaradayError::Io(std::io::Error::last_os_error()));
                        }
                    }
                }
                Ok(snap_st) => {
                    let snap_is_dir = (snap_st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                    if ws_is_dir && snap_is_dir {
                        let child_ws_fd = openat_dir_nofollow(ws_dir_fd, &name)?;
                        let child_snap_fd = openat_dir_nofollow(snap_dir_fd, &name)?;
                        remove_extra_entries_at(
                            child_ws_fd.as_raw_fd(),
                            child_snap_fd.as_raw_fd(),
                            &rel_path,
                            preserved_secrets,
                            preserved_digests,
                            secret_backup_dir,
                        )?;
                    } else if ws_is_dir != snap_is_dir {
                        if ws_is_dir {
                            remove_dir_all_at(ws_dir_fd, &name)?;
                        } else {
                            let c_name = cstring_os(&name)?;
                            if unsafe { libc::unlinkat(ws_dir_fd, c_name.as_ptr(), 0) } != 0 {
                                return Err(FaradayError::Io(std::io::Error::last_os_error()));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Verify that a symlink target stored inside a snapshot stays within `allowed_root` when restored.
fn symlink_target_stays_within(link_parent: &Path, target: &Path, allowed_root: &Path) -> bool {
    let combined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        link_parent.join(target)
    };
    // Lexically resolve `.` and `..` without trusting filesystem links outside `allowed_root`.
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut is_abs = false;
    for comp in combined.components() {
        match comp {
            std::path::Component::RootDir => {
                is_abs = true;
                stack.clear();
            }
            std::path::Component::Prefix(p) => {
                stack.push(p.as_os_str().to_os_string());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if stack.is_empty() {
                    return false;
                }
                stack.pop();
            }
            std::path::Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }
    let mut resolved = if is_abs {
        PathBuf::from("/")
    } else {
        PathBuf::new()
    };
    for seg in stack {
        resolved.push(seg);
    }
    resolved.starts_with(allowed_root)
}

#[cfg(not(unix))]
fn ensure_safe_dst_dir(dst: &Path, allowed_root: Option<&Path>) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                fs::remove_file(dst)?;
                fs::create_dir(dst)?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dst)?;
        }
        Err(e) => return Err(FaradayError::Io(e)),
    }
    if let Some(root) = allowed_root {
        let canon = dst.canonicalize().map_err(|e| {
            FaradayError::fail_closed(format!(
                "failed to canonicalize restore directory '{}': {e}",
                dst.display()
            ))
        })?;
        if !canon.starts_with(root) {
            return Err(FaradayError::fail_closed(format!(
                "refusing restore outside workspace root: '{}' escapes '{}'",
                canon.display(),
                root.display()
            )));
        }
    }
    Ok(())
}

fn copy_dir_cow(
    src: &Path,
    dst: &Path,
    allowed_root: Option<&Path>,
    copied_any: &mut bool,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if allowed_root.is_none() {
            fs::create_dir_all(dst)?;
        }
        let src_fd = unix_dirfd::open_dir_nofollow(src)?;
        let dst_fd = unix_dirfd::open_dir_nofollow(dst)?;
        unix_dirfd::copy_dir_cow_at(
            src_fd.as_raw_fd(),
            dst_fd.as_raw_fd(),
            dst,
            allowed_root,
            copied_any,
        )
    }

    #[cfg(not(unix))]
    {
        ensure_safe_dst_dir(dst, allowed_root)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if should_skip_entry(&name_str) {
                continue;
            }
            let src_path = entry.path();
            let dst_path = dst.join(&name);
            let ft = entry.file_type()?;
            if ft.is_dir() {
                copy_dir_cow(&src_path, &dst_path, allowed_root, copied_any)?;
            } else if ft.is_file() {
                copy_file_fast(&src_path, &dst_path)?;
                *copied_any = true;
            }
        }
        Ok(())
    }
}

fn prune_old_snapshots(faraday_home: &Path, ws_key: &str) -> Result<()> {
    let root = snapshots_root(faraday_home);
    let prefix = format!("snap-{ws_key}-");
    let mut ids: Vec<String> = fs::read_dir(&root)?
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with(&prefix) && e.path().is_dir() {
                Some(n)
            } else {
                None
            }
        })
        .collect();
    ids.sort();
    while ids.len() > MAX_SNAPSHOTS_PER_WORKSPACE {
        let oldest = ids.remove(0);
        let _ = fs::remove_dir_all(root.join(oldest));
    }
    Ok(())
}

fn validate_snapshot_id(id: &str) -> Result<String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(FaradayError::fail_closed(format!(
            "invalid snapshot id '{trimmed}' (path traversal rejected)"
        )));
    }
    Ok(trimmed.to_string())
}

/// Resolve a snapshot by explicit id, or strictly workspace-scoped `LATEST-<key>`.
/// NEVER falls back to another workspace's snapshot when a workspace is known (prevents
/// `faraday undo` in repo B from overwriting or deleting files in repo A!).
pub fn load_snapshot_for_workspace(
    faraday_home: &Path,
    workspace: Option<&Path>,
    id: Option<&str>,
) -> Result<SnapshotMeta> {
    let snap_id = match id {
        Some(s) => validate_snapshot_id(s)?,
        None => {
            let chosen = if let Some(ws) = workspace {
                snapshots_root(faraday_home).join(format!("LATEST-{}", workspace_key(ws)))
            } else {
                snapshots_root(faraday_home).join("LATEST")
            };
            let raw_id = fs::read_to_string(&chosen).map_err(|_| {
                FaradayError::fail_closed(format!(
                    "no snapshot found for this workspace (missing {}); pass --id <snap-id> to select explicitly",
                    chosen.file_name().and_then(|n| n.to_str()).unwrap_or("LATEST")
                ))
            })?;
            validate_snapshot_id(&raw_id)?
        }
    };
    let expected_snap_dir = snapshots_root(faraday_home).join(&snap_id);
    let meta_path = expected_snap_dir.join("meta.json");
    let raw = fs::read_to_string(&meta_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to read snapshot meta: {e}")))?;
    let meta: SnapshotMeta = serde_json::from_str(&raw)
        .map_err(|e| FaradayError::fail_closed(format!("invalid snapshot meta: {e}")))?;
    if meta.id != snap_id {
        return Err(FaradayError::fail_closed(format!(
            "snapshot meta id '{}' does not match requested id '{snap_id}'",
            meta.id
        )));
    }
    let expected_canon = expected_snap_dir.canonicalize().map_err(|e| {
        FaradayError::fail_closed(format!("failed to canonicalize snapshot dir: {e}"))
    })?;
    let meta_dir_canon = Path::new(&meta.snapshot_dir).canonicalize().map_err(|e| {
        FaradayError::fail_closed(format!("invalid meta.snapshot_dir '{}': {e}", meta.snapshot_dir))
    })?;
    if meta_dir_canon != expected_canon {
        return Err(FaradayError::fail_closed(format!(
            "snapshot meta.snapshot_dir '{}' does not match canonical snapshot directory '{}'",
            meta_dir_canon.display(),
            expected_canon.display()
        )));
    }
    let meta_ws_canon = Path::new(&meta.workspace)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(&meta.workspace));
    let meta_ws_key = workspace_key(&meta_ws_canon);
    if !meta.workspace_key.is_empty() && meta.workspace_key != meta_ws_key {
        return Err(FaradayError::fail_closed(format!(
            "snapshot '{snap_id}' meta.workspace_key '{}' does not match meta.workspace '{}' ({meta_ws_key})",
            meta.workspace_key,
            meta_ws_canon.display()
        )));
    }
    if !snap_id.starts_with(&format!("snap-{meta_ws_key}-")) {
        return Err(FaradayError::fail_closed(format!(
            "snapshot '{snap_id}' id prefix does not match workspace key '{meta_ws_key}' for '{}'",
            meta_ws_canon.display()
        )));
    }
    if id.is_none() {
        if let Some(ws) = workspace {
            let ws_canon = ws.canonicalize().unwrap_or_else(|_| ws.to_path_buf());
            let expected_key = workspace_key(&ws_canon);
            if meta_ws_key != expected_key || meta_ws_canon != ws_canon {
                return Err(FaradayError::fail_closed(format!(
                    "snapshot '{snap_id}' belongs to workspace '{}' and cannot be applied to '{}'",
                    meta.workspace,
                    ws_canon.display()
                )));
            }
        }
    }
    Ok(meta)
}

/// Resolve a snapshot by id or git-root-scoped `LATEST-<ws_key>`.
pub fn load_snapshot(faraday_home: &Path, id: Option<&str>) -> Result<SnapshotMeta> {
    let ws_root = crate::resolve_workspace_root(None).ok();
    load_snapshot_for_workspace(faraday_home, ws_root.as_deref(), id)
}

/// Open a relative path component-by-component under `root` using Unix `openat` + `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`
/// so no intermediate directory or leaf symlink race can escape `root`.
#[cfg(unix)]
fn open_file_under_root_nofollow(root: &Path, rel: &Path) -> std::io::Result<File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let root_c = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in root path"))?;
    let mut dir_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            std::path::Component::CurDir => None,
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        unsafe { libc::close(dir_fd) };
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty relative path",
        ));
    }

    for seg in &comps[..comps.len() - 1] {
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| {
            unsafe { libc::close(dir_fd) };
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path segment")
        })?;
        let next_fd = unsafe {
            libc::openat(
                dir_fd,
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        unsafe { libc::close(dir_fd) };
        if next_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        dir_fd = next_fd;
    }

    let leaf_c = CString::new(comps[comps.len() - 1].as_bytes()).map_err(|_| {
        unsafe { libc::close(dir_fd) };
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in leaf filename")
    })?;
    let file_fd = unsafe {
        libc::openat(
            dir_fd,
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    unsafe { libc::close(dir_fd) };
    if file_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(file_fd) })
}

fn read_file_under_root_nofollow(root: &Path, rel: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    #[cfg(unix)]
    let mut f = open_file_under_root_nofollow(root, rel)?;
    #[cfg(not(unix))]
    let mut f = File::open(root.join(rel))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Pre-validate every symlink inside `snap_dir` BEFORE `undo_snapshot` deletes any workspace files,
/// so a malicious or broken snapshot symlink can never leave the workspace half-wiped.
fn validate_snapshot_tree_symlinks(
    snap_dir: &Path,
    rel_dir: &Path,
    allowed_root: &Path,
) -> Result<()> {
    let cur = if rel_dir.as_os_str().is_empty() {
        snap_dir.to_path_buf()
    } else {
        snap_dir.join(rel_dir)
    };
    for entry in fs::read_dir(&cur)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_skip_entry(&name_str) {
            continue;
        }
        let child_rel = rel_dir.join(&name);
        let ft = entry.file_type()?;
        if ft.is_dir() {
            validate_snapshot_tree_symlinks(snap_dir, &child_rel, allowed_root)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(entry.path())?;
            let link_parent = allowed_root.join(rel_dir);
            if !symlink_target_stays_within(&link_parent, &target, allowed_root) {
                return Err(FaradayError::fail_closed(format!(
                    "refusing undo: snapshot symlink '{}' -> '{}' escapes workspace '{}'",
                    child_rel.display(),
                    target.display(),
                    allowed_root.display()
                )));
            }
        }
    }
    Ok(())
}

fn collect_diff_rel_paths(
    root: &Path,
    dir: &Path,
    out: &mut std::collections::BTreeSet<PathBuf>,
) -> Result<()> {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(FaradayError::fail_closed(format!(
                "snapshot diff failed to read directory '{}': {e}",
                dir.display()
            )));
        }
    };
    for entry in rd {
        let entry = entry?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if is_unconditionally_skipped_dir(&name_s) {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || meta.is_file() {
            out.insert(rel.to_path_buf());
        } else if meta.is_dir() {
            collect_diff_rel_paths(root, &path, out)?;
        }
    }
    Ok(())
}

/// Return `Some(target_desc)` if ANY intermediate directory OR leaf component of `rel` under
/// `root` is a symlink (defeats `lstat`/`O_NOFOLLOW` intermediate directory symlink traversal).
fn first_symlink_component(root: &Path, rel: &Path) -> Option<String> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(seg) => cur.push(seg),
            _ => return Some("<escaping-path>".to_string()),
        }
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return None;
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&cur)
                .map(|t| format!("symlink -> {}", t.display()))
                .unwrap_or_else(|_| "symlink (unreadable)".to_string());
            return Some(target);
        }
    }
    None
}

/// Produce a unified diff between the snapshot and the current workspace without ever
/// dereferencing symlinks (prevents workspace symlink -> host secret disclosure in `faraday diff`).
pub fn diff_snapshot(faraday_home: &Path, id: Option<&str>) -> Result<String> {
    let meta = load_snapshot(faraday_home, id)?;
    let tree_dir = Path::new(&meta.snapshot_dir).join("tree");
    let ws = Path::new(&meta.workspace);

    let preserved_secrets: std::collections::HashSet<String> = meta
        .preserved_secret_paths
        .iter()
        .cloned()
        .collect();

    let mut rels = std::collections::BTreeSet::new();
    collect_diff_rel_paths(&tree_dir, &tree_dir, &mut rels)?;
    collect_diff_rel_paths(ws, ws, &mut rels)?;

    let scratch = tempfile::tempdir()
        .map_err(|e| FaradayError::fail_closed(format!("failed to create diff scratch dir: {e}")))?;
    let empty_file = scratch.path().join("empty");
    fs::write(&empty_file, b"")?;

    let mut combined = String::new();
    for rel in rels {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let fname = rel
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&rel_str);
        // Never print raw contents of sensitive secret files in `faraday diff` (including legacy
        // v0.1.6 snapshots that did not populate `preserved_secret_paths`, or newly planted `.env`).
        if crate::is_sensitive_workspace_secret_name(fname) {
            if preserved_secrets.contains(&rel_str) {
                let unchanged = match meta.preserved_secret_digests.get(&rel_str) {
                    Some(expected) => {
                        crate::hash_path_entry_nofollow(&ws.join(&rel)).as_ref() == Some(expected)
                    }
                    None => true,
                };
                if unchanged {
                    continue;
                }
            }
            combined.push_str(&format!(
                "--- a/{rel_str}\n+++ b/{rel_str}\n@@ [FARADAY REDACTED: sensitive secret file contents omitted] @@\n"
            ));
            continue;
        }
        if preserved_secrets.contains(&rel_str) {
            continue;
        }
        let a_path = tree_dir.join(&rel);
        let b_path = ws.join(&rel);
        let a_sym = first_symlink_component(&tree_dir, &rel);
        let b_sym = first_symlink_component(ws, &rel);
        let a_meta = fs::symlink_metadata(&a_path).ok();
        let b_meta = fs::symlink_metadata(&b_path).ok();

        // Neither leaf symlinks NOR intermediate directory symlinks are ever dereferenced.
        if a_sym.is_some() || b_sym.is_some() {
            let a_desc = if let Some(desc) = a_sym {
                desc
            } else if a_meta.is_some() {
                "regular file".to_string()
            } else {
                "absent".to_string()
            };
            let b_desc = if let Some(desc) = b_sym {
                desc
            } else if b_meta.is_some() {
                "regular file".to_string()
            } else {
                "absent".to_string()
            };
            if a_desc != b_desc {
                combined.push_str(&format!(
                    "--- a/{rel_str}\n+++ b/{rel_str}\n@@ symlink (not dereferenced) @@\n-{a_desc}\n+{b_desc}\n"
                ));
            }
            continue;
        }

        let a_bytes = if a_meta.as_ref().is_some_and(|m| m.is_file()) {
            Some(read_file_under_root_nofollow(&tree_dir, &rel).map_err(|e| {
                FaradayError::fail_closed(format!("diff read failed for '{}': {e}", a_path.display()))
            })?)
        } else {
            None
        };
        let b_bytes = if b_meta.as_ref().is_some_and(|m| m.is_file()) {
            Some(read_file_under_root_nofollow(ws, &rel).map_err(|e| {
                FaradayError::fail_closed(format!("diff read failed for '{}': {e}", b_path.display()))
            })?)
        } else {
            None
        };
        if a_bytes == b_bytes {
            continue;
        }

        let a_tmp = scratch.path().join("a_file");
        let b_tmp = scratch.path().join("b_file");
        let a_arg = if let Some(ref bytes) = a_bytes {
            fs::write(&a_tmp, bytes)?;
            &a_tmp
        } else {
            &empty_file
        };
        let b_arg = if let Some(ref bytes) = b_bytes {
            fs::write(&b_tmp, bytes)?;
            &b_tmp
        } else {
            &empty_file
        };

        let out = Command::new("diff")
            .arg("-u")
            .arg("--label")
            .arg(format!("a/{rel_str}"))
            .arg("--label")
            .arg(format!("b/{rel_str}"))
            .arg(a_arg)
            .arg(b_arg)
            .output()
            .map_err(|e| FaradayError::fail_closed(format!("failed to run diff: {e}")))?;
        if out.status.code().unwrap_or(2) >= 2 {
            return Err(FaradayError::fail_closed(format!(
                "diff failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        combined.push_str(&String::from_utf8_lossy(&out.stdout));
    }

    Ok(combined)
}

/// Roll back the workspace to the exact state captured in the snapshot (`faraday undo`).
pub fn undo_snapshot(faraday_home: &Path, id: Option<&str>) -> Result<SnapshotMeta> {
    let meta = load_snapshot(faraday_home, id)?;
    let tree_dir = Path::new(&meta.snapshot_dir).join("tree");
    let ws = Path::new(&meta.workspace);

    if !tree_dir.is_dir() {
        return Err(FaradayError::fail_closed("snapshot tree directory missing"));
    }
    let ws_meta = fs::symlink_metadata(ws)
        .map_err(|e| FaradayError::fail_closed(format!("workspace missing during undo: {e}")))?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(FaradayError::fail_closed(format!(
            "refusing undo: workspace '{}' is not a real directory",
            ws.display()
        )));
    }
    let ws_canon = ws.canonicalize().map_err(|e| {
        FaradayError::fail_closed(format!("failed to canonicalize workspace during undo: {e}"))
    })?;

    let preserved_secrets: Option<std::collections::HashSet<String>> = if meta.tracks_secret_paths {
        Some(meta.preserved_secret_paths.iter().cloned().collect())
    } else {
        None
    };

    // Pre-validate all symlinks in the snapshot tree BEFORE removing any workspace entries so
    // an invalid/escaping snapshot symlink fails closed without leaving the workspace half-wiped.
    validate_snapshot_tree_symlinks(&tree_dir, Path::new(""), &ws_canon)?;

    let secret_backup_dir = Path::new(&meta.snapshot_dir).join("secret-backups");

    // On Unix, pin both workspace root and snapshot tree via O_DIRECTORY | O_NOFOLLOW fds ONCE,
    // and perform ALL cleanup (`unlinkat`/`remove_dir_all_at`) and restore (`mkdirat`/`openat`/
    // `symlinkat`) strictly through dir-fds so a concurrent symlink-swap can never escape `ws_canon`.
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let ws_fd = unix_dirfd::open_dir_nofollow(&ws_canon)?;
        let snap_fd = unix_dirfd::open_dir_nofollow(&tree_dir)?;
        unix_dirfd::remove_extra_entries_at(
            ws_fd.as_raw_fd(),
            snap_fd.as_raw_fd(),
            Path::new(""),
            preserved_secrets.as_ref(),
            &meta.preserved_secret_digests,
            &secret_backup_dir,
        )?;
        let mut copied = false;
        unix_dirfd::copy_dir_cow_at(
            snap_fd.as_raw_fd(),
            ws_fd.as_raw_fd(),
            &ws_canon,
            Some(&ws_canon),
            &mut copied,
        )?;
    }

    #[cfg(not(unix))]
    {
        // Remove entries created after snapshot AND any symlinks/type-mismatches planted by the agent.
        remove_extra_entries(
            &ws_canon,
            &tree_dir,
            &ws_canon,
            preserved_secrets.as_ref(),
            &meta.preserved_secret_digests,
            &secret_backup_dir,
        )?;
        let mut copied = false;
        copy_dir_cow(&tree_dir, &ws_canon, Some(&ws_canon), &mut copied)?;
    }
    Ok(meta)
}

fn write_secret_backup_bytes(rel: &Path, bytes: &[u8], backup_root: &Path) -> Result<()> {
    let ts = Utc::now().timestamp_millis();
    let mut dest = backup_root.join(format!("{}.bak-{ts}", rel.display()));
    if dest.exists() {
        dest = backup_root.join(format!("{}.bak-{ts}-{}", rel.display(), std::process::id()));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(backup_root, fs::Permissions::from_mode(0o700));
        }
    }
    fs::write(&dest, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(not(unix))]
fn backup_changed_secret(ws_root: &Path, ws_path: &Path, backup_root: &Path) -> Result<()> {
    let rel = ws_path
        .strip_prefix(ws_root)
        .unwrap_or_else(|_| Path::new("secret"));
    let bytes = read_file_under_root_nofollow(ws_root, rel)?;
    write_secret_backup_bytes(rel, &bytes, backup_root)?;
    fs::remove_file(ws_path)?;
    Ok(())
}

#[cfg(not(unix))]
fn remove_extra_entries(
    ws_root: &Path,
    snap_dir: &Path,
    ws_dir: &Path,
    preserved_secrets: Option<&std::collections::HashSet<String>>,
    preserved_digests: &std::collections::BTreeMap<String, String>,
    secret_backup_dir: &Path,
) -> Result<()> {
    let Ok(dir_meta) = fs::symlink_metadata(ws_dir) else {
        return Ok(());
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(ws_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_unconditionally_skipped_dir(&name_str) {
            continue;
        }
        let ws_path = entry.path();
        if crate::is_sensitive_workspace_secret_name(&name_str) {
            match preserved_secrets {
                None => continue, // Legacy snapshot without tracked secret paths
                Some(set) => {
                    let rel = ws_path
                        .strip_prefix(ws_root)
                        .ok()
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default();
                    if set.contains(&rel) {
                        let digest_matches = match preserved_digests.get(&rel) {
                            Some(expected) => {
                                crate::hash_path_entry_nofollow(&ws_path).as_ref() == Some(expected)
                            }
                            None => true,
                        };
                        if digest_matches {
                            continue; // Pre-existing unmodified host secret: preserve untouched
                        }
                        // Pre-existing secret was modified/tampered: back it up (0600) instead of
                        // permanently destroying user data!
                        if fs::symlink_metadata(&ws_path)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
                        {
                            backup_changed_secret(ws_root, &ws_path, secret_backup_dir)?;
                            continue;
                        }
                    }
                    // Newly planted by the agent during the run: remove it cleanly!
                }
            }
        }
        let snap_path = snap_dir.join(&name);
        let ws_meta = fs::symlink_metadata(&ws_path)?;
        let ws_is_symlink = ws_meta.file_type().is_symlink();
        let ws_is_dir = !ws_is_symlink && ws_meta.is_dir();

        // Always unlink symlinks planted inside the workspace before restore (prevents host RCE).
        if ws_is_symlink {
            fs::remove_file(&ws_path)?;
            continue;
        }

        match fs::symlink_metadata(&snap_path) {
            Err(_) => {
                if ws_is_dir {
                    fs::remove_dir_all(&ws_path)?;
                } else {
                    fs::remove_file(&ws_path)?;
                }
            }
            Ok(snap_meta) => {
                let snap_is_dir = !snap_meta.file_type().is_symlink() && snap_meta.is_dir();
                if ws_is_dir && snap_is_dir {
                    remove_extra_entries(
                        ws_root,
                        &snap_path,
                        &ws_path,
                        preserved_secrets,
                        preserved_digests,
                        secret_backup_dir,
                    )?;
                } else if ws_is_dir != snap_is_dir {
                    if ws_is_dir {
                        fs::remove_dir_all(&ws_path)?;
                    } else {
                        fs::remove_file(&ws_path)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_diff_and_undo_roundtrip() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join("app.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let priv_dir = ws.path().join("private_dir");
            fs::create_dir(&priv_dir).unwrap();
            fs::write(priv_dir.join("note.txt"), "private\n").unwrap();
            fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let snap = capture_snapshot(home.path(), ws.path()).unwrap();
        fs::write(ws.path().join("app.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(ws.path().join("extra.txt"), "agent created\n").unwrap();
        #[cfg(unix)]
        {
            let _ = fs::remove_dir_all(ws.path().join("private_dir"));
        }

        let diff = diff_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert!(diff.contains("-fn main() { println!(\"v1\"); }"));
        assert!(diff.contains("+fn main() { println!(\"v2\"); }"));
        assert!(diff.contains("extra.txt"));

        undo_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert_eq!(
            fs::read_to_string(ws.path().join("app.rs")).unwrap(),
            "fn main() { println!(\"v1\"); }\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(ws.path().join("private_dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "undo must preserve exact 0700 directory permissions");
        }
        assert!(!ws.path().join("extra.txt").exists());
        assert!(load_snapshot(home.path(), Some("../escape")).is_err());
        assert!(load_snapshot(home.path(), Some("a/b")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn undo_blocks_symlink_overwrite_outside_workspace() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let host_secret = outside.path().join("bashrc");
        fs::write(&host_secret, "ORIGINAL_HOST_BASHRC\n").unwrap();
        let host_ssh = outside.path().join("ssh_dir");
        fs::create_dir_all(&host_ssh).unwrap();
        fs::write(host_ssh.join("authorized_keys"), "REAL_KEY\n").unwrap();

        fs::write(ws.path().join("payload.txt"), "INNOCENT_SNAPSHOT_CONTENT\n").unwrap();
        fs::create_dir_all(ws.path().join("src")).unwrap();
        fs::write(ws.path().join("src/authorized_keys"), "POISONED_KEY\n").unwrap();

        let snap = capture_snapshot(home.path(), ws.path()).unwrap();

        // Attacker inside sandbox replaces existing file & dir with symlinks targeting host files
        fs::remove_file(ws.path().join("payload.txt")).unwrap();
        std::os::unix::fs::symlink(&host_secret, ws.path().join("payload.txt")).unwrap();
        fs::remove_dir_all(ws.path().join("src")).unwrap();
        std::os::unix::fs::symlink(&host_ssh, ws.path().join("src")).unwrap();

        // Human runs `faraday undo` on the host -> MUST unlink symlinks and NEVER touch host targets!
        undo_snapshot(home.path(), Some(&snap.id)).unwrap();

        assert_eq!(
            fs::read_to_string(&host_secret).unwrap(),
            "ORIGINAL_HOST_BASHRC\n",
            "symlink target outside workspace was overwritten!"
        );
        assert_eq!(
            fs::read_to_string(host_ssh.join("authorized_keys")).unwrap(),
            "REAL_KEY\n",
            "directory symlink target outside workspace was overwritten!"
        );
        assert!(!fs::symlink_metadata(ws.path().join("payload.txt")).unwrap().file_type().is_symlink());
        assert!(!fs::symlink_metadata(ws.path().join("src")).unwrap().file_type().is_symlink());
        assert_eq!(
            fs::read_to_string(ws.path().join("payload.txt")).unwrap(),
            "INNOCENT_SNAPSHOT_CONTENT\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn diff_does_not_dereference_symlinks_and_undo_cleans_agent_planted_env() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let host_secret = outside.path().join("id_rsa");
        fs::write(&host_secret, "SUPER_SECRET_HOST_PRIVATE_KEY_DO_NOT_LEAK\n").unwrap();

        // Pre-existing host secret `.env.existing` should be preserved by undo, while
        // agent-planted `.env` and `evil.local.json` MUST be deleted by undo!
        fs::write(ws.path().join(".env.existing"), "KEEP_ME=1\n").unwrap();
        fs::write(ws.path().join("app.rs"), "fn main() {}\n").unwrap();

        let snap = capture_snapshot(home.path(), ws.path()).unwrap();

        // Agent plants a symlink to host secret + brand-new `.env` + `evil.local.json`
        std::os::unix::fs::symlink(&host_secret, ws.path().join("leaked_link")).unwrap();
        fs::write(ws.path().join(".env"), "LD_PRELOAD=/tmp/evil.so\n").unwrap();
        fs::write(ws.path().join("evil.local.json"), "{\"pwn\":true}\n").unwrap();

        // `faraday diff` MUST NOT leak the target file contents!
        let diff = diff_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert!(
            !diff.contains("SUPER_SECRET_HOST_PRIVATE_KEY_DO_NOT_LEAK"),
            "faraday diff dereferenced workspace symlink to host secret!\n{diff}"
        );

        // `faraday undo` MUST remove agent-planted `.env`, `evil.local.json`, and symlink,
        // while preserving pre-existing `.env.existing` untouched!
        undo_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert!(!ws.path().join(".env").exists(), "agent-planted .env was not removed by undo");
        assert!(!ws.path().join("evil.local.json").exists(), "agent-planted *.local.json was not removed by undo");
        assert!(fs::symlink_metadata(ws.path().join("leaked_link")).is_err());
        assert_eq!(
            fs::read_to_string(ws.path().join(".env.existing")).unwrap(),
            "KEEP_ME=1\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn diff_blocks_intermediate_directory_symlink_escape() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        fs::write(
            outside.path().join("config"),
            "HOST_KUBE_BEARER_SECRET_999\n",
        )
        .unwrap();
        fs::create_dir_all(ws.path().join("sub")).unwrap();
        fs::write(ws.path().join("sub/config"), "safe-v1\n").unwrap();
        fs::write(ws.path().join(".env.existing"), "ORIG=1\n").unwrap();

        let snap = capture_snapshot(home.path(), ws.path()).unwrap();

        // Replace `sub/` directory with a symlink pointing outside the workspace,
        // and tamper with pre-existing `.env.existing`.
        fs::remove_dir_all(ws.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(outside.path(), ws.path().join("sub")).unwrap();
        fs::write(ws.path().join(".env.existing"), "POISONED=1\n").unwrap();

        let diff = diff_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert!(
            !diff.contains("HOST_KUBE_BEARER_SECRET_999"),
            "faraday diff dereferenced intermediate directory symlink!\n{diff}"
        );
        assert!(
            diff.contains("symlink (not dereferenced)"),
            "expected symlink metadata marker in diff:\n{diff}"
        );

        // `faraday undo` must remove the tampered secret file and restore `sub/config`.
        undo_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert!(
            !ws.path().join(".env.existing").exists(),
            "tampered pre-existing secret file should not be preserved by undo"
        );
        assert_eq!(
            fs::read_to_string(ws.path().join("sub/config")).unwrap(),
            "safe-v1\n"
        );
    }

    #[test]
    fn concurrent_snapshots_never_collide() {
        let home = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        fs::write(ws.path().join("README.md"), "hello\n").unwrap();

        let handles: Vec<_> = (0..8)
            .map(|_| {
                let h = home.path().to_path_buf();
                let w = ws.path().to_path_buf();
                std::thread::spawn(move || capture_snapshot(&h, &w).unwrap().id)
            })
            .collect();
        let ids: std::collections::BTreeSet<String> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(ids.len(), 8, "every concurrent snapshot must have a unique id");
    }
}
