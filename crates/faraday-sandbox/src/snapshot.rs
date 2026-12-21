use chrono::Utc;
use faraday_core::{FaradayError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_at: String,
    pub workspace: String,
    pub snapshot_dir: String,
    pub mode: String,
}

fn snapshots_root(faraday_home: &Path) -> PathBuf {
    faraday_home.join("snapshots")
}

/// Capture a lightweight copy-on-write snapshot before running an agent.
/// Uses `cp -a --reflink=auto` (instant CoW clones on XFS/Btrfs/APFS) while skipping
/// heavy build artifacts like `target/` and `node_modules/`.
pub fn capture_snapshot(faraday_home: &Path, workspace: &Path) -> Result<SnapshotMeta> {
    let id = format!("snap-{}", Utc::now().format("%Y%m%dT%H%M%S%3fZ"));
    let snap_dir = snapshots_root(faraday_home).join(&id);
    let tree_dir = snap_dir.join("tree");
    fs::create_dir_all(&tree_dir)
        .map_err(|e| FaradayError::fail_closed(format!("failed to create snapshot dir: {e}")))?;

    let mut copied_any = false;
    copy_dir_cow(workspace, &tree_dir, &mut copied_any)?;

    let meta = SnapshotMeta {
        id: id.clone(),
        created_at: Utc::now().to_rfc3339(),
        workspace: workspace.display().to_string(),
        snapshot_dir: snap_dir.display().to_string(),
        mode: if cfg!(target_os = "macos") {
            "apfs-reflink".to_string()
        } else {
            "cow-reflink-auto".to_string()
        },
    };
    let meta_json = serde_json::to_string_pretty(&meta)
        .map_err(|e| FaradayError::fail_closed(format!("snapshot metadata error: {e}")))?;
    fs::write(snap_dir.join("meta.json"), meta_json)
        .map_err(|e| FaradayError::fail_closed(format!("failed to write snapshot meta: {e}")))?;
    fs::write(snapshots_root(faraday_home).join("LATEST"), format!("{id}\n"))
        .map_err(|e| FaradayError::fail_closed(format!("failed to update LATEST snapshot: {e}")))?;

    Ok(meta)
}

fn should_skip_entry(name: &str) -> bool {
    matches!(name, "target" | "node_modules" | ".faraday-tmp")
}

fn copy_dir_cow(src: &Path, dst: &Path, copied_any: &mut bool) -> Result<()> {
    fs::create_dir_all(dst)?;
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
            copy_dir_cow(&src_path, &dst_path, copied_any)?;
        } else if ft.is_file() {
            // Try instant CoW reflink via `cp --reflink=auto` on Unix, fallback to std::fs::copy
            #[cfg(unix)]
            {
                let status = Command::new("cp")
                    .arg("--reflink=auto")
                    .arg("-p")
                    .arg(&src_path)
                    .arg(&dst_path)
                    .status();
                if !matches!(status, Ok(s) if s.success()) {
                    fs::copy(&src_path, &dst_path)?;
                }
            }
            #[cfg(not(unix))]
            {
                fs::copy(&src_path, &dst_path)?;
            }
            *copied_any = true;
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                let _ = std::os::unix::fs::symlink(target, &dst_path);
                *copied_any = true;
            }
        }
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

/// Resolve a snapshot by id or `LATEST`.
pub fn load_snapshot(faraday_home: &Path, id: Option<&str>) -> Result<SnapshotMeta> {
    let snap_id = match id {
        Some(s) => validate_snapshot_id(s)?,
        None => {
            let latest = snapshots_root(faraday_home).join("LATEST");
            let raw_id = fs::read_to_string(&latest)
                .map_err(|_| FaradayError::fail_closed("no snapshot found (missing LATEST)"))?;
            validate_snapshot_id(&raw_id)?
        }
    };
    let meta_path = snapshots_root(faraday_home).join(&snap_id).join("meta.json");
    let raw = fs::read_to_string(&meta_path)
        .map_err(|e| FaradayError::fail_closed(format!("failed to read snapshot meta: {e}")))?;
    serde_json::from_str(&raw)
        .map_err(|e| FaradayError::fail_closed(format!("invalid snapshot meta: {e}")))
}

/// Produce a unified diff between the snapshot and the current workspace.
pub fn diff_snapshot(faraday_home: &Path, id: Option<&str>) -> Result<String> {
    let meta = load_snapshot(faraday_home, id)?;
    let tree_dir = Path::new(&meta.snapshot_dir).join("tree");
    let ws = Path::new(&meta.workspace);

    let out = Command::new("diff")
        .arg("-ruN")
        .arg("--exclude=target")
        .arg("--exclude=node_modules")
        .arg("--exclude=.git")
        .arg(&tree_dir)
        .arg(ws)
        .output()
        .map_err(|e| FaradayError::fail_closed(format!("failed to run diff: {e}")))?;
    // diff exits 0 (identical) or 1 (differences found); >=2 is an error.
    if out.status.code().unwrap_or(2) >= 2 {
        return Err(FaradayError::fail_closed(format!(
            "diff failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Roll back the workspace to the exact state captured in the snapshot (`faraday undo`).
pub fn undo_snapshot(faraday_home: &Path, id: Option<&str>) -> Result<SnapshotMeta> {
    let meta = load_snapshot(faraday_home, id)?;
    let tree_dir = Path::new(&meta.snapshot_dir).join("tree");
    let ws = Path::new(&meta.workspace);

    if !tree_dir.is_dir() {
        return Err(FaradayError::fail_closed("snapshot tree directory missing"));
    }

    // Remove entries created after snapshot (excluding skipped heavy dirs).
    remove_extra_entries(&tree_dir, ws)?;
    let mut copied = false;
    copy_dir_cow(&tree_dir, ws, &mut copied)?;
    Ok(meta)
}

fn remove_extra_entries(snap_dir: &Path, ws_dir: &Path) -> Result<()> {
    if !ws_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(ws_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_skip_entry(&name_str) {
            continue;
        }
        let ws_path = entry.path();
        let snap_path = snap_dir.join(&name);
        if !snap_path.exists() {
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(&ws_path)?;
            } else {
                fs::remove_file(&ws_path)?;
            }
        } else if entry.file_type()?.is_dir() && snap_path.is_dir() {
            remove_extra_entries(&snap_path, &ws_path)?;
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

        let snap = capture_snapshot(home.path(), ws.path()).unwrap();
        fs::write(ws.path().join("app.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::write(ws.path().join("extra.txt"), "agent created\n").unwrap();

        let diff = diff_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert!(diff.contains("-fn main() { println!(\"v1\"); }"));
        assert!(diff.contains("+fn main() { println!(\"v2\"); }"));
        assert!(diff.contains("extra.txt"));

        undo_snapshot(home.path(), Some(&snap.id)).unwrap();
        assert_eq!(
            fs::read_to_string(ws.path().join("app.rs")).unwrap(),
            "fn main() { println!(\"v1\"); }\n"
        );
        assert!(!ws.path().join("extra.txt").exists());
        assert!(load_snapshot(home.path(), Some("../escape")).is_err());
        assert!(load_snapshot(home.path(), Some("a/b")).is_err());
    }
}
