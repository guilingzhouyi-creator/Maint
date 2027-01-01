use crate::error::{MaintError, Result};
use serde::de::DeserializeOwned;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

/// Strip optional UTF-8 BOM (`U+FEFF`) cleanly from text loaded across Windows tools/PowerShell.
#[inline]
#[must_use]
pub fn strip_utf8_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

/// Strip optional 3-byte UTF-8 BOM prefix (`0xEF 0xBB 0xBF`) from raw byte slices.
#[inline]
#[must_use]
pub fn strip_utf8_bom_bytes(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw)
}

/// Read UTF-8 file text while stripping an optional leading BOM without cloning on the common no-BOM path.
pub fn read_utf8_no_bom(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if raw.starts_with('\u{FEFF}') {
        Ok(raw['\u{FEFF}'.len_utf8()..].to_owned())
    } else {
        Ok(raw)
    }
}

/// Read and deserialize a JSON file while stripping an optional leading UTF-8 BOM.
pub fn read_json_no_bom<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = std::fs::read(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(crate::json_val::from_json_bytes(&raw)?)
}

fn is_valid_git_marker(repo_dir: &Path) -> bool {
    let git_path = repo_dir.join(".git");
    if git_path.is_dir() {
        return true;
    }
    let Ok(raw) = std::fs::read_to_string(&git_path) else {
        return false;
    };
    let Some(target) = raw
        .lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("gitdir:"))
    else {
        return false;
    };
    let t = target.trim();
    if t.is_empty() {
        return false;
    }
    let resolved = if Path::new(t).is_absolute() {
        PathBuf::from(t)
    } else {
        repo_dir.join(t)
    };
    resolved.is_dir()
}

fn is_workspace_layout(dir: &Path) -> bool {
    dir.join(crate::config::catalog::FILE_CARGO_TOML).is_file() && dir.join("crates").is_dir()
}

/// Strictly locate a Git repository root (supports normal `.git/` directories and linked worktree
/// `.git` files with `gitdir:` pointers) among ancestors of `hint` without falling back to `cwd`.
#[must_use]
pub fn find_git_repo_root_in_ancestors(hint: &Path) -> Option<PathBuf> {
    let abs_hint = std::path::absolute(hint).unwrap_or_else(|_| hint.to_path_buf());
    abs_hint
        .ancestors()
        .find(|p| is_workspace_layout(p) && is_valid_git_marker(p))
        .map(Path::to_path_buf)
}

/// Locate the workspace repository root (`Cargo.toml` + `crates/`), preferring ancestors of `hint`
/// (and valid `.git` dir/`gitdir:` worktree markers) before falling back to `current_dir`.
#[must_use]
pub fn find_repo_root_near(hint: &Path) -> Option<PathBuf> {
    let abs_hint = std::path::absolute(hint).unwrap_or_else(|_| hint.to_path_buf());
    if let Some(found) = abs_hint
        .ancestors()
        .find(|p| is_workspace_layout(p) && is_valid_git_marker(p))
    {
        return Some(found.to_path_buf());
    }
    if let Some(found) = abs_hint.ancestors().find(|p| is_workspace_layout(p)) {
        return Some(found.to_path_buf());
    }
    if let Ok(cwd) = std::env::current_dir()
        && is_workspace_layout(&cwd)
    {
        return Some(cwd);
    }
    None
}

/// Self-cleaning staging directory using deterministic unique op-ID suffix.
pub struct TempStageDir {
    path: PathBuf,
}

impl TempStageDir {
    pub fn create(prefix: &str) -> Result<Self> {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", crate::logging::new_op_id("tmp")));
        std::fs::create_dir_all(&p).map_err(|source| MaintError::IoPath {
            path: p.clone(),
            source,
        })?;
        Ok(Self { path: p })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStageDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomic binary file write via same-directory unique staging file (`pid + seq`) + flush + `sync_data` + rename.
pub fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_slices_impl(path, &[bytes], true)
}

/// Atomic vectored binary file write from multiple slices without allocating an intermediate copy buffer.
pub fn write_atomic_slices(path: &Path, slices: &[&[u8]]) -> Result<()> {
    write_atomic_slices_impl(path, slices, true)
}

/// Atomic binary file write via temp-file + flush + rename without `sync_data` (`fsync`).
pub fn write_atomic_bytes_no_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_slices_impl(path, &[bytes], false)
}

/// Atomic vectored binary file write via temp-file + flush + rename without `sync_data` (`fsync`).
pub fn write_atomic_slices_no_sync(path: &Path, slices: &[&[u8]]) -> Result<()> {
    write_atomic_slices_impl(path, slices, false)
}

fn write_atomic_slices_impl(path: &Path, slices: &[&[u8]], durable_sync: bool) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let pid = std::process::id();
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "maint".to_owned());
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        for slice in slices {
            if !slice.is_empty() {
                f.write_all(slice)?;
            }
        }
        f.flush()?;
        if durable_sync {
            f.sync_data()?;
        }
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: tmp_path,
            source,
        });
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: path.to_path_buf(),
            source: err,
        });
    }
    Ok(())
}

/// Atomic UTF-8 (no BOM, LF) durable file write via [`write_atomic_bytes`].
pub fn write_atomic_utf8(path: &Path, content: &str) -> Result<()> {
    write_atomic_bytes(path, content.as_bytes())
}

/// Atomic UTF-8 (no BOM, LF) file write for derived/regenerable views without `fsync`.
pub fn write_atomic_utf8_no_sync(path: &Path, content: &str) -> Result<()> {
    write_atomic_bytes_no_sync(path, content.as_bytes())
}

/// Atomic pretty-printed JSON write (trailing LF) without `serde_json::PrettyFormatter` monomorphization bloat.
pub fn write_json_atomic<T: serde::Serialize + ?Sized>(path: &Path, val: &T) -> Result<()> {
    let compact = serde_json::to_string(val)?;
    write_pretty_json_str_atomic(path, &compact, true)
}

/// Atomic pretty-printed JSON write (trailing LF) without `fsync`, for regenerable runtime snapshots.
pub fn write_json_atomic_no_sync<T: serde::Serialize + ?Sized>(path: &Path, val: &T) -> Result<()> {
    let compact = serde_json::to_string(val)?;
    write_pretty_json_str_atomic(path, &compact, false)
}

#[inline(never)]
fn write_pretty_json_str_atomic(path: &Path, compact: &str, durable_sync: bool) -> Result<()> {
    let mut pretty = crate::json_val::pretty_indent_json(compact);
    if !pretty.ends_with('\n') {
        pretty.push('\n');
    }
    if durable_sync {
        write_atomic_bytes(path, pretty.as_bytes())
    } else {
        write_atomic_bytes_no_sync(path, pretty.as_bytes())
    }
}

/// Shared name and age policy for portable and descriptor-relative sweeps.
pub struct StageSweep {
    cutoff: Option<SystemTime>,
}

pub enum StageAge {
    Retired,
    ModifiedBy(SystemTime),
}

impl StageAge {
    pub fn permits(self, modified: Option<SystemTime>) -> bool {
        match self {
            Self::Retired => true,
            Self::ModifiedBy(limit) => modified.is_some_and(|time| time <= limit),
        }
    }
}

impl StageSweep {
    pub fn select(&self, name: &[u8]) -> Option<StageAge> {
        let suffix = name.last_chunk::<9>()?;
        if suffix.eq_ignore_ascii_case(b".old-sync") {
            Some(StageAge::Retired)
        } else if suffix.eq_ignore_ascii_case(b".tmp-sync") {
            self.cutoff.map(StageAge::ModifiedBy)
        } else {
            None
        }
    }
}

/// Best-effort cleanup of stale sync staging artifacts in `dir`.
#[must_use]
pub fn sweep_stale_sync_artifacts_in(dir: &Path, max_age: Duration) -> usize {
    let fs = crate::pal::platform_ports().fs_volume;
    let policy = StageSweep {
        cutoff: SystemTime::now().checked_sub(max_age),
    };
    if let Some(count) = fs.sweep_staging(dir, &policy) {
        return count;
    }
    // An installer may move the staging directory. Never sweep through a link.
    if dir
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .any(|p| {
            std::fs::symlink_metadata(p)
                .map_or(true, |m| !m.is_dir() || fs.path_metadata_is_link(p, &m))
        })
    {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in rd.flatten() {
        let Some(cutoff) = policy.select(entry.file_name().as_encoded_bytes()) else {
            continue;
        };
        let path = entry.path();
        // One fresh no-follow sample supplies type, link attributes and age.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file()
            && !fs.path_metadata_is_link(&path, &meta)
            && cutoff.permits(meta.modified().ok())
            && std::fs::remove_file(path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Best-effort cleanup of stale `*.old-sync` and `*.tmp-sync` in `<exe_dir>` and `<main_dir>/.deploy-backup/purgatory`.
#[must_use]
pub fn sweep_stale_sync_artifacts() -> usize {
    let Ok(exe) = std::env::current_exe() else {
        return 0;
    };
    let Some(dir) = exe.parent() else {
        return 0;
    };
    let mut removed = sweep_stale_sync_artifacts_in(dir, Duration::from_secs(60));
    if let Some(home) = dir.parent() {
        removed += sweep_deploy_backup_purgatory(home);
    }
    removed
}

/// Best-effort cleanup of unlocked `*.old-sync` and stale `*.tmp-sync` files inside `<main_dir>/.deploy-backup/purgatory`.
#[must_use]
pub fn sweep_deploy_backup_purgatory(main_dir: &Path) -> usize {
    let purgatory = main_dir.join(crate::config::catalog::REL_PURGATORY_BACKUP);
    if !purgatory.is_dir() {
        return 0;
    }
    sweep_stale_sync_artifacts_in(&purgatory, Duration::from_secs(60))
}
