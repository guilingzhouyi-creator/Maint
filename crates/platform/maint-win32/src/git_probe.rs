//! Single-pass `NtQueryDirectoryFileEx` `.git` repository health probe (`Zero-Subprocess` hot path).

use crate::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, walk_kernel_tree_with,
};
use crate::memory_pdh::{find_matching_process_pids_ci, query_process_command_line};
use crate::os_env::metadata_is_reparse_or_symlink;
use maint_core::FastHashSet;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
const FILETIME_TICKS_PER_HOUR: f64 = 36_000_000_000.0;
const MAX_GITDIR_READ_BYTES: u64 = 4096;

#[must_use]
pub fn current_windows_filetime() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| {
            (d.as_secs().saturating_add(WINDOWS_TO_UNIX_EPOCH_SECS)).saturating_mul(10_000_000)
                + u64::from(d.subsec_nanos() / 100)
        })
        .unwrap_or(0)
}

#[inline]
#[must_use]
pub fn filetime_age_hours(now_ft: u64, write_ft: u64) -> f64 {
    if write_ft == 0 || now_ft <= write_ft {
        return 0.0;
    }
    ((now_ft - write_ft) as f64) / FILETIME_TICKS_PER_HOUR
}

#[derive(Debug, Clone, Default)]
pub struct GitTempFileEntry {
    pub path: PathBuf,
    pub bytes: u64,
    pub age_hours: f64,
}

#[derive(Debug, Clone, Default)]
pub struct GitWorktreeEntry {
    pub name: String,
    pub admin_dir: PathBuf,
    pub gitdir_target: Option<PathBuf>,
    pub worktree_root: Option<PathBuf>,
    pub target_alive: bool,
    pub locked: bool,
    pub unsafe_target: bool,
    pub latest_write_ft: u64,
    pub head_oid: Option<String>,
    pub is_detached: bool,
}

/// Merge/cleanliness status of a linked Git worktree verified with bounded `git` calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeMergeState {
    CleanMerged { base_ref: String },
    CleanUnmerged,
    Dirty,
    Unknown,
}

#[inline]
fn is_valid_hex_oid(s: &str) -> bool {
    maint_core::is_ascii_hex_with_len(s, 40) || maint_core::is_ascii_hex_with_len(s, 64)
}

/// Convert a path's `modified()` timestamp to Windows FILETIME (100ns ticks since 1601-01-01).
#[must_use]
pub fn path_last_write_ft(path: &Path) -> u64 {
    fs::symlink_metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| {
            d.as_secs()
                .saturating_add(WINDOWS_TO_UNIX_EPOCH_SECS)
                .saturating_mul(10_000_000)
                + u64::from(d.subsec_nanos() / 100)
        })
        .unwrap_or(0)
}

/// Resolve a Git ref name (e.g. `refs/remotes/origin/main`) to its hex OID without spawning `git`.
#[must_use]
pub fn read_repo_ref_oid(git_dir: &Path, ref_name: &str) -> Option<String> {
    read_ref_inner(git_dir, ref_name, 0)
}
fn read_ref_inner(git_dir: &Path, ref_name: &str, depth: u8) -> Option<String> {
    let trimmed = ref_name.trim();
    if depth >= 5
        || !trimmed.starts_with("refs/")
        || !maint_core::config::policy::git_probe::valid_branch(trimmed)
    {
        return None;
    }
    let rel = trimmed.replace('/', "\\");
    let loose_path = git_dir.join(rel);
    if loose_path.is_file()
        && let Ok(f) = fs::File::open(&loose_path)
    {
        let mut buf = String::new();
        if f.take(256).read_to_string(&mut buf).is_ok() {
            let line = buf.lines().next().unwrap_or("").trim();
            if is_valid_hex_oid(line) {
                return Some(line.to_ascii_lowercase());
            }
            if let Some(target) = line.strip_prefix("ref:").map(str::trim)
                && target != trimmed
            {
                return read_ref_inner(git_dir, target, depth + 1);
            }
        }
    }
    let packed = git_dir.join("packed-refs");
    if packed.is_file()
        && let Ok(raw) = fs::read_to_string(&packed)
    {
        for line in raw.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with('^') {
                continue;
            }
            if let Some((oid, rname)) = l.split_once(' ')
                && rname.trim() == trimmed
                && is_valid_hex_oid(oid.trim())
            {
                return Some(oid.trim().to_ascii_lowercase());
            }
        }
    }
    None
}

fn read_worktree_head(git_dir: &Path, admin_dir: &Path) -> (Option<String>, bool) {
    let head_path = admin_dir.join("HEAD");
    let Ok(f) = fs::File::open(&head_path) else {
        return (None, false);
    };
    let mut buf = String::new();
    if f.take(256).read_to_string(&mut buf).is_err() {
        return (None, false);
    }
    let line = buf.lines().next().unwrap_or("").trim();
    if is_valid_hex_oid(line) {
        return (Some(line.to_ascii_lowercase()), true);
    }
    if let Some(ref_name) = line.strip_prefix("ref:").map(str::trim) {
        return (read_repo_ref_oid(git_dir, ref_name), false);
    }
    (None, false)
}

#[derive(Debug, Clone, Default)]
pub struct GitDirKernelStats {
    pub repo_root: PathBuf,
    pub git_dir: PathBuf,
    pub total_physical_bytes: u64,
    pub total_logical_bytes: u64,
    pub loose_objects: u64,
    pub loose_bytes: u64,
    pub pack_files: u64,
    pub pack_bytes: u64,
    pub tmp_pack_entries: Vec<GitTempFileEntry>,
    pub tmp_pack_bytes: u64,
    pub lfs_tmp_entries: Vec<GitTempFileEntry>,
    pub lfs_tmp_bytes: u64,
    pub lfs_objects_count: u64,
    pub lfs_objects_bytes: u64,
    pub gc_log_bytes: u64,
    pub lock_reason: Option<String>,
    pub latest_write_ft: u64,
    pub worktrees: Vec<GitWorktreeEntry>,
}

#[inline]
fn effective_file_bytes(entry: &KernelEntryRef<'_>) -> u64 {
    if entry.physical_bytes > 0 {
        entry.physical_bytes
    } else {
        entry.logical_eof
    }
}

#[inline]
fn is_two_hex_dir(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

#[inline]
fn is_git_lock_indicator(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("index.lock") {
        Some("index.lock")
    } else if name.len() >= 5 && name.as_bytes()[name.len() - 5..].eq_ignore_ascii_case(b".lock") {
        Some("git_lock_file")
    } else if name.eq_ignore_ascii_case("MERGE_HEAD") {
        Some("MERGE_HEAD")
    } else if name.eq_ignore_ascii_case("REBASE_HEAD") {
        Some("REBASE_HEAD")
    } else if name.eq_ignore_ascii_case("CHERRY_PICK_HEAD") {
        Some("CHERRY_PICK_HEAD")
    } else if name.eq_ignore_ascii_case("REVERT_HEAD") {
        Some("REVERT_HEAD")
    } else if name.eq_ignore_ascii_case("BISECT_LOG") {
        Some("BISECT_LOG")
    } else {
        None
    }
}

#[derive(Default)]
struct GitDirLocal {
    total_physical_bytes: u64,
    total_logical_bytes: u64,
    loose_objects: u64,
    loose_bytes: u64,
    pack_files: u64,
    pack_bytes: u64,
    tmp_pack_entries: Vec<GitTempFileEntry>,
    tmp_pack_bytes: u64,
    lfs_tmp_entries: Vec<GitTempFileEntry>,
    lfs_tmp_bytes: u64,
    lfs_objects_count: u64,
    lfs_objects_bytes: u64,
    gc_log_bytes: u64,
    lock_reason: Option<String>,
    latest_write_ft: u64,
    worktree_dirs: Vec<String>,
    seen_file_ids: FastHashSet<(u32, u128)>,
}

struct GitDirSink<'a> {
    git_dir: &'a Path,
    now_ft: u64,
    out: Mutex<GitDirStatsMerge>,
}

#[derive(Default)]
struct GitDirStatsMerge {
    total_physical_bytes: u64,
    total_logical_bytes: u64,
    loose_objects: u64,
    loose_bytes: u64,
    pack_files: u64,
    pack_bytes: u64,
    tmp_pack_entries: Vec<GitTempFileEntry>,
    tmp_pack_bytes: u64,
    lfs_tmp_entries: Vec<GitTempFileEntry>,
    lfs_tmp_bytes: u64,
    lfs_objects_count: u64,
    lfs_objects_bytes: u64,
    gc_log_bytes: u64,
    lock_reason: Option<String>,
    latest_write_ft: u64,
    worktree_dirs: Vec<String>,
}

impl DirVisitSink for GitDirSink<'_> {
    type Local = GitDirLocal;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        if metadata_reparse_entry(entry) {
            return false;
        }
        let Ok(rel) = entry.parent_dir.strip_prefix(self.git_dir) else {
            return false;
        };
        let name_os = OsString::from_wide(entry.name_u16);
        let name = name_os.to_string_lossy();
        let mut comps = rel.components();
        match (comps.next(), comps.next(), comps.next(), comps.next()) {
            (None, None, None, None) => {
                // Depth 1 under `.git`: only enter objects / lfs / worktrees / rebase-merge / rebase-apply
                if name.eq_ignore_ascii_case("rebase-merge")
                    || name.eq_ignore_ascii_case("rebase-apply")
                {
                    if local.lock_reason.is_none() {
                        local.lock_reason = Some(name.into_owned());
                    }
                    return false;
                }
                name.eq_ignore_ascii_case("objects")
                    || name.eq_ignore_ascii_case("lfs")
                    || name.eq_ignore_ascii_case("worktrees")
            }
            (Some(Component::Normal(c1)), None, None, None) => {
                let c1s = c1.to_string_lossy();
                if c1s.eq_ignore_ascii_case("objects") {
                    name.eq_ignore_ascii_case("pack") || is_two_hex_dir(&name)
                } else if c1s.eq_ignore_ascii_case("lfs") {
                    name.eq_ignore_ascii_case("tmp") || name.eq_ignore_ascii_case("objects")
                } else if c1s.eq_ignore_ascii_case("worktrees") {
                    if !name.is_empty() && !local.worktree_dirs.iter().any(|w| w == name.as_ref()) {
                        local.worktree_dirs.push(name.into_owned());
                    }
                    false
                } else {
                    false
                }
            }
            (Some(Component::Normal(c1)), Some(Component::Normal(c2)), None, None) => {
                c1.to_string_lossy().eq_ignore_ascii_case("lfs")
                    && (c2.to_string_lossy().eq_ignore_ascii_case("objects")
                        || c2.to_string_lossy().eq_ignore_ascii_case("tmp"))
            }
            (
                Some(Component::Normal(c1)),
                Some(Component::Normal(c2)),
                Some(Component::Normal(_)),
                None,
            ) => {
                c1.to_string_lossy().eq_ignore_ascii_case("lfs")
                    && c2.to_string_lossy().eq_ignore_ascii_case("objects")
            }
            _ => false,
        }
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if entry.file_id_128 != 0
            && !local
                .seen_file_ids
                .insert((entry.volume_serial, entry.file_id_128))
        {
            return;
        }
        let Ok(rel) = entry.parent_dir.strip_prefix(self.git_dir) else {
            return;
        };
        let name_os = OsString::from_wide(entry.name_u16);
        let name = name_os.to_string_lossy();
        let phys = effective_file_bytes(entry);
        local.total_physical_bytes = local.total_physical_bytes.saturating_add(phys);
        local.total_logical_bytes = local.total_logical_bytes.saturating_add(entry.logical_eof);
        if entry.last_write_ft > local.latest_write_ft {
            local.latest_write_ft = entry.last_write_ft;
        }

        let mut comps = rel.components();
        match (comps.next(), comps.next()) {
            (None, None) => {
                if let Some(reason) = is_git_lock_indicator(&name) {
                    local.lock_reason = Some(reason.to_owned());
                } else if name.eq_ignore_ascii_case("gc.log") {
                    local.gc_log_bytes = local.gc_log_bytes.saturating_add(phys);
                }
            }
            (Some(Component::Normal(c1)), Some(Component::Normal(c2)))
                if c1.to_string_lossy().eq_ignore_ascii_case("objects") =>
            {
                let c2s = c2.to_string_lossy();
                if c2s.eq_ignore_ascii_case("pack") {
                    if name.starts_with("tmp_") {
                        local.tmp_pack_bytes = local.tmp_pack_bytes.saturating_add(phys);
                        local.tmp_pack_entries.push(GitTempFileEntry {
                            path: entry.parent_dir.join(&name_os),
                            bytes: phys,
                            age_hours: filetime_age_hours(self.now_ft, entry.last_write_ft),
                        });
                    } else {
                        if name.len() >= 5
                            && name.as_bytes()[name.len() - 5..].eq_ignore_ascii_case(b".pack")
                        {
                            local.pack_files = local.pack_files.saturating_add(1);
                        }
                        local.pack_bytes = local.pack_bytes.saturating_add(phys);
                    }
                } else if is_two_hex_dir(&c2s) {
                    local.loose_objects = local.loose_objects.saturating_add(1);
                    local.loose_bytes = local.loose_bytes.saturating_add(phys);
                }
            }
            (Some(Component::Normal(c1)), Some(Component::Normal(c2)))
                if c1.to_string_lossy().eq_ignore_ascii_case("lfs") =>
            {
                let c2s = c2.to_string_lossy();
                if c2s.eq_ignore_ascii_case("tmp") {
                    local.lfs_tmp_bytes = local.lfs_tmp_bytes.saturating_add(phys);
                    local.lfs_tmp_entries.push(GitTempFileEntry {
                        path: entry.parent_dir.join(&name_os),
                        bytes: phys,
                        age_hours: filetime_age_hours(self.now_ft, entry.last_write_ft),
                    });
                } else if c2s.eq_ignore_ascii_case("objects") {
                    local.lfs_objects_count = local.lfs_objects_count.saturating_add(1);
                    local.lfs_objects_bytes = local.lfs_objects_bytes.saturating_add(phys);
                }
            }
            _ => {}
        }
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        if let Ok(mut g) = self.out.lock() {
            for l in locals {
                g.total_physical_bytes = g
                    .total_physical_bytes
                    .saturating_add(l.total_physical_bytes);
                g.total_logical_bytes = g.total_logical_bytes.saturating_add(l.total_logical_bytes);
                g.loose_objects = g.loose_objects.saturating_add(l.loose_objects);
                g.loose_bytes = g.loose_bytes.saturating_add(l.loose_bytes);
                g.pack_files = g.pack_files.saturating_add(l.pack_files);
                g.pack_bytes = g.pack_bytes.saturating_add(l.pack_bytes);
                g.tmp_pack_bytes = g.tmp_pack_bytes.saturating_add(l.tmp_pack_bytes);
                g.tmp_pack_entries.extend(l.tmp_pack_entries);
                g.lfs_tmp_bytes = g.lfs_tmp_bytes.saturating_add(l.lfs_tmp_bytes);
                g.lfs_tmp_entries.extend(l.lfs_tmp_entries);
                g.lfs_objects_count = g.lfs_objects_count.saturating_add(l.lfs_objects_count);
                g.lfs_objects_bytes = g.lfs_objects_bytes.saturating_add(l.lfs_objects_bytes);
                g.gc_log_bytes = g.gc_log_bytes.saturating_add(l.gc_log_bytes);
                if g.lock_reason.is_none() {
                    g.lock_reason = l.lock_reason;
                }
                if l.latest_write_ft > g.latest_write_ft {
                    g.latest_write_ft = l.latest_write_ft;
                }
                for w in l.worktree_dirs {
                    if !g.worktree_dirs.contains(&w) {
                        g.worktree_dirs.push(w);
                    }
                }
            }
        }
    }
}

#[inline]
fn metadata_reparse_entry(entry: &KernelEntryRef<'_>) -> bool {
    (entry.attributes & crate::constants::FILE_ATTR_REPARSE_POINT_U32) != 0
}

fn inspect_worktree_entry(git_dir: &Path, name: &str) -> GitWorktreeEntry {
    let admin_dir = git_dir.join("worktrees").join(name);
    let locked = admin_dir.join("locked").exists()
        || fs::symlink_metadata(&admin_dir)
            .map(|m| metadata_is_reparse_or_symlink(&m))
            .unwrap_or(true);
    let gitdir_file = admin_dir.join("gitdir");
    let (head_oid, is_detached) = read_worktree_head(git_dir, &admin_dir);
    let mut latest_write_ft =
        path_last_write_ft(&admin_dir).max(path_last_write_ft(&admin_dir.join("HEAD")));
    let mut entry = GitWorktreeEntry {
        name: name.to_owned(),
        admin_dir: admin_dir.clone(),
        gitdir_target: None,
        worktree_root: None,
        target_alive: false,
        locked,
        unsafe_target: false,
        latest_write_ft,
        head_oid,
        is_detached,
    };
    let Ok(f) = fs::File::open(&gitdir_file) else {
        return entry;
    };
    let mut buf = String::new();
    if f.take(MAX_GITDIR_READ_BYTES)
        .read_to_string(&mut buf)
        .is_err()
    {
        entry.unsafe_target = true;
        return entry;
    }
    let first_line = buf
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches("gitdir:")
        .trim();
    if first_line.is_empty() || first_line.contains('\0') {
        entry.unsafe_target = true;
        return entry;
    }
    let normalized = first_line.replace('/', "\\");
    let raw_path = PathBuf::from(&normalized);
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        entry.unsafe_target = true;
        entry.gitdir_target = Some(raw_path);
        return entry;
    }
    let resolved = if raw_path.is_absolute() {
        raw_path
    } else {
        admin_dir.join(&raw_path)
    };
    entry.target_alive = resolved.exists();
    if entry.target_alive {
        latest_write_ft = latest_write_ft.max(path_last_write_ft(&resolved));
    }
    entry.worktree_root = resolved.parent().map(Path::to_path_buf);
    if let Some(ref wt_root) = entry.worktree_root
        && entry.target_alive
    {
        latest_write_ft = latest_write_ft.max(path_last_write_ft(wt_root));
    }
    entry.latest_write_ft = latest_write_ft;
    entry.gitdir_target = Some(resolved);
    entry
}

/// Probe a `.git` metadata directory using single-pass `NtQueryDirectoryFileEx` traversal without spawning `git.exe`.
#[must_use]
pub fn probe_git_dir_kernel(repo_root: &Path, git_dir: &Path, now_ft: u64) -> GitDirKernelStats {
    probe_git_dir_kernel_with_depth(
        repo_root,
        git_dir,
        now_ft,
        maint_core::config::policy::DEFAULT_GIT_DISCOVERY_MAX_DEPTH,
    )
}

/// Probe a `.git` metadata directory with caller-supplied traversal depth (`GitGcCfg.resolved_max_discovery_depth()`).
#[must_use]
pub fn probe_git_dir_kernel_with_depth(
    repo_root: &Path,
    git_dir: &Path,
    now_ft: u64,
    max_depth: usize,
) -> GitDirKernelStats {
    if !git_dir.is_dir() {
        return GitDirKernelStats {
            repo_root: repo_root.to_path_buf(),
            git_dir: git_dir.to_path_buf(),
            ..Default::default()
        };
    }
    if fs::symlink_metadata(git_dir)
        .map(|m| metadata_is_reparse_or_symlink(&m))
        .unwrap_or(true)
    {
        return GitDirKernelStats {
            repo_root: repo_root.to_path_buf(),
            git_dir: git_dir.to_path_buf(),
            lock_reason: Some("reparse_git_dir".to_owned()),
            ..Default::default()
        };
    }
    let sink = GitDirSink {
        git_dir,
        now_ft,
        out: Mutex::new(GitDirStatsMerge::default()),
    };
    walk_kernel_tree_with(
        git_dir,
        KernelDirScanOpts {
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            max_tracked_file_ids: 250_000,
            max_depth: Some(max_depth.clamp(1, 64)),
        },
        1,
        true,
        &sink,
    );
    let merged = sink.out.into_inner().unwrap_or_default();
    let mut worktrees = Vec::with_capacity(merged.worktree_dirs.len());
    for name in &merged.worktree_dirs {
        worktrees.push(inspect_worktree_entry(git_dir, name));
    }
    GitDirKernelStats {
        repo_root: repo_root.to_path_buf(),
        git_dir: git_dir.to_path_buf(),
        total_physical_bytes: merged.total_physical_bytes,
        total_logical_bytes: merged.total_logical_bytes,
        loose_objects: merged.loose_objects,
        loose_bytes: merged.loose_bytes,
        pack_files: merged.pack_files,
        pack_bytes: merged.pack_bytes,
        tmp_pack_entries: merged.tmp_pack_entries,
        tmp_pack_bytes: merged.tmp_pack_bytes,
        lfs_tmp_entries: merged.lfs_tmp_entries,
        lfs_tmp_bytes: merged.lfs_tmp_bytes,
        lfs_objects_count: merged.lfs_objects_count,
        lfs_objects_bytes: merged.lfs_objects_bytes,
        gc_log_bytes: merged.gc_log_bytes,
        lock_reason: merged.lock_reason,
        latest_write_ft: merged.latest_write_ft,
        worktrees,
    }
}

/// Inspect active Win32 `git` processes targeting `repo_root` by command line before mutating `.git`.
#[must_use]
pub fn has_active_git_process_for_repo(repo_root: &Path) -> bool {
    let norm = maint_core::config::normalize_win_path(repo_root).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let slash_norm = norm.replace('\\', "/");
    let pids = find_matching_process_pids_ci(
        &[],
        &[
            maint_core::config::catalog::EXE_GIT,
            maint_core::config::catalog::EXE_GIT_LFS,
            maint_core::config::catalog::EXE_GIT_REMOTE_HTTPS,
        ],
    );
    for pid in pids {
        if let Some(cmd) = query_process_command_line(pid) {
            let cmd_low = cmd.to_ascii_lowercase();
            if cmd_low.contains(&norm) || cmd_low.contains(&slash_norm) {
                return true;
            }
        }
    }
    false
}

/// Inspect active `cargo`/`rustc`/`link` processes referencing `target_path` by command line.
#[must_use]
pub fn has_active_cargo_process_for_path(target_path: &Path) -> bool {
    let norm = maint_core::config::normalize_win_path(target_path).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let slash_norm = norm.replace('\\', "/");
    let pids = find_matching_process_pids_ci(
        &[],
        &[
            maint_core::config::catalog::EXE_CARGO,
            maint_core::config::catalog::EXE_RUSTC,
            maint_core::config::catalog::EXE_LINK,
        ],
    );
    for pid in pids {
        if let Some(cmd) = query_process_command_line(pid) {
            let cmd_low = cmd.to_ascii_lowercase();
            if cmd_low.contains(&norm) || cmd_low.contains(&slash_norm) {
                return true;
            }
        }
    }
    false
}

/// Resolve the Git executable, preferring a validated `policy.git_probe.executable` when configured.
#[must_use]
pub fn resolve_git_executable(policy: &maint_core::Policy) -> Option<PathBuf> {
    if let Some(cfg) = &policy.git_probe {
        cfg.validate(policy.code_roots.len()).ok()?;
        return Some(cfg.executable.clone());
    }
    let bins = crate::sys_info::find_path_executables(&["git"]);
    bins.get("git")?.first().map(PathBuf::from)
}

fn lexical_resolve_gitdir(base: &Path, raw: &str) -> Option<PathBuf> {
    let normalized = raw.trim().replace('/', "\\");
    if normalized.is_empty() || normalized.contains('\0') {
        return None;
    }
    let candidate = Path::new(&normalized);
    let combined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base.join(candidate)
    };
    let mut out = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => out.push(comp),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
        }
    }
    Some(out)
}

/// Re-evaluate the symbolic default before both planning and approving a removal.
pub fn maintenance_base(repo: &Path, policy: &maint_core::Policy) -> Option<String> {
    use maint_core::config::policy::git_probe::{select_base, valid_base_ref};
    if let Some(r) = policy.autogc.git_gc.base_ref.as_deref() {
        return valid_base_ref(r).then(|| r.to_owned());
    }
    if let Some(cfg) = &policy.git_probe {
        cfg.validate(policy.code_roots.len()).ok()?;
        if cfg.base_ref.is_some() {
            return cfg.base_ref.clone();
        }
    }
    let git_exe = resolve_git_executable(policy)?;
    let (ok, out) = crate::os_env::run_command_capture_in_cwd_bounded(
        &git_exe,
        &["for-each-ref", "--format=%(symref)", "refs/remotes/*/HEAD"],
        Some(repo),
        None,
        std::time::Duration::from_secs(5),
    )?;
    if !ok {
        return None;
    }
    let text = std::str::from_utf8(&out).ok()?;
    select_base(None, text.lines().filter(|line| !line.is_empty())).map(str::to_owned)
}

/// Require a live linked checkout, its original branch, and a bidirectional HEAD binding.
pub fn maintenance_binding(
    repo: &Path,
    tree: &Path,
    name: &str,
    base: &str,
    policy: &maint_core::Policy,
) -> Option<(String, String)> {
    use crate::os_env::{canonical_local_disk_path, path_metadata_is_link_or_reparse};
    use maint_core::config::policy::git_probe::{trunk_name, valid_branch};
    if !valid_branch(name)
        || name.contains('/')
        || !tree.is_absolute()
        || policy.is_protected_path(tree)
    {
        return None;
    }
    let git = repo.join(".git");
    let tree_git = tree.join(".git");
    if [repo, tree, &git, &git.join("worktrees"), &tree_git]
        .iter()
        .any(|p| {
            fs::symlink_metadata(p)
                .map(|m| path_metadata_is_link_or_reparse(p, &m))
                .unwrap_or(true)
        })
    {
        return None;
    }
    let canon_repo = canonical_local_disk_path(repo)?;
    let canon_tree = canonical_local_disk_path(tree)?;
    if canon_tree == canon_repo {
        return None;
    }
    let canon_tree_git = canonical_local_disk_path(&tree_git)?;
    let entry = inspect_worktree_entry(&git, name);
    let target_git = entry.gitdir_target.as_deref()?;
    let canon_target = canonical_local_disk_path(target_git)?;
    let canon_admin = canonical_local_disk_path(&entry.admin_dir)?;
    if entry.locked
        || entry.is_detached
        || !entry.target_alive
        || entry.unsafe_target
        || canon_target != canon_tree_git
        || [
            "index.lock",
            "HEAD.lock",
            "MERGE_HEAD",
            "rebase-merge",
            "rebase-apply",
            "sequencer",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "BISECT_LOG",
        ]
        .iter()
        .any(|f| entry.admin_dir.join(f).try_exists().unwrap_or(true))
    {
        return None;
    }
    // Verify reverse `.git` pointer inside the linked worktree and `commondir`.
    let tree_git_meta = fs::symlink_metadata(&tree_git).ok()?;
    if !tree_git_meta.is_file() || path_metadata_is_link_or_reparse(&tree_git, &tree_git_meta) {
        return None;
    }
    let mut ptr_text = String::new();
    fs::File::open(&tree_git)
        .ok()?
        .take(MAX_GITDIR_READ_BYTES + 1)
        .read_to_string(&mut ptr_text)
        .ok()?;
    if ptr_text.len() > MAX_GITDIR_READ_BYTES as usize {
        return None;
    }
    let rev_raw = ptr_text
        .trim_end_matches(['\r', '\n'])
        .strip_prefix("gitdir: ")?;
    let rev_path = lexical_resolve_gitdir(&canon_tree, rev_raw)?;
    let rev_meta = fs::symlink_metadata(&rev_path).ok()?;
    if !rev_meta.is_dir() || path_metadata_is_link_or_reparse(&rev_path, &rev_meta) {
        return None;
    }
    if canonical_local_disk_path(&rev_path)? != canon_admin {
        return None;
    }
    let commondir_path = entry.admin_dir.join("commondir");
    let commondir_meta = fs::symlink_metadata(&commondir_path).ok()?;
    if !commondir_meta.is_file()
        || path_metadata_is_link_or_reparse(&commondir_path, &commondir_meta)
    {
        return None;
    }
    let mut commondir = String::new();
    fs::File::open(&commondir_path)
        .ok()?
        .take(64)
        .read_to_string(&mut commondir)
        .ok()?;
    if commondir.trim_end_matches(['\r', '\n']) != "../.." {
        return None;
    }
    let mut head = String::new();
    fs::File::open(entry.admin_dir.join("HEAD"))
        .ok()?
        .take(512)
        .read_to_string(&mut head)
        .ok()?;
    let branch = head.trim_end().strip_prefix("ref: refs/heads/")?;
    if !valid_branch(branch)
        || branch == trunk_name(base)?
        || policy
            .git_probe
            .as_ref()
            .is_some_and(|cfg| cfg.protected_branches.iter().any(|b| b == branch))
    {
        return None;
    }
    let oid = entry.head_oid?;
    if read_repo_ref_oid(&git, &format!("refs/heads/{branch}"))? != oid {
        return None;
    }
    Some((branch.to_owned(), oid))
}

/// Verify via bounded `git` calls whether `worktree_root` is clean (no modified/untracked files)
/// and whether its `HEAD` is an ancestor of any ref in `base_refs`. Fail-closed (`Unknown`) on errors.
#[must_use]
pub fn verify_worktree_merged_and_clean(
    repo_root: &Path,
    worktree_root: &Path,
    base_refs: &[&str],
) -> WorktreeMergeState {
    let git_exes = crate::sys_info::find_path_executables(&["git"]);
    let Some(git_exe) = git_exes.get("git").and_then(|v| v.first()) else {
        return WorktreeMergeState::Unknown;
    };
    verify_worktree_merged_and_clean_with_exe(
        Path::new(git_exe),
        repo_root,
        worktree_root,
        base_refs,
    )
}

/// Explicit-executable variant of [`verify_worktree_merged_and_clean`].
#[must_use]
pub fn verify_worktree_merged_and_clean_with_exe(
    git_exe: &Path,
    repo_root: &Path,
    worktree_root: &Path,
    base_refs: &[&str],
) -> WorktreeMergeState {
    if !repo_root.is_dir() || !worktree_root.is_dir() || base_refs.is_empty() {
        return WorktreeMergeState::Unknown;
    }
    let timeout = std::time::Duration::from_secs(5);
    let Some((ok_status, stdout)) = crate::os_env::run_command_capture_in_cwd_bounded(
        git_exe,
        &[
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=normal",
            "--ignored=matching",
            "--ignore-submodules=none",
        ],
        Some(worktree_root),
        None,
        timeout,
    ) else {
        return WorktreeMergeState::Unknown;
    };
    if !ok_status {
        return WorktreeMergeState::Unknown;
    }
    if !stdout.is_empty() {
        return WorktreeMergeState::Dirty;
    }
    let Some((true, files)) = crate::os_env::run_command_capture_in_cwd_bounded(
        git_exe,
        &["ls-files", "-v", "-z"],
        Some(worktree_root),
        None,
        timeout,
    ) else {
        return WorktreeMergeState::Unknown;
    };
    if files
        .split(|b| *b == 0)
        .any(|line| !line.is_empty() && !line.starts_with(b"H "))
    {
        return WorktreeMergeState::Unknown;
    }
    let Some((ok_head, head_bytes)) = crate::os_env::run_command_capture_in_cwd_bounded(
        git_exe,
        &["rev-parse", "--verify", "HEAD"],
        Some(worktree_root),
        None,
        timeout,
    ) else {
        return WorktreeMergeState::Unknown;
    };
    if !ok_head {
        return WorktreeMergeState::Unknown;
    }
    let head_oid = String::from_utf8_lossy(&head_bytes).trim().to_owned();
    if !is_valid_hex_oid(&head_oid) {
        return WorktreeMergeState::Unknown;
    }
    let mut saw_valid_base = false;
    for base_ref in base_refs {
        let Some((ok_base, _)) = crate::os_env::run_command_capture_in_cwd_bounded(
            git_exe,
            &["rev-parse", "--verify", base_ref],
            Some(repo_root),
            None,
            timeout,
        ) else {
            continue;
        };
        if !ok_base {
            continue;
        }
        saw_valid_base = true;
        if let Some((is_anc, _)) = crate::os_env::run_command_capture_in_cwd_bounded(
            git_exe,
            &["merge-base", "--is-ancestor", &head_oid, base_ref],
            Some(repo_root),
            None,
            timeout,
        ) && is_anc
        {
            return WorktreeMergeState::CleanMerged {
                base_ref: (*base_ref).to_owned(),
            };
        }
    }
    if saw_valid_base {
        WorktreeMergeState::CleanUnmerged
    } else {
        WorktreeMergeState::Unknown
    }
}
