//! Read-only repository evidence. A recommendation is never a removal permit.
mod command;
mod history;
mod worktree;

use maint_core::{
    ExecutionContext, PathPrefixTrie, Policy,
    config::policy::git_probe::GitProbe,
    error::{MaintError, Result as MaintResult},
    platform_ports,
};
use serde::Serialize;
use std::{
    fs,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

type Failure = &'static str;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Repository {
    pub path: String,
    pub base_ref: Option<String>,
    pub shallow: bool,
    pub loose_objects: u64,
    pub packs: u64,
    pub object_kib: u64,
    pub maintenance: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Branch {
    pub repo: usize,
    pub name: Option<String>,
    pub kind: &'static str,
    pub relation: &'static str,
    pub upstream: &'static str,
    pub tip: String,
    pub activity_days: Option<u64>,
    pub tip_days: Option<u64>,
    pub worktree: Option<String>,
    pub primary: bool,
    pub state: &'static str,
    pub review: &'static str,
    pub cache_units: usize,
    pub cache_bytes: u64,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    pub repositories: Vec<Repository>,
    pub items: Vec<Branch>,
    pub commands: usize,
    pub entries_visited: usize,
    pub skipped: usize,
    pub cache_complete: Option<bool>,
    pub stopped_by: Option<Failure>,
}

struct Probe<'a, 's> {
    cfg: &'a GitProbe,
    policy: &'a Policy,
    ctx: &'a ExecutionContext<'s>,
    root: PathBuf,
    protected: PathPrefixTrie,
    deadline: Instant,
    remaining: usize,
    commands: usize,
    seen: usize,
    rows: usize,
}
fn valid_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Probe<'_, '_> {
    fn running(&self) -> Result<(), Failure> {
        if self.ctx.is_cancelled() {
            return Err("cancelled");
        }
        if Instant::now() >= self.deadline {
            return Err("deadline");
        }
        Ok(())
    }
    fn allowed(&self, path: &Path) -> bool {
        path.starts_with(&self.root)
            && !path.components().any(|p| matches!(p, Component::ParentDir))
            && !self.protected.contains_or_is_descendant(path)
    }
    fn directory(&self, path: &Path) -> bool {
        self.allowed(path)
            && path.ancestors().all(|p| {
                fs::symlink_metadata(p).is_ok_and(|m| {
                    m.is_dir() && !platform_ports().fs_volume.path_metadata_is_link(p, &m)
                })
            })
    }
    fn canonical_tree_path(&self, path: &Path) -> Option<PathBuf> {
        if !path.ancestors().all(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| {
                m.is_dir() && !platform_ports().fs_volume.path_metadata_is_link(p, &m)
            })
        }) {
            return None;
        }
        platform_ports().fs_volume.canonical_local_path(path)
    }
    fn relative(&self, path: &Path) -> Option<String> {
        let candidate = if self.allowed(path) {
            std::borrow::Cow::Borrowed(path)
        } else {
            let canon = self.canonical_tree_path(path)?;
            if !self.allowed(&canon) {
                return None;
            }
            std::borrow::Cow::Owned(canon)
        };
        let s = candidate.strip_prefix(&self.root).ok()?.to_str()?;
        if s.len() > 1024 || s.chars().any(char::is_control) {
            return None;
        }
        Some(if s.is_empty() {
            ".".into()
        } else {
            s.replace(std::path::MAIN_SEPARATOR, "/")
        })
    }
    fn discover(
        &mut self,
        dir: &Path,
        depth: usize,
        repos: &mut Vec<PathBuf>,
    ) -> Result<(), Failure> {
        self.running()?;
        if !self.directory(dir) {
            return Err("unavailable");
        }
        let meta = dir.join(".git");
        match fs::symlink_metadata(&meta) {
            Ok(m) => {
                if m.is_dir()
                    && self.directory(&meta)
                    && !self.protected.contains_or_is_ancestor(&meta)
                {
                    if repos.len() >= self.cfg.max_repositories {
                        return Err("maxRepositories");
                    }
                    repos.push(dir.to_owned());
                }
                // Linked checkouts are reconciled through their primary repository.
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("unavailable"),
        }
        if depth >= self.cfg.max_depth {
            return Ok(());
        }
        for entry in fs::read_dir(dir).map_err(|_| "unavailable")? {
            self.running()?;
            if self.seen >= self.cfg.max_entries {
                return Err("maxEntries");
            }
            self.seen += 1;
            let entry = entry.map_err(|_| "unavailable")?;
            if !entry.file_type().map_err(|_| "unavailable")?.is_dir() {
                continue;
            }
            if self.cfg.exclude_dirs.iter().any(|s| {
                entry
                    .file_name()
                    .eq_ignore_ascii_case(std::ffi::OsStr::new(s))
            }) {
                continue;
            }
            let child = entry.path();
            if self.directory(&child) {
                self.discover(&child, depth + 1, repos)?;
            }
        }
        Ok(())
    }

    fn collect(&mut self, inventory: &mut Inventory) -> Result<(), Failure> {
        let mut repos = Vec::new();
        self.discover(&self.root.clone(), 0, &mut repos)?;
        repos.sort_unstable();
        for repo in repos {
            self.running()?;
            match self.analyze(&repo, inventory.repositories.len()) {
                Ok((info, rows)) => {
                    self.rows += rows.len();
                    inventory.repositories.push(info);
                    inventory.items.extend(rows);
                }
                Err(
                    reason @ ("gitError" | "unsafeConfig" | "invalidEncoding" | "worktreeFormat"
                    | "changedDuringScan"),
                ) => {
                    inventory.skipped += 1;
                    inventory.stopped_by.get_or_insert(reason);
                }
                Err(reason) => return Err(reason),
            }
        }
        Ok(())
    }
}

pub fn inspect(
    policy: &Policy,
    index: usize,
    include_caches: bool,
    ctx: &ExecutionContext<'_>,
) -> MaintResult<Inventory> {
    let cfg = policy
        .git_probe
        .as_ref()
        .ok_or_else(|| MaintError::InvalidConfig("git_probe not configured".into()))?;
    cfg.validate(policy.code_roots.len())?;
    if !cfg.root_indices.contains(&index) {
        return Err(MaintError::InvalidConfig(
            "unapproved repository root".into(),
        ));
    }
    let (root, protected) = crate::project_cache::code_root(policy, index)?;
    let mut probe = Probe {
        cfg,
        policy,
        ctx,
        root,
        protected,
        deadline: Instant::now() + Duration::from_millis(cfg.timeout_ms),
        remaining: cfg.output_kib * 1024,
        commands: 0,
        seen: 0,
        rows: 0,
    };
    if !probe.directory(&probe.root) || cfg.executable.starts_with(&probe.root) {
        return Err(MaintError::InvalidConfig(
            "Git probe root is unavailable or contains the executable".into(),
        ));
    }
    if let Some(canon_root) = platform_ports().fs_volume.canonical_local_path(&probe.root) {
        probe.root = canon_root;
        let exe_inside = cfg.executable.starts_with(&probe.root)
            || platform_ports()
                .fs_volume
                .canonical_local_path(&cfg.executable)
                .is_some_and(|exe| exe.starts_with(&probe.root));
        if exe_inside || !probe.directory(&probe.root) {
            return Err(MaintError::InvalidConfig(
                "Git probe root is unavailable or contains the executable".into(),
            ));
        }
    }
    let mut inv = Inventory::default();
    if let Err(reason) = probe.collect(&mut inv) {
        inv.stopped_by = Some(reason);
    }
    ctx.check_cancelled("git_repositories")?;
    inv.commands = probe.commands;
    inv.entries_visited = probe.seen;
    if inv.stopped_by.is_none() && include_caches {
        let row_cap = policy.project_cache_probe.as_ref().map_or(
            maint_core::config::policy::project_cache::MAX_CACHE_ROWS,
            |c| {
                c.snapshot_rows
                    .max(maint_core::config::policy::project_cache::MAX_CACHE_ROWS)
            },
        );
        let (report, _) = crate::project_cache::observe(policy, index, row_cap, ctx, false)?;
        inv.cache_complete = Some(report.complete && !report.truncated);
        // Assign once to the nearest enclosing checkout. A parent never owns
        // bytes already claimed by a nested worktree.
        let mut paths = maint_core::FastHashMap::default();
        for (i, item) in inv.items.iter().enumerate() {
            if let Some(path) = &item.worktree {
                paths.insert(path.clone(), i);
            }
        }
        for unit in report.items {
            let owner = Path::new(&unit.path)
                .ancestors()
                .filter_map(Path::to_str)
                .find_map(|p| paths.get(if p.is_empty() { "." } else { p }));
            if let Some(&i) = owner {
                let row = &mut inv.items[i];
                row.cache_units += 1;
                row.cache_bytes = row
                    .cache_bytes
                    .saturating_add(unit.unique_bytes.unwrap_or(unit.logical_bytes));
            }
        }
    }
    if inv.stopped_by.is_some() || inv.cache_complete == Some(false) {
        for item in &mut inv.items {
            item.review = "hold";
        }
        for repo in &mut inv.repositories {
            repo.maintenance = "hold";
        }
    }
    Ok(inv)
}
