use super::{Failure, Probe, valid_oid};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

pub(super) struct Tree {
    pub path: PathBuf,
    pub head: String,
    pub branch: Option<String>,
    pub locked: bool,
    pub prunable: bool,
    pub primary: bool,
}

pub(super) fn parse(text: &str, limit: usize) -> Result<Vec<Tree>, Failure> {
    let mut trees = Vec::new();
    for entry in text.split("\0\0").filter(|s| !s.is_empty()) {
        if trees.len() >= limit {
            return Err("maxBranches");
        }
        let mut fields = entry.split('\0');
        let path = fields
            .next()
            .and_then(|s| s.strip_prefix("worktree "))
            .ok_or("worktreeFormat")?;
        let mut tree = Tree {
            path: path.into(),
            head: String::new(),
            branch: None,
            locked: false,
            prunable: false,
            primary: trees.is_empty(),
        };
        for field in fields {
            if let Some(oid) = field.strip_prefix("HEAD ") {
                tree.head = oid.into();
            }
            if let Some(name) = field.strip_prefix("branch refs/heads/") {
                if !maint_core::config::policy::git_probe::valid_branch(name) {
                    return Err("worktreeFormat");
                }
                tree.branch = Some(name.into());
            }
            tree.locked |= field == "locked" || field.starts_with("locked ");
            tree.prunable |= field == "prunable" || field.starts_with("prunable ");
        }
        if !tree.path.is_absolute() || !valid_oid(&tree.head) {
            return Err("worktreeFormat");
        }
        trees.push(tree);
    }
    if trees.is_empty() {
        return Err("worktreeFormat");
    }
    Ok(trees)
}

fn pointer(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file()
        || maint_core::platform_ports()
            .fs_volume
            .path_metadata_is_link(path, &meta)
    {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path)
        .ok()?
        .take(4097)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() <= 4096).then(|| text.trim_end_matches(['\r', '\n']).to_owned())
}

fn lexical_join(base: &Path, raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let candidate = Path::new(raw);
    let combined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base.join(candidate)
    };
    let mut out = PathBuf::new();
    for comp in combined.components() {
        match comp {
            std::path::Component::Prefix(_)
            | std::path::Component::RootDir
            | std::path::Component::Normal(_) => out.push(comp),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
        }
    }
    Some(out)
}

fn busy(admin: &Path) -> bool {
    [
        "index.lock",
        "HEAD.lock",
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "rebase-merge",
        "rebase-apply",
        "BISECT_LOG",
        "sequencer",
    ]
    .iter()
    .any(|p| admin.join(p).try_exists().unwrap_or(true))
}

impl Probe<'_, '_> {
    // Tip dates alone would misclassify a freshly created branch at an old commit.
    pub(super) fn activity_days(
        &self,
        repo: &Path,
        name: &str,
        checkout: Option<&Tree>,
    ) -> Option<u64> {
        let log = repo.join(".git/logs/refs/heads").join(name);
        if !self.directory(log.parent()?) || !self.allowed(&log) {
            return None;
        }
        let meta = fs::symlink_metadata(&log).ok()?;
        if !meta.is_file()
            || maint_core::platform_ports()
                .fs_volume
                .path_metadata_is_link(&log, &meta)
        {
            return None;
        }
        let mut latest = meta.modified().ok()?;
        if let Some(t) = checkout {
            latest = latest
                .max(fs::symlink_metadata(&t.path).ok()?.modified().ok()?)
                .max(
                    fs::symlink_metadata(t.path.join(".git"))
                        .ok()?
                        .modified()
                        .ok()?,
                );
        }
        Some(latest.elapsed().ok()?.as_secs() / 86400)
    }

    pub(super) fn tree_state(&mut self, repo: &Path, t: &Tree) -> Result<&'static str, Failure> {
        if t.prunable {
            if !self.allowed(&t.path) {
                return Ok("outside");
            }
            return Ok("prunable");
        }
        let Some(tree_path) = self.canonical_tree_path(&t.path) else {
            return Ok(if self.allowed(&t.path) {
                "protected"
            } else {
                "outside"
            });
        };
        if !self.allowed(&tree_path) {
            return Ok("outside");
        }
        if t.locked {
            return Ok("locked");
        }
        if !self.directory(&tree_path) || self.protected.contains_or_is_ancestor(&tree_path) {
            return Ok("protected");
        }
        let Some(canon_repo) = self.canonical_tree_path(repo) else {
            return Ok("unknown");
        };
        let git = canon_repo.join(".git");
        let admin = if t.primary {
            if tree_path != canon_repo {
                return Ok("unknown");
            }
            git.clone()
        } else {
            let Some(link) = pointer(&tree_path.join(".git")) else {
                return Ok("unknown");
            };
            let Some(raw) = link.strip_prefix("gitdir: ") else {
                return Ok("unknown");
            };
            let Some(resolved) = lexical_join(&tree_path, raw) else {
                return Ok("unknown");
            };
            let Some(path) = self.canonical_tree_path(&resolved) else {
                return Ok("unknown");
            };
            let Some(worktrees_dir) = self.canonical_tree_path(&git.join("worktrees")) else {
                return Ok("unknown");
            };
            if path.parent() != Some(worktrees_dir.as_path())
                || !self.directory(&path)
                || pointer(&path.join("commondir")).as_deref() != Some("../..")
            {
                return Ok("unknown");
            }
            path
        };
        if busy(&admin) || busy(&git) {
            return Ok("busy");
        }
        if t.head.bytes().all(|b| b == b'0') {
            return Ok("unborn");
        }
        let observed = self.git(&t.path, &["rev-parse", "--verify", "HEAD"])?;
        if observed.trim() != t.head {
            return Err("changedDuringScan");
        }
        if t.path.join(".gitmodules").try_exists().unwrap_or(true) {
            return Ok("unknown");
        }
        let status = self.git(
            &t.path,
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--ignored=matching",
                "--untracked-files=normal",
                "--ignore-submodules=all",
                "--no-renames",
            ],
        )?;
        if status.is_empty() {
            return Ok("clean");
        }
        if status
            .split('\0')
            .filter(|s| !s.is_empty())
            .all(|s| s.starts_with("!! "))
        {
            Ok("ignored")
        } else {
            Ok("dirty")
        }
    }
}
