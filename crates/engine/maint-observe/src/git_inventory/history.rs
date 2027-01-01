use super::{Branch, Failure, Probe, Repository, valid_oid, worktree};
use maint_core::{
    FastHashMap, FastHashSet,
    config::policy::git_probe::{select_base, trunk_name, valid_branch},
};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const REFS: &[&str] = &[
    "for-each-ref",
    "--format=%(refname)%00%(objectname)%00%(committerdate:unix)%00%(upstream)%00%(symref)",
    "refs/heads",
    "refs/remotes",
];
const TREES: &[&str] = &["worktree", "list", "--porcelain", "-z"];

struct Reference<'a> {
    tip: &'a str,
    days: Option<u64>,
    upstream: &'a str,
    target: &'a str,
}

fn references(text: &str) -> Result<std::collections::BTreeMap<&str, Reference<'_>>, Failure> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut refs = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split('\0');
        let name = fields.next().ok_or("gitError")?;
        let tip = fields.next().filter(|v| valid_oid(v)).ok_or("gitError")?;
        let days = fields
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .map(|ts| now.saturating_sub(ts) / 86400);
        let upstream = fields.next().ok_or("gitError")?;
        let target = fields.next().ok_or("gitError")?;
        if !valid_branch(name) || fields.next().is_some() {
            return Err("gitError");
        }
        refs.insert(
            name,
            Reference {
                tip,
                days,
                upstream,
                target,
            },
        );
    }
    Ok(refs)
}

fn counters(stats: &str) -> Result<(u64, u64, u64), Failure> {
    let get = |key: &str| {
        stats
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .ok_or("gitError")
    };
    Ok((
        get("count:")?,
        get("packs:")?,
        get("size:")?.saturating_add(get("size-pack:")?),
    ))
}

impl Probe<'_, '_> {
    fn check_config(&mut self, repo: &Path) -> Result<(), Failure> {
        let git = repo.join(".git");
        if [
            "config",
            "objects",
            "refs",
            "worktrees",
            "HEAD",
            "index",
            "objects/info",
        ]
        .iter()
        .any(|p| {
            let full = git.join(p);
            std::fs::symlink_metadata(&full).is_ok_and(|m| {
                maint_core::platform_ports()
                    .fs_volume
                    .path_metadata_is_link(&full, &m)
            })
        }) || [
            "objects/info/alternates",
            "info/grafts",
            "commondir",
            "config.worktree",
        ]
        .iter()
        .any(|p| git.join(p).try_exists().unwrap_or(true))
        {
            return Err("unsafeConfig");
        }
        let keys = self.git(
            repo,
            &[
                "config",
                "--local",
                "--no-includes",
                "--name-only",
                "--list",
            ],
        )?;
        if keys.lines().any(|k| {
            let k = k.to_ascii_lowercase();
            [
                "filter.",
                "include.",
                "includeif.",
                "core.worktree",
                "extensions.worktreeconfig",
                "core.alternaterefscommand",
                "core.sparsecheckout",
            ]
            .iter()
            .any(|s| k.starts_with(s))
        }) {
            return Err("unsafeConfig");
        }
        Ok(())
    }
    pub(super) fn analyze(
        &mut self,
        repo: &Path,
        repo_id: usize,
    ) -> Result<(Repository, Vec<Branch>), Failure> {
        self.check_config(repo)?;
        let tree_text = self.git(repo, TREES)?;
        let trees = worktree::parse(&tree_text, self.cfg.max_branches)?;
        let raw = self.git(repo, REFS)?;
        let refs = references(&raw)?;
        let mut heads = refs
            .keys()
            .filter_map(|name| name.strip_prefix("refs/heads/"))
            .collect::<Vec<_>>();
        if self.rows + heads.len() > self.cfg.max_branches {
            return Err("maxBranches");
        }
        let defaults = refs.iter().filter_map(|(key, r)| {
            (key.starts_with("refs/remotes/")
                && key.ends_with("/HEAD")
                && r.target.starts_with("refs/remotes/"))
            .then_some(r.target)
        });
        let preferred = select_base(self.cfg.base_ref.as_deref(), defaults);
        let base = preferred.and_then(|name| {
            refs.get(name)
                .filter(|v| v.target.is_empty())
                .map(|v| (name, v.tip))
        });
        let trunk = base.and_then(|(r, _)| trunk_name(r));
        let shallow = self
            .git(repo, &["rev-parse", "--is-shallow-repository"])?
            .trim()
            == "true";
        let mut merged = FastHashSet::default();
        if let Some((_, tip)) = base {
            let reach = self.git(
                repo,
                &[
                    "for-each-ref",
                    "--merged",
                    tip,
                    "--format=%(objectname)",
                    "refs/heads",
                ],
            )?;
            merged.extend(reach.lines().map(str::to_owned));
        }
        let (loose, packs, object_kib) = counters(&self.git(repo, &["count-objects", "-v"])?)?;
        let gc = &self.policy.autogc.git_gc;
        let over = loose >= gc.resolved_loose_object_threshold()
            || (packs >= gc.resolved_pack_fragment_threshold()
                && object_kib.saturating_mul(1024) >= gc.resolved_min_report_bytes());
        let mut info = Repository {
            path: self.relative(repo).ok_or("gitError")?,
            base_ref: base.map(|b| b.0.to_owned()),
            shallow,
            loose_objects: loose,
            packs,
            object_kib,
            maintenance: if over { "reviewRepack" } else { "none" },
        };
        let mut known = FastHashMap::default();
        let mut rows = Vec::new();
        let mut bindings = FastHashSet::default();
        for t in &trees {
            if let Some(name) = t.branch.as_deref() {
                if !bindings.insert(name) {
                    return Err("worktreeFormat");
                }
                if !refs.contains_key(format!("refs/heads/{name}").as_str()) {
                    heads.push(name);
                }
            }
        }
        let mut indexed = FastHashMap::default();
        for t in &trees {
            if let Some(name) = t.branch.as_deref() {
                indexed.insert(name, t);
            }
        }
        for (name, tree) in heads
            .into_iter()
            .map(|n| (Some(n), indexed.get(n).copied()))
            .chain(
                trees
                    .iter()
                    .filter(|t| t.branch.is_none())
                    .map(|t| (None, Some(t))),
            )
        {
            if self.rows + rows.len() >= self.cfg.max_branches {
                return Err("maxBranches");
            }
            let local = name.and_then(|n| refs.get(format!("refs/heads/{n}").as_str()));
            let tip = local
                .map(|r| r.tip)
                .or_else(|| tree.map(|t| t.head.as_str()))
                .ok_or("gitError")?;
            if tree.is_some_and(|t| t.head != tip) {
                return Err("changedDuringScan");
            }
            let unborn = tip.bytes().all(|b| b == b'0');
            let relation = match base {
                _ if unborn => "unborn",
                None => "unknown",
                Some((_, oid)) if oid == tip => "equal",
                Some(_) if merged.contains(tip) => "merged",
                Some(_) if shallow => "unknown",
                Some((_, oid)) => {
                    if let Some(&previous) = known.get(tip) {
                        previous
                    } else {
                        let (code, out) = self.query(repo, &["merge-base", oid, tip])?;
                        let result = match (code, out.trim()) {
                            (1, "") => "unrelated",
                            (0, v) if v == oid => "ahead",
                            (0, v) if v == tip => "merged",
                            (0, v) if valid_oid(v) => "diverged",
                            _ => return Err("gitError"),
                        };
                        known.insert(tip, result);
                        result
                    }
                }
            };
            let kind = if unborn {
                "unborn"
            } else if name.is_none() {
                "detached"
            } else if name == trunk {
                "trunk"
            } else if relation == "unrelated" {
                "orphanHistory"
            } else {
                "branch"
            };
            let upstream = match local.map(|r| r.upstream) {
                None | Some("") => "none",
                Some(r) if !r.starts_with("refs/remotes/") => "local",
                Some(r) => match refs.get(r) {
                    None => "missing",
                    Some(v) if v.tip == tip => "equal",
                    Some(_) => "different",
                },
            };
            self.running()?;
            let mut state = if let Some(t) = tree {
                self.tree_state(repo, t)?
            } else {
                "notCheckedOut"
            };
            if matches!(
                state,
                "busy" | "unknown" | "locked" | "protected" | "outside"
            ) {
                info.maintenance = "hold";
            }
            let primary = tree.is_some_and(|t| t.primary);
            let days = local.and_then(|r| r.days);
            let activity_days =
                name.and_then(|n| self.activity_days(repo, n, tree.filter(|_| state == "clean")));
            let published =
                upstream == "equal" || base.is_some_and(|(r, _)| r.starts_with("refs/remotes/"));
            let candidate = kind == "branch"
                && local.is_some_and(|r| r.target.is_empty())
                && !local.is_some_and(|r| !r.upstream.is_empty() && Some(r.upstream) == preferred)
                && !primary
                && !shallow
                && published
                && matches!(relation, "equal" | "merged")
                && activity_days.is_some_and(|d| d >= u64::from(self.cfg.stale_days))
                && days.is_some_and(|d| d >= u64::from(self.cfg.stale_days))
                && !self
                    .cfg
                    .protected_branches
                    .iter()
                    .any(|p| Some(p.as_str()) == name);
            // Status alone can hide edits marked assume-unchanged or skip-worktree.
            if candidate
                && state == "clean"
                && let Some(t) = tree
            {
                let files = self.git(&t.path, &["ls-files", "-v", "-z"])?;
                if files
                    .split('\0')
                    .any(|line| !line.is_empty() && !line.starts_with("H "))
                {
                    state = "unknown";
                    info.maintenance = "hold";
                }
            }
            let review = match (candidate, state) {
                (true, "clean") => "worktree",
                (true, "notCheckedOut") => "branch",
                _ => "hold",
            };
            rows.push(Branch {
                repo: repo_id,
                name: name.map(str::to_owned),
                kind,
                relation,
                upstream,
                tip: tip.into(),
                tip_days: days,
                activity_days,
                worktree: tree.and_then(|t| self.relative(&t.path)),
                primary,
                state,
                review,
                cache_units: 0,
                cache_bytes: 0,
            });
        }
        if raw != self.git(repo, REFS)? || tree_text != self.git(repo, TREES)? {
            return Err("changedDuringScan");
        }
        Ok((info, rows))
    }
}
