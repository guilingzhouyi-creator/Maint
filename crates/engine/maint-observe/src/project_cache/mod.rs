//! Read-only evidence from configured project roots. No command execution,
//! cleanup registration, content reads or implicit host discovery.
mod precision;
mod refresh;
pub use refresh::refresh_units;
mod walk;
use maint_core::{
    ExecutionContext, FastHashMap, PathPrefixTrie, Policy,
    config::{
        expand_env_vars,
        policy::project_cache::{CacheRule, MAX_CACHE_ROWS, MAX_RULES, ProjectCacheProbe},
    },
    error::{MaintError, Result},
};
mod report;
pub use report::{Candidate, Report, Skipped};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use walk::Walker;

#[derive(Default)]
struct Signals {
    markers: u64,
    dependencies: u64,
}
struct Plan<'a> {
    signals: FastHashMap<&'a str, Signals>,
    guards: FastHashMap<String, u64>,
    outputs: FastHashMap<&'a str, usize>,
}
impl<'a> Plan<'a> {
    fn compile(cfg: &'a ProjectCacheProbe, selected: u64) -> Self {
        let mut plan = Self {
            signals: FastHashMap::default(),
            guards: FastHashMap::default(),
            outputs: FastHashMap::default(),
        };
        for (i, r) in cfg.rules.iter().enumerate() {
            // Unselected output directories remain traversal boundaries.
            plan.outputs.insert(&r.artifact_dir, i);
            if selected & (1 << i) == 0 {
                continue;
            }
            for name in &r.markers {
                plan.signals.entry(name).or_default().markers |= 1 << i;
            }
            for name in &r.dependency_files {
                plan.signals.entry(name).or_default().dependencies |= 1 << i;
            }
            for name in &r.protect_if_present {
                *plan.guards.entry(name.to_ascii_lowercase()).or_default() |= 1 << i;
            }
        }
        plan
    }
}

struct Scan<'a, 'sink> {
    cfg: &'a ProjectCacheProbe,
    plan: Plan<'a>,
    root: &'a Path,
    walker: Walker<'a, 'sink>,
    now: SystemTime,
    limit: usize,
    top: BinaryHeap<Reverse<Candidate>>,
    matched: usize,
    eligible: usize,
    ordinal: usize,
    selected: u64,
}

pub type Watch = Box<dyn maint_core::pal::cache::DirectoryWatch>;

fn invalid(msg: &str) -> MaintError {
    MaintError::InvalidConfig(msg.to_owned())
}

/// A caller can select one existing policy root by index, never set a path.
pub fn inspect(
    policy: &Policy,
    root_index: usize,
    limit: usize,
    ctx: &ExecutionContext<'_>,
) -> Result<Report> {
    if limit > MAX_CACHE_ROWS {
        return Err(invalid("invalid project_caches limit"));
    }
    observe(policy, root_index, limit, ctx, false).map(|(report, _)| report)
}

/// A watch is usable only for a complete scan without intervening changes.
pub fn observe(
    policy: &Policy,
    root_index: usize,
    limit: usize,
    ctx: &ExecutionContext<'_>,
    watch: bool,
) -> Result<(Report, Option<Watch>)> {
    observe_selected(policy, root_index, limit, ctx, watch, u64::MAX)
}

pub fn observe_selected(
    policy: &Policy,
    root_index: usize,
    limit: usize,
    ctx: &ExecutionContext<'_>,
    watch: bool,
    selected: u64,
) -> Result<(Report, Option<Watch>)> {
    let start = Instant::now();
    ctx.check_cancelled("project_caches")?;
    let cfg = policy
        .project_cache_probe
        .as_ref()
        .ok_or_else(|| invalid("project_cache_probe is not configured"))?;
    cfg.validate()?;
    if !(1..=cfg.snapshot_rows.max(MAX_CACHE_ROWS)).contains(&limit) {
        return Err(invalid("invalid project_caches limit"));
    }
    let (root, mut walker) = prepare(policy, root_index, cfg, ctx, start)?;
    walker.configure(&root, cfg, watch);
    let mut scan = Scan {
        cfg,
        root: &root,
        plan: Plan::compile(cfg, selected),
        selected,
        walker,
        now: SystemTime::now(),
        limit,
        top: BinaryHeap::new(),
        matched: 0,
        eligible: 0,
        ordinal: 0,
    };
    scan.discover(&root, 0);
    ctx.check_cancelled("project_caches")?;
    let Scan {
        mut walker,
        top,
        matched,
        eligible,
        ..
    } = scan;
    let watch = walker.finish_watch();
    let report = Report {
        read_only: true,
        root_index,
        complete: walker.stop.is_none() && walker.skipped.incomplete == 0,
        stopped_by: walker.stop,
        entries_visited: walker.visited,
        directories_read: walker.dirs,
        matched_projects: matched,
        eligible_count: eligible,
        truncated: eligible > limit,
        elapsed_micros: u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
        budget_bytes: cfg.memory_budget_kib * 1024 - walker.remaining,
        skipped: walker.skipped,
        items: top.into_sorted_vec().into_iter().map(|v| v.0).collect(),
    };
    Ok((report, watch))
}

/// Revalidate the root even when a snapshot is retained in memory.
pub fn validated_root(
    policy: &Policy,
    index: usize,
    ctx: &ExecutionContext<'_>,
) -> Result<PathBuf> {
    let cfg = policy
        .project_cache_probe
        .as_ref()
        .ok_or_else(|| invalid("project_cache_probe is not configured"))?;
    cfg.validate()?;
    prepare(policy, index, cfg, ctx, Instant::now()).map(|(root, _)| root)
}

fn prepare<'a, 'sink>(
    policy: &Policy,
    root_index: usize,
    cfg: &ProjectCacheProbe,
    ctx: &'a ExecutionContext<'sink>,
    start: Instant,
) -> Result<(PathBuf, Walker<'a, 'sink>)> {
    let (root, protected) = code_root(policy, root_index)?;
    let walker = Walker::new(
        ctx,
        protected,
        cfg.max_entries,
        start + Duration::from_millis(cfg.timeout_ms),
    );
    if !walker.root_allowed(&root) {
        return Err(invalid("project root is protected, linked or unavailable"));
    }
    Ok((root, walker))
}

impl Scan<'_, '_> {
    fn discover(&mut self, dir: &Path, depth: usize) {
        let mut found = 0u64;
        let mut guarded = 0u64;
        let mut dependencies = [0u8; MAX_RULES];
        let mut markers = [None; MAX_RULES];
        let mut dirs = Vec::new();
        let Some(stream) = self.walker.open(dir) else {
            return;
        };
        for entry in stream {
            let Some(entry) = self.walker.entry(entry) else {
                return;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                self.walker.skipped.incomplete += 1;
                return;
            };
            let signal = self.plan.signals.get(name);
            if !self.plan.guards.is_empty() {
                if name.bytes().any(|b| b.is_ascii_uppercase()) {
                    guarded |= self
                        .plan
                        .guards
                        .get(&name.to_ascii_lowercase())
                        .copied()
                        .unwrap_or_default();
                } else {
                    guarded |= self.plan.guards.get(name).copied().unwrap_or_default();
                }
            }
            let Ok(kind) = entry.file_type() else {
                self.walker.skipped.incomplete += 1;
                return;
            };
            if kind.is_symlink() {
                self.walker.skipped.links += 1;
                continue;
            }
            if kind.is_dir() {
                if self
                    .cfg
                    .exclude_dirs
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(name))
                {
                    self.walker.skipped.excluded += 1;
                    continue;
                }
                if !self.walker.charge_name(name) {
                    return;
                }
                dirs.push(name.to_owned());
            } else if kind.is_file()
                && let Some(sig) = signal
                && self.walker.regular(&entry.path())
            {
                let mut required = sig.dependencies;
                if required != 0 {
                    let Ok(meta) = entry.metadata() else {
                        self.walker.skipped.incomplete += 1;
                        return;
                    };
                    let Ok(modified) = meta.modified() else {
                        self.walker.skipped.incomplete += 1;
                        return;
                    };
                    self.walker.check_watch_alias(&meta);
                    let days = self
                        .now
                        .duration_since(modified)
                        .unwrap_or_default()
                        .as_secs()
                        / walk::SECONDS_PER_DAY;
                    while required != 0 {
                        let i = required.trailing_zeros() as usize;
                        if days >= u64::from(self.cfg.rules[i].idle_days) {
                            dependencies[i] += 1;
                        }
                        required &= required - 1;
                    }
                }
                let mut mask = sig.markers;
                while mask != 0 {
                    let i = mask.trailing_zeros() as usize;
                    if let Some(m) = self.cfg.rules[i].markers.iter().find(|s| *s == name) {
                        markers[i] = Some(markers[i].map_or(m.as_str(), |old: &str| old.min(m)));
                    }
                    mask &= mask - 1;
                }
                found |= sig.markers;
            }
        }
        if found != 0 {
            self.matched += 1
        }
        dirs.sort_unstable();
        for name in dirs {
            if !self.walker.running() {
                break;
            }
            let path = dir.join(&name);
            if let Some(&id) = self.plan.outputs.get(name.as_str()) {
                if self.selected & (1 << id) == 0 {
                    self.walker.skipped.excluded += 1;
                    continue;
                }
                if guarded & (1 << id) != 0 {
                    self.walker.skipped.guarded += 1;
                    continue;
                }
                let Some(marker) = markers[id] else {
                    self.walker.skipped.missing_evidence += 1;
                    continue;
                };
                if usize::from(dependencies[id]) != self.cfg.rules[id].dependency_files.len() {
                    self.walker.skipped.dependency += 1;
                    continue;
                }
                self.artifact(&path, &self.cfg.rules[id], marker);
            } else if depth < self.cfg.max_depth {
                self.discover(&path, depth + 1);
            } else {
                self.walker.skipped.excluded += 1;
            }
        }
    }

    fn artifact(&mut self, path: &Path, rule: &CacheRule, marker: &str) {
        if let Some(parts) = &rule.partition_dir {
            if !self.walker.allowed_tree(path) {
                return;
            }
            let mut dir = path.to_owned();
            for part in parts.split('/') {
                let Some(children) = self.walker.children(&dir, rule, dir == path) else {
                    return;
                };
                if !children.iter().any(|child| child == part) {
                    self.walker.skipped.missing_evidence += 1;
                    return;
                }
                dir.push(part);
            }
            let Some(children) = self.walker.children(&dir, rule, false) else {
                return;
            };
            for child in children {
                if !self.walker.running() {
                    break;
                }
                self.measure(&dir.join(child), rule, marker, false);
            }
        } else {
            self.measure(path, rule, marker, true)
        }
    }
    fn measure(&mut self, path: &Path, rule: &CacheRule, marker: &str, verify: bool) {
        let unit = self.ordinal;
        self.ordinal += 1;
        self.walker.unit = Some(unit);
        let measured = self.walker.measure(path, rule, self.now, verify);
        self.walker.unit = None;
        let Some(total) = measured else {
            return;
        };
        let Ok(rel) = path.strip_prefix(self.root) else {
            return;
        };
        let Some(rel) = rel.to_str() else {
            self.walker.skipped.incomplete += 1;
            return;
        };
        if rel.len() > 1024 || rel.chars().any(char::is_control) {
            self.walker.skipped.incomplete += 1;
            return;
        }
        self.eligible += 1;
        if self.top.len() == self.limit
            && self
                .top
                .peek()
                .is_some_and(|smallest| smallest.0.logical_bytes > total.bytes)
        {
            return;
        }
        let candidate = Candidate {
            unit,
            unique_bytes: total.unique,
            path: rel.replace(std::path::MAIN_SEPARATOR, "/"),
            logical_bytes: total.bytes,
            files: total.files,
            idle_days: total.days,
            rule_id: rule.id.clone(),
            marker: marker.to_owned(),
            evidence_files: rule.evidence_files.clone(),
        };
        if !self.walker.charge(candidate.charge_bytes()) {
            return;
        }
        self.top.push(Reverse(candidate));
        if self.top.len() > self.limit {
            self.top.pop();
        }
    }
}

pub(crate) fn code_root(policy: &Policy, root_index: usize) -> Result<(PathBuf, PathPrefixTrie)> {
    let raw = policy
        .code_roots
        .get(root_index)
        .ok_or_else(|| invalid("rootIndex must select a configured code_roots entry"))?;
    let root = PathBuf::from(expand_env_vars(raw.trim()));
    if !root.is_absolute()
        || root.parent().is_none()
        || root.components().any(|c| matches!(c, Component::ParentDir))
        || root.components().any(
            |c| matches!(c,Component::Prefix(p) if !matches!(p.kind(),std::path::Prefix::Disk(_))),
        )
        || root.to_string_lossy().starts_with(r"\\")
        || root.to_string_lossy().starts_with("//")
        || maint_core::rules::is_shallow_system_root(&root)
    {
        return Err(invalid("project cache probe requires a local project root"));
    }
    let mut prefixes = policy.protected_prefixes.clone();
    prefixes.extend_from_slice(&policy.autogc.gc_protected_roots);
    Ok((root, PathPrefixTrie::compile(&prefixes)))
}
