//! Filesystem boundary and request-local budget. An incomplete tree never
//! contributes bytes. Metadata is sampled without opening any file contents.
use super::{CacheRule, Skipped};
use maint_core::{ExecutionContext, PathPrefixTrie, platform_ports};
use std::{
    fs::{self, DirEntry, ReadDir},
    io,
    path::Path,
    time::{Instant, SystemTime},
};

pub(super) const SECONDS_PER_DAY: u64 = 86_400;
const MAX_UNIT_DEPTH: usize = 64;

pub(super) struct Total {
    pub bytes: u64,
    pub unique: Option<u64>,
    pub files: u64,
    pub days: u64,
}
pub(super) struct Walker<'a, 'sink> {
    ctx: &'a ExecutionContext<'sink>,
    protected: PathPrefixTrie,
    cap: usize,
    pub(super) deadline: Instant,
    pub(super) remaining: usize,
    pub(super) activity: Option<Box<dyn maint_core::pal::cache::FileActivity>>,
    pub(super) check_links: bool,
    pub(super) watch: Option<super::Watch>,
    pub(super) watch_limit: usize,
    pub(super) unit: Option<usize>,
    pub(super) has_alias: bool,
    pub stop: Option<&'static str>,
    pub visited: usize,
    pub dirs: usize,
    pub skipped: Skipped,
}

impl<'a, 'sink> Walker<'a, 'sink> {
    pub fn new(
        ctx: &'a ExecutionContext<'sink>,
        protected: PathPrefixTrie,
        cap: usize,
        deadline: Instant,
    ) -> Self {
        Self {
            ctx,
            protected,
            cap,
            deadline,
            remaining: 0,
            activity: None,
            check_links: false,
            watch: None,
            watch_limit: 0,
            unit: None,
            has_alias: false,
            stop: None,
            visited: 0,
            dirs: 0,
            skipped: Skipped::default(),
        }
    }
    pub fn running(&mut self) -> bool {
        if self.stop.is_none() && (Instant::now() >= self.deadline || self.ctx.is_cancelled()) {
            self.stop = Some("deadline");
        }
        self.stop.is_none()
    }
    pub fn root_allowed(&self, dir: &Path) -> bool {
        !self.protected.contains_or_is_descendant(dir)
            && dir.ancestors().all(|parent| {
                fs::symlink_metadata(parent).is_ok_and(|m| {
                    m.is_dir() && !platform_ports().fs_volume.path_metadata_is_link(parent, &m)
                })
            })
    }
    pub fn allowed_tree(&mut self, path: &Path) -> bool {
        if self.protected.contains_or_is_ancestor(path) {
            self.skipped.guarded += 1;
            return false;
        }
        true
    }
    pub fn regular(&mut self, path: &Path) -> bool {
        self.check_kind(path, fs::Metadata::is_file)
    }
    fn check_kind(&mut self, path: &Path, expected: fn(&fs::Metadata) -> bool) -> bool {
        if self.protected.contains_or_is_descendant(path) {
            self.skipped.guarded += 1;
            return false;
        }
        // An entry can disappear or change type between enumeration and use.
        let Ok(meta) = fs::symlink_metadata(path) else {
            self.skipped.incomplete += 1;
            return false;
        };
        if platform_ports()
            .fs_volume
            .path_metadata_is_link(path, &meta)
        {
            self.skipped.links += 1;
            return false;
        }
        if !expected(&meta) {
            self.skipped.incomplete += 1;
            return false;
        }
        true
    }
    pub fn open(&mut self, dir: &Path) -> Option<ReadDir> {
        if !self.running() || !self.check_kind(dir, fs::Metadata::is_dir) {
            return None;
        }
        if self.watch.is_some() && !self.charge(48) {
            return None;
        }
        if self
            .watch
            .as_mut()
            .is_some_and(|w| self.dirs >= self.watch_limit || !w.include(dir, self.unit))
        {
            self.watch = None;
        }
        let stream = fs::read_dir(dir).ok().or_else(|| self.incomplete())?;
        self.dirs += 1;
        Some(stream)
    }
    fn incomplete<T>(&mut self) -> Option<T> {
        self.skipped.incomplete += 1;
        None
    }
    pub fn entry(&mut self, next: io::Result<DirEntry>) -> Option<DirEntry> {
        if self.visited >= self.cap {
            self.stop = Some("maxEntries");
            return None;
        }
        if !self.running() {
            return None;
        }
        self.visited += 1;
        next.ok().or_else(|| self.incomplete())
    }
    pub fn children(&mut self, dir: &Path, rule: &CacheRule, verify: bool) -> Option<Vec<String>> {
        let mut directories = Vec::new();
        let mut evidence = 0;
        for entry in self.open(dir)? {
            let entry = self.entry(entry)?;
            let name = entry
                .file_name()
                .into_string()
                .ok()
                .or_else(|| self.incomplete())?;
            if rule
                .protect_if_present
                .iter()
                .any(|g| g.eq_ignore_ascii_case(&name))
            {
                self.skipped.guarded += 1;
                return None;
            }
            let ty = entry.file_type().ok().or_else(|| self.incomplete())?;
            if ty.is_symlink() {
                self.skipped.links += 1;
                continue;
            }
            if ty.is_dir() {
                if !self.charge_name(&name) {
                    return None;
                }
                directories.push(name);
            } else if verify
                && ty.is_file()
                && rule.evidence_files.contains(&name)
                && self.regular(&entry.path())
            {
                evidence += 1;
            }
        }
        if verify && evidence != rule.evidence_files.len() {
            self.skipped.missing_evidence += 1;
            return None;
        }
        directories.sort_unstable();
        Some(directories)
    }
    pub fn measure(
        &mut self,
        dir: &Path,
        rule: &CacheRule,
        now: SystemTime,
        verify: bool,
    ) -> Option<Total> {
        if self.protected.contains_or_is_ancestor(dir) {
            self.skipped.guarded += 1;
            return None;
        }
        let mut total = Total {
            bytes: 0,
            unique: self.check_links.then_some(0),
            files: 0,
            days: u64::MAX,
        };
        let root_meta = fs::symlink_metadata(dir)
            .ok()
            .or_else(|| self.incomplete())?;
        if platform_ports()
            .fs_volume
            .path_metadata_is_link(dir, &root_meta)
        {
            self.skipped.links += 1;
            return None;
        }
        if !root_meta.is_dir() {
            return self.incomplete();
        }
        let mut links = super::precision::SharedLinks::default();
        self.sample(&root_meta, now, rule, &mut total)?;
        let mut evidence = 0;
        // Keep one iterator per depth instead of one owned path per pending file.
        let stream = self.open(dir)?;
        // A missing sentinel can reject a wide tree before touching its leaves.
        // Register the watch first. Positive evidence still requires exact names
        // and regular files in the enumeration below (including on Windows).
        if verify
            && rule.evidence_files.iter().any(|file| {
                fs::symlink_metadata(dir.join(file))
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            })
        {
            self.skipped.missing_evidence += 1;
            return None;
        }
        let fs = platform_ports().fs_volume;
        let mut stack = vec![stream];
        while let Some(stream) = stack.last_mut() {
            let Some(next) = stream.next() else {
                stack.pop();
                continue;
            };
            let entry = self.entry(next)?;
            let need_evidence = verify && stack.len() == 1 && evidence < rule.evidence_files.len();
            let name =
                (need_evidence || !rule.protect_if_present.is_empty()).then(|| entry.file_name());
            if name.as_ref().is_some_and(|n| {
                rule.protect_if_present
                    .iter()
                    .any(|s| n.eq_ignore_ascii_case(std::ffi::OsStr::new(s)))
            }) {
                self.skipped.guarded += 1;
                return None;
            }
            let meta = entry.metadata().ok().or_else(|| self.incomplete())?;
            if fs.entry_is_link(&entry, &meta) {
                self.skipped.links += 1;
                return None;
            }
            self.sample(&meta, now, rule, &mut total)?;
            if meta.is_dir() {
                if stack.len() > MAX_UNIT_DEPTH {
                    return self.incomplete();
                }
                stack.push(self.open(&entry.path())?);
            } else if meta.is_file() {
                if rule.max_file_bytes.is_some_and(|max| meta.len() > max) {
                    self.skipped.oversized += 1;
                    return None;
                }
                if need_evidence
                    && name.is_some_and(|n| rule.evidence_files.iter().any(|s| n == s.as_str()))
                {
                    evidence += 1;
                }
                if self.check_links {
                    self.account(&entry, &meta, &mut links, &mut total)?;
                } else {
                    self.check_watch_alias(&meta);
                }
                total.bytes = total
                    .bytes
                    .checked_add(meta.len())
                    .or_else(|| self.incomplete())?;
                total.files += 1;
            } else {
                return self.incomplete();
            }
        }
        if verify && evidence != rule.evidence_files.len() {
            self.skipped.missing_evidence += 1;
            return None;
        }
        if links.values().any(|(_, remaining)| *remaining != 0) {
            self.skipped.shared += 1;
            return None;
        }
        if rule
            .min_files
            .is_some_and(|min| total.files < u64::from(min))
            || total.bytes == 0
            || total.unique.unwrap_or(total.bytes) < rule.min_bytes
        {
            self.skipped.below_minimum += 1;
            return None;
        }
        Some(total)
    }
    fn sample(
        &mut self,
        meta: &fs::Metadata,
        now: SystemTime,
        rule: &CacheRule,
        total: &mut Total,
    ) -> Option<()> {
        let modified = meta.modified().ok().or_else(|| self.incomplete())?;
        let age = now.duration_since(modified).unwrap_or_default().as_secs() / SECONDS_PER_DAY;
        if age < u64::from(rule.idle_days) {
            self.skipped.recent += 1;
            return None;
        }
        total.days = total.days.min(age);
        Some(())
    }
}
