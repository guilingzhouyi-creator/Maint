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
pub(super) const ENTRY_LIMIT: &str = "maxEntries";
const MAX_UNIT_DEPTH: usize = 64;

// Retain only fields consumed by the unguarded file path. The serial
// identity path also keeps the original no-follow metadata on the stack.
pub(super) struct LeafSample {
    pub modified: SystemTime,
    pub bytes: u64,
}

pub(super) struct Total {
    pub bytes: u64,
    pub unique: Option<u64>,
    pub files: u64,
    pub days: u64,
}
// Worker slices borrow only the request flag. The caller retains the
// stream sink and checks it again before accepting each measurement.
#[derive(Clone, Copy)]
pub(super) enum Cancellation<'a, 'sink> {
    Request(&'a ExecutionContext<'sink>),
    #[cfg(feature = "rayon-pool")]
    Worker(&'a std::sync::atomic::AtomicBool),
}

impl<'a> Cancellation<'a, '_> {
    #[cfg(feature = "rayon-pool")]
    pub(super) fn flag(self) -> &'a std::sync::atomic::AtomicBool {
        match self {
            Self::Request(ctx) => &ctx.cancel,
            Self::Worker(flag) => flag,
        }
    }

    fn cancelled(self) -> bool {
        match self {
            Self::Request(ctx) => ctx.is_cancelled(),
            #[cfg(feature = "rayon-pool")]
            Self::Worker(flag) => flag.load(std::sync::atomic::Ordering::Acquire),
        }
    }
}

pub(super) struct Walker<'a, 'sink> {
    pub(super) cancel: Cancellation<'a, 'sink>,
    #[cfg(feature = "rayon-pool")]
    pub(super) batch: super::prefetch::Prefetch,
    pub(super) protected: std::sync::Arc<PathPrefixTrie>,
    pub(super) cap: usize,
    pub(super) deadline: Instant,
    pub(super) remaining: usize,
    pub(super) activity: Option<Box<dyn maint_core::pal::cache::FileActivity>>,
    pub(super) check_links: bool,
    pub(super) watch: Option<super::Watch>,
    pub(super) watch_limit: usize,
    pub(super) unit: Option<usize>,
    pub(super) refreshing: bool,
    pub(super) verify_dirty_alias: bool,
    pub(super) has_alias: bool,
    pub stop: Option<&'static str>,
    pub visited: usize,
    pub dirs: usize,
    pub skipped: Skipped,
}

impl<'a, 'sink> Walker<'a, 'sink> {
    pub fn new(
        cancel: Cancellation<'a, 'sink>,
        protected: std::sync::Arc<PathPrefixTrie>,
        cap: usize,
        deadline: Instant,
    ) -> Self {
        Self {
            cancel,
            #[cfg(feature = "rayon-pool")]
            batch: Default::default(),
            protected,
            cap,
            deadline,
            remaining: 0,
            activity: None,
            check_links: false,
            watch: None,
            watch_limit: 0,
            unit: None,
            refreshing: false,
            verify_dirty_alias: false,
            has_alias: false,
            stop: None,
            visited: 0,
            dirs: 0,
            skipped: Skipped::default(),
        }
    }
    pub fn running(&mut self) -> bool {
        if self.stop.is_none() && (Instant::now() >= self.deadline || self.cancel.cancelled()) {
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
    pub fn regular(&mut self, path: &Path) -> Option<fs::Metadata> {
        self.checked(path, fs::Metadata::is_file)
    }
    fn checked(
        &mut self,
        path: &Path,
        expected: fn(&fs::Metadata) -> bool,
    ) -> Option<fs::Metadata> {
        if self.protected.contains_or_is_descendant(path) {
            self.skipped.guarded += 1;
            return None;
        }
        self.metadata_after_guard(path, expected)
    }

    fn metadata_after_guard(
        &mut self,
        path: &Path,
        expected: fn(&fs::Metadata) -> bool,
    ) -> Option<fs::Metadata> {
        // A fresh no-follow sample supplies both the type and the timestamp.
        let meta = fs::symlink_metadata(path)
            .ok()
            .or_else(|| self.incomplete())?;
        if platform_ports()
            .fs_volume
            .path_metadata_is_link(path, &meta)
        {
            self.skipped.links += 1;
            return None;
        }
        if !expected(&meta) {
            return self.incomplete();
        }
        Some(meta)
    }
    pub fn open(&mut self, dir: &Path) -> Option<ReadDir> {
        if !self.running() {
            return None;
        }
        self.checked(dir, fs::Metadata::is_dir)?;
        self.open_checked(dir)
    }
    fn open_checked(&mut self, dir: &Path) -> Option<ReadDir> {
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
            self.stop = Some(ENTRY_LIMIT);
            return None;
        }
        if !self.running() {
            return None;
        }
        self.visited += 1;
        next.ok().or_else(|| self.incomplete())
    }
    pub fn children(
        &mut self,
        dir: &Path,
        rule: &CacheRule,
        verify: bool,
        required: Option<&str>,
    ) -> Option<Vec<String>> {
        let mut directories = Vec::new();
        let mut found = false;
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
                // An intermediate partition level needs just one membership bit.
                // Continue to the end to detect late guards and enumeration failures.
                if let Some(part) = required {
                    found |= part == name;
                    continue;
                }
                if !self.charge_name(&name) {
                    return None;
                }
                directories.push(name);
            } else if verify
                && ty.is_file()
                && rule.evidence_files.contains(&name)
                && self.regular(&entry.path()).is_some()
            {
                evidence += 1;
            }
        }
        if (required.is_some() && !found) || (verify && evidence != rule.evidence_files.len()) {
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
        // The immutable tree guard covers the directory itself, its ancestors
        // and its descendants. Do not probe the same trie again for this path.
        if !self.allowed_tree(dir) || !self.running() {
            return None;
        }
        let root_meta = self.metadata_after_guard(dir, fs::Metadata::is_dir)?;
        let mut total = Total {
            bytes: 0,
            unique: self.check_links.then_some(0),
            files: 0,
            days: u64::MAX,
        };
        let mut links = super::precision::SharedLinks::default();
        let cutoff = now.checked_sub(std::time::Duration::from_secs(
            u64::from(rule.idle_days) * SECONDS_PER_DAY,
        ));
        let mut newest = self.modified(root_meta.modified(), cutoff)?;
        let mut evidence = 0;
        // Keep one iterator per depth instead of one owned path per pending file.
        let mut stream = self.open_checked(dir)?;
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
        // Most units are flat. Allocate the parent stack only on descent.
        let mut parents = Vec::new();
        #[cfg(feature = "rayon-pool")]
        let parallel = self.start_run(!rule.protect_if_present.is_empty());
        #[cfg(feature = "rayon-pool")]
        let mut run = 0;
        loop {
            #[cfg(feature = "rayon-pool")]
            let next = if parallel && parents.is_empty() {
                self.next_batch(&mut stream, &mut run)
            } else {
                stream.next().map(|e| (e, None))
            };
            #[cfg(not(feature = "rayon-pool"))]
            let next = stream.next().map(|e| (e, None::<io::Result<LeafSample>>));
            let Some((next, sampled)) = next else {
                let Some(parent) = parents.pop() else { break };
                stream = parent;
                continue;
            };
            let entry = self.entry(next)?;
            let need_evidence =
                verify && parents.is_empty() && evidence < rule.evidence_files.len();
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
            let meta;
            let (bytes, observed) = if let Some(sample) = sampled {
                let leaf = sample.ok().or_else(|| self.incomplete())?;
                newest = newest.max(self.modified(Ok(leaf.modified), cutoff)?);
                (leaf.bytes, None)
            } else {
                meta = entry.metadata().ok().or_else(|| self.incomplete())?;
                if fs.entry_is_link(&entry, &meta) {
                    self.skipped.links += 1;
                    return None;
                }
                newest = newest.max(self.modified(meta.modified(), cutoff)?);
                if meta.is_dir() {
                    #[cfg(feature = "rayon-pool")]
                    {
                        run = 0;
                    }
                    if parents.len() >= MAX_UNIT_DEPTH {
                        return self.incomplete();
                    }
                    parents.push(stream);
                    stream = self.open(&entry.path())?;
                    continue;
                }
                if !meta.is_file() {
                    return self.incomplete();
                }
                (meta.len(), Some(&meta))
            };
            if rule.max_file_bytes.is_some_and(|max| bytes > max) {
                self.skipped.oversized += 1;
                return None;
            }
            if need_evidence
                && name.is_some_and(|n| rule.evidence_files.iter().any(|s| n == s.as_str()))
            {
                evidence += 1;
            }
            if let Some(meta) = observed {
                if self.check_links {
                    self.account(&entry, meta, &mut links, &mut total)?;
                } else {
                    self.check_watch_alias(&entry, meta);
                }
            }
            total.bytes = total
                .bytes
                .checked_add(bytes)
                .or_else(|| self.incomplete())?;
            total.files += 1;
            #[cfg(feature = "rayon-pool")]
            if parents.is_empty() {
                run += 1;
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
        // Min whole-day age equals the age of the latest entry. Round just once.
        total.days = now.duration_since(newest).unwrap_or_default().as_secs() / SECONDS_PER_DAY;
        Some(total)
    }
    fn modified(
        &mut self,
        time: io::Result<SystemTime>,
        cutoff: Option<SystemTime>,
    ) -> Option<SystemTime> {
        let modified = time.ok().or_else(|| self.incomplete())?;
        if cutoff.is_none_or(|limit| modified > limit) {
            self.skipped.recent += 1;
            return None;
        }
        Some(modified)
    }
}
