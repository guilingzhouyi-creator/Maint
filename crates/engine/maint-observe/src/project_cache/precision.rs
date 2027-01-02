//! Budgeted, unit-local physical identity accounting. An alias outside the unit
//! is shared storage. Never credit it to an individual project or partition.
use super::{
    ProjectCacheProbe, Watch,
    walk::{Total, Walker},
};
use maint_core::{
    FastHashMap,
    pal::cache::{ActivityBudget, FileKey},
    platform_ports,
};
use std::{fs::Metadata, path::Path};

pub(super) type SharedLinks = FastHashMap<FileKey, (u64, u64)>;
const LINK_CHARGE: usize = 96;
const MAX_ACTIVITY_ENTRIES: usize = 32_768;

impl Walker<'_, '_> {
    pub fn configure(&mut self, root: &Path, cfg: &ProjectCacheProbe, watch: bool) {
        self.remaining = cfg.memory_budget_kib * 1024;
        self.check_links = cfg.check_links || cfg.check_active;
        let fs = platform_ports().fs_volume;
        if cfg.check_active {
            let max_entries = (self.remaining / 2 / LINK_CHARGE).min(MAX_ACTIVITY_ENTRIES);
            self.charge(max_entries * LINK_CHARGE);
            self.activity = fs.file_activity(ActivityBudget {
                deadline: self.deadline,
                max_entries,
            });
            if self.activity.is_none() {
                self.stop = Some("activityUnavailable");
            }
        } else if watch && cfg.watch_ttl_ms != 0 {
            self.watch_limit = cfg.max_watch_dirs;
            let allow_inc = cfg.check_links
                || fs.supports_cheap_file_links()
                || cfg.watch_alias_policy
                    == maint_core::config::policy::project_cache::WatchAliasPolicy::VerifyDirtyUnit;
            self.watch = fs.directory_watch_for_mode(root, allow_inc);
        }
    }

    pub fn check_watch_alias(&mut self, entry: &std::fs::DirEntry, meta: &Metadata) {
        let fs = platform_ports().fs_volume;
        if self.watch.is_some() && fs.cheap_file_links(meta).is_some_and(|id| id.count != 1) {
            self.has_alias = true;
            self.watch = None;
            return;
        }
        if self.refreshing {
            let link_count = fs.cheap_file_links(meta).map(|id| id.count).or_else(|| {
                self.verify_dirty_alias
                    .then(|| fs.file_links(&entry.path(), meta).map(|id| id.count))
                    .flatten()
            });
            if link_count.is_some_and(|c| c != 1)
                || (self.verify_dirty_alias && link_count.is_none())
            {
                self.has_alias = true;
                self.watch = None;
            }
        }
    }

    pub fn finish_watch(&mut self) -> Option<Watch> {
        let mut watch = self.watch.take()?;
        if !watch.unchanged() {
            self.stop.get_or_insert("changedDuringScan");
            return None;
        }
        Some(watch)
    }

    // Conservative cumulative allocation budget, independent of allocator RSS.
    pub fn charge(&mut self, n: usize) -> bool {
        if let Some(next) = self.remaining.checked_sub(n) {
            self.remaining = next;
            true
        } else {
            self.stop.get_or_insert("memoryBudget");
            false
        }
    }
    pub fn charge_name(&mut self, name: &str) -> bool {
        self.charge(name.len() + 2 * std::mem::size_of::<String>())
    }

    pub fn account(
        &mut self,
        entry: &std::fs::DirEntry,
        meta: &Metadata,
        links: &mut SharedLinks,
        total: &mut Total,
    ) -> Option<()> {
        let fs = platform_ports().fs_volume;
        let path = std::cell::OnceCell::new();
        let resolve = || path.get_or_init(|| entry.path()).as_path();
        let Some(identity) = fs
            .cheap_file_links(meta)
            .or_else(|| fs.file_links(resolve(), meta))
        else {
            self.skipped.incomplete += 1;
            return None;
        };
        if let Some(activity) = &self.activity {
            match activity.busy(resolve(), identity.key) {
                Some(false) => (),
                Some(true) => {
                    self.skipped.active += 1;
                    return None;
                }
                None => {
                    self.skipped.incomplete += 1;
                    return None;
                }
            }
        }
        if identity.count == 0 {
            self.skipped.incomplete += 1;
            return None;
        }
        if identity.count > 1 {
            // An alias outside a watched directory can mutate the same inode.
            self.has_alias = true;
            self.watch = None;
            if let Some((count, remaining)) = links.get_mut(&identity.key) {
                if *count != identity.count || *remaining == 0 {
                    self.skipped.incomplete += 1;
                    return None;
                }
                *remaining -= 1;
                return Some(());
            }
            if !self.charge(LINK_CHARGE) {
                return None;
            }
            links.insert(identity.key, (identity.count, identity.count - 1));
        }
        let unique = total.unique.as_mut()?;
        *unique = unique.checked_add(meta.len()).or_else(|| {
            self.skipped.incomplete += 1;
            None
        })?;
        Some(())
    }
}
