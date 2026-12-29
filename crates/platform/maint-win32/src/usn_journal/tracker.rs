use super::{
    RefsDirWatcher, UsnJournalHead, open_volume_handle, query_ntfs_usn_head_with_handle,
    usn_reader::read_usn_dirty_parents_on_handle,
};
use crate::handles::OwnedWinHandle as OwnedVolHandle;
use maint_core::{FastHashMap, FastHashSet};
use windows_sys::Win32::Foundation::HANDLE;

/// Snapshot of system USN head, sticky dirty directory prefixes, and drained lock-free kernel events.
#[derive(Debug, Clone, Default)]
pub struct UsnTelemetryBatch {
    pub usn_journal: Option<UsnJournalHead>,
    pub dirty_prefixes: Vec<String>,
    pub ring_drained: usize,
    pub last_event_kind: Option<&'static str>,
    pub last_event_qpc: u64,
}

/// Stateful NTFS USN + ReFS `ReadDirectoryChangesW` sticky dirty-prefix tracker for system daemons and scans.
pub struct UsnDirtyTracker {
    prev_heads: FastHashMap<String, UsnJournalHead>,
    vol_handles: FastHashMap<String, OwnedVolHandle>,
    frn_cache: FastHashMap<(u8, u64), String>,
    refs_watchers: Vec<(String, RefsDirWatcher)>,
    #[doc(hidden)]
    pub sticky_dirty_prefixes: std::collections::VecDeque<(String, u8)>,
    sticky_dirty_set: FastHashSet<String>,
    noise_substrings: Vec<String>,
    ring: crate::event_ring::LockFreeRing<crate::event_ring::KernelEventSample, 64>,
    _pnp_watcher: Option<crate::pnp_watch::DiskInterfaceWatcher>,
    pnp_gen: u64,
    cached_vols: Vec<crate::filesystem_ntfs::VolumeSpaceInfo>,
    cached_vols_at: Option<std::time::Instant>,
}

impl Default for UsnDirtyTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Collapse ephemeral numeric leaf folders (e.g. `...\steps\4089`) to their parent directory
/// so `systemUsnDirtyPrefixes` stays compact and avoids flooding snapshots with transient IDs.
#[must_use]
pub fn collapse_transient_dirty_prefix(raw: &str) -> String {
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let Some((parent, leaf)) = trimmed.rsplit_once(['\\', '/']) else {
        return raw.to_owned();
    };
    let leaf_is_digits = !leaf.is_empty() && leaf.bytes().all(|b| b.is_ascii_digit());
    if !leaf_is_digits {
        return trimmed.to_owned();
    }
    let parent_leaf = parent
        .rsplit_once(['\\', '/'])
        .map_or(parent, |(_, s)| s)
        .to_ascii_lowercase();
    if matches!(parent_leaf.as_str(), "steps" | "chunks" | "cache") {
        parent.to_owned()
    } else {
        trimmed.to_owned()
    }
}

impl UsnDirtyTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            prev_heads: FastHashMap::default(),
            vol_handles: FastHashMap::default(),
            frn_cache: FastHashMap::default(),
            refs_watchers: Vec::new(),
            sticky_dirty_prefixes: std::collections::VecDeque::with_capacity(64),
            sticky_dirty_set: Default::default(),
            noise_substrings: crate::constants::WIN32_USN_NOISE_SUBSTRINGS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            ring: crate::event_ring::LockFreeRing::new(),
            _pnp_watcher: crate::pnp_watch::DiskInterfaceWatcher::register(),
            pnp_gen: crate::pnp_watch::disk_interface_generation(),
            cached_vols: Vec::new(),
            cached_vols_at: None,
        }
    }

    fn get_or_open_vol_handle(&mut self, drv: &str) -> Option<HANDLE> {
        if let Some(h) = self.vol_handles.get(drv) {
            return Some(h.0);
        }
        let h = open_volume_handle(drv)?;
        self.vol_handles.insert(drv.to_owned(), OwnedVolHandle(h));
        Some(h)
    }

    /// Snapshot first active `RefsDirWatcher` raw event handle (`isize`) for event-driven daemon sleep.
    #[must_use]
    pub fn refs_wait_handles(&self) -> Vec<isize> {
        self.refs_watchers
            .iter()
            .map(|(_, w)| w.event_handle_raw())
            .collect()
    }

    /// Replace transient USN dirty-prefix filter substrings (pre-lowercased tokens).
    pub fn set_noise_substrings(&mut self, patterns: Vec<String>) {
        self.noise_substrings = patterns
            .into_iter()
            .filter_map(|p| {
                let t = p.trim();
                (!t.is_empty()).then(|| t.to_ascii_lowercase())
            })
            .collect();
    }

    fn is_transient_noise_path(&self, lower_path: &str) -> bool {
        self.noise_substrings
            .iter()
            .any(|pat| !pat.is_empty() && lower_path.contains(pat.as_str()))
    }

    #[doc(hidden)]
    pub fn push_dirty_prefix(&mut self, prefix: String) -> bool {
        let collapsed = collapse_transient_dirty_prefix(&prefix);
        let p_low = collapsed.to_ascii_lowercase();
        if self.is_transient_noise_path(&p_low) {
            return false;
        }
        if self.sticky_dirty_set.contains(&p_low) {
            if let Some((_, ttl)) = self
                .sticky_dirty_prefixes
                .iter_mut()
                .find(|(x, _)| x.eq_ignore_ascii_case(&collapsed))
            {
                *ttl = 4;
            }
            return true;
        }
        // Skip child prefixes already covered by a tracked parent directory.
        let p_bytes = p_low.as_bytes();
        if self.sticky_dirty_set.iter().any(|parent| {
            let par = parent.trim_end_matches('\\');
            p_low.starts_with(par) && p_bytes.get(par.len()) == Some(&b'\\')
        }) {
            return false;
        }
        // Evict more-specific children when a broader parent directory becomes dirty.
        let child_pfx = format!("{}\\", p_low.trim_end_matches('\\'));
        self.sticky_dirty_prefixes.retain(|(existing, _)| {
            let e_low = existing.to_ascii_lowercase();
            if e_low.starts_with(&child_pfx) {
                self.sticky_dirty_set.remove(&e_low);
                false
            } else {
                true
            }
        });
        if self.sticky_dirty_prefixes.len() >= 64
            && let Some((old_p, _)) = self.sticky_dirty_prefixes.pop_front()
        {
            self.sticky_dirty_set.remove(&old_p.to_ascii_lowercase());
        }
        self.sticky_dirty_set.insert(p_low);
        self.sticky_dirty_prefixes.push_back((collapsed, 4));
        true
    }

    pub fn ensure_refs_watchers(&mut self, vols: &[crate::filesystem_ntfs::VolumeSpaceInfo]) {
        let desired: Vec<String> = vols
            .iter()
            .filter(|v| v.fs.eq_ignore_ascii_case("refs"))
            .map(|v| v.drive.clone())
            .collect();
        self.refs_watchers
            .retain(|(drv, _)| desired.iter().any(|d| d.eq_ignore_ascii_case(drv)));
        for drv in desired {
            if !self
                .refs_watchers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(&drv))
            {
                let root = std::path::Path::new(&drv);
                if let Some(w) = RefsDirWatcher::start(root) {
                    self.refs_watchers.push((drv, w));
                }
            }
        }
    }

    pub fn record_event(&mut self, kind: crate::event_ring::KernelEventKind, count_or_pid: u32) {
        let _ = self
            .ring
            .try_push(crate::event_ring::KernelEventSample::now(
                kind,
                count_or_pid,
            ));
    }

    pub fn drain_telemetry(&mut self) -> (usize, Option<&'static str>, u64) {
        let (n, last) = self.ring.drain_count_and_last(64);
        let kind_str = last.map(|ev| match ev.kind {
            crate::event_ring::KernelEventKind::UsnDirtyTick => "UsnDirtyTick",
            crate::event_ring::KernelEventKind::ProcessSample => "ProcessSample",
            crate::event_ring::KernelEventKind::ConfigHotReload => "ConfigHotReload",
            crate::event_ring::KernelEventKind::BridgeRestart => "BridgeRestart",
        });
        (n, kind_str, last.map_or(0, |ev| ev.qpc_ticks))
    }

    pub fn collect(&mut self, sys_drive: &str) -> UsnTelemetryBatch {
        let (batch, _) = self.collect_with_delta(sys_drive);
        batch
    }

    pub fn collect_with_delta(&mut self, sys_drive: &str) -> (UsnTelemetryBatch, bool) {
        const VOL_REFRESH_TTL_SEC: u64 = 300;
        let cur_pnp = crate::pnp_watch::disk_interface_generation();
        let need_vols = self.cached_vols.is_empty()
            || cur_pnp != self.pnp_gen
            || self
                .cached_vols_at
                .is_none_or(|t| t.elapsed().as_secs() >= VOL_REFRESH_TTL_SEC);
        if need_vols {
            let fresh = crate::filesystem_ntfs::query_fixed_volumes();
            self.ensure_refs_watchers(&fresh);
            self.cached_vols = fresh;
            self.cached_vols_at = Some(std::time::Instant::now());
            self.pnp_gen = cur_pnp;
        }
        let fixed_ntfs: Vec<String> = {
            let mut list: Vec<String> = self
                .cached_vols
                .iter()
                .filter(|v| v.fs.eq_ignore_ascii_case("ntfs"))
                .map(|v| v.drive.clone())
                .collect();
            if list.is_empty() {
                list.push(sys_drive.to_owned());
            }
            list
        };
        let mut newly_dirty: Vec<String> = Vec::new();
        let mut any_wrap_or_dirty = false;
        let mut sys_head = None;
        for drv in fixed_ntfs {
            let Some(vol_h) = self.get_or_open_vol_handle(&drv) else {
                continue;
            };
            let cur = match query_ntfs_usn_head_with_handle(vol_h) {
                Some(h) => Some(h),
                None => {
                    self.vol_handles.remove(&drv);
                    self.get_or_open_vol_handle(&drv)
                        .and_then(query_ntfs_usn_head_with_handle)
                }
            };
            let Some(mut now_h) = cur else {
                continue;
            };
            if drv.eq_ignore_ascii_case(sys_drive) {
                sys_head = Some(now_h);
            }
            if let Some(prev) = self.prev_heads.get(&drv).copied() {
                if prev.journal_id != now_h.journal_id || now_h.lowest_valid_usn > prev.next_usn {
                    any_wrap_or_dirty = true;
                    newly_dirty.push(format!("{drv}\\"));
                } else if now_h.next_usn > prev.next_usn {
                    let drv_slot = drv.as_bytes().first().map_or(0, |b| b.to_ascii_uppercase());
                    let summary_opt = if let Some(vh) = self.vol_handles.get(&drv).map(|v| v.0) {
                        read_usn_dirty_parents_on_handle(
                            vh,
                            drv_slot,
                            now_h,
                            prev.next_usn,
                            now_h.journal_id,
                            4096,
                            Some(&mut self.frn_cache),
                        )
                    } else {
                        None
                    };
                    if let Some(summary) = summary_opt {
                        now_h.next_usn = summary.next_usn.max(prev.next_usn);
                        if summary.wrapped || summary.incomplete {
                            any_wrap_or_dirty = true;
                            newly_dirty.push(format!("{drv}\\"));
                        }
                        if !summary.dirty_paths.is_empty() {
                            newly_dirty.extend(summary.dirty_paths);
                        }
                        self.record_event(
                            crate::event_ring::KernelEventKind::UsnDirtyTick,
                            summary.records_read.min(u32::MAX as usize) as u32,
                        );
                    }
                }
            }
            self.prev_heads.insert(drv, now_h);
        }
        let mut refs_dirty_total = 0usize;
        for (_drv, watcher) in &mut self.refs_watchers {
            let refs_dirty = watcher.poll_dirty_prefixes(32);
            if !refs_dirty.is_empty() {
                refs_dirty_total = refs_dirty_total.saturating_add(refs_dirty.len());
                newly_dirty.extend(refs_dirty);
            }
        }
        if refs_dirty_total > 0 {
            self.record_event(
                crate::event_ring::KernelEventKind::UsnDirtyTick,
                refs_dirty_total.min(u32::MAX as usize) as u32,
            );
        }
        self.sticky_dirty_prefixes.retain_mut(|(prefix, ttl)| {
            *ttl = ttl.saturating_sub(1);
            if *ttl == 0 {
                self.sticky_dirty_set.remove(&prefix.to_ascii_lowercase());
                false
            } else {
                true
            }
        });
        for p in newly_dirty {
            if self.push_dirty_prefix(p) {
                any_wrap_or_dirty = true;
            }
        }
        let (ring_drained, last_event_kind, last_event_qpc) = self.drain_telemetry();
        let effective_head = self.prev_heads.get(sys_drive).copied().or(sys_head);
        let batch = UsnTelemetryBatch {
            usn_journal: effective_head,
            dirty_prefixes: self
                .sticky_dirty_prefixes
                .iter()
                .map(|(p, _)| p.clone())
                .collect(),
            ring_drained,
            last_event_kind,
            last_event_qpc,
        };
        (batch, any_wrap_or_dirty)
    }
}
