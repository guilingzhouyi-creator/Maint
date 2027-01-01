//! Shared read-only discovery prefilter aligned with `executors::wof::compact_paths_lzx_detailed`.

use super::executors::LzxPolicyMatcher;
use maint_core::config::Policy;
use maint_win32::filesystem_ntfs::{is_file_locked, is_refs_volume_path};
use maint_win32::wof::{
    DEFAULT_LZX_MIN_BYTES, should_skip_lzx_file_with_extra, should_skip_wof_file_with_entropy,
    sqlite_has_active_sidecar,
};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

pub(crate) const DEFAULT_DISCOVERY_MAX_ENTROPY_SAMPLES: usize = 64;
pub(crate) const DEFAULT_DISCOVERY_MAX_ENTROPY_MS: u64 = 150;

pub(crate) struct WofDiscoveryPrefilter<'a> {
    matcher: LzxPolicyMatcher<'a>,
    out_dir: &'a Path,
    entropy_th: f64,
    skip_exts: &'a [String],
    max_entropy_samples: usize,
    max_entropy_ms: u64,
    samples_used: AtomicUsize,
    started: Instant,
}

impl<'a> WofDiscoveryPrefilter<'a> {
    pub(crate) fn new(policy: &'a Policy, main_dir: &Path, home: &Path, out_dir: &'a Path) -> Self {
        Self {
            matcher: LzxPolicyMatcher::new(policy, main_dir, home),
            out_dir,
            entropy_th: policy.autogc.resolved_wof_entropy_threshold(),
            skip_exts: &policy.autogc.wof_skip_extensions_extra,
            max_entropy_samples: DEFAULT_DISCOVERY_MAX_ENTROPY_SAMPLES,
            max_entropy_ms: DEFAULT_DISCOVERY_MAX_ENTROPY_MS,
            samples_used: AtomicUsize::new(0),
            started: Instant::now(),
        }
    }

    pub(crate) fn filter_paths_with_bytes(&self, paths: Vec<String>) -> (Vec<String>, u64) {
        if paths.is_empty() {
            return (paths, 0);
        }
        #[cfg(feature = "sqlite-sessions")]
        let skip_db = maint_sessions::catalog::open_sessions_catalog(self.out_dir).ok();
        #[cfg(not(feature = "sqlite-sessions"))]
        let _ = self.out_dir;

        let mut kept = Vec::with_capacity(paths.len());
        let mut total_bytes = 0u64;
        for raw in paths {
            let p = Path::new(&raw);
            let Ok(meta) = fs::symlink_metadata(p) else {
                continue;
            };
            if !meta.is_file() || maint_win32::metadata_is_reparse_or_symlink(&meta) {
                continue;
            }
            if is_refs_volume_path(p) || self.matcher.is_blocked(p) || is_file_locked(p) {
                continue;
            }
            let len = meta.len();
            let attrs = {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    meta.file_attributes()
                }
                #[cfg(not(windows))]
                {
                    0u32
                }
            };
            if should_skip_lzx_file_with_extra(p, len, attrs, DEFAULT_LZX_MIN_BYTES, self.skip_exts)
                || sqlite_has_active_sidecar(p)
            {
                continue;
            }
            #[cfg(feature = "sqlite-sessions")]
            if let Some(ref con) = skip_db {
                let mt_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .and_then(|d| i64::try_from(d.as_nanos()).ok())
                    .unwrap_or(0);
                let sz = i64::try_from(len).unwrap_or(0);
                if mt_ns > 0 && maint_sessions::catalog::is_wof_skip_cached(con, p, mt_ns, sz) {
                    continue;
                }
            }
            let within_budget = len >= 65_536
                && self.samples_used.load(Ordering::Relaxed) < self.max_entropy_samples
                && (self.started.elapsed().as_millis() as u64) < self.max_entropy_ms;
            if within_budget {
                self.samples_used.fetch_add(1, Ordering::Relaxed);
                if should_skip_wof_file_with_entropy(
                    p,
                    len,
                    attrs,
                    DEFAULT_LZX_MIN_BYTES,
                    Some(self.entropy_th),
                ) {
                    continue;
                }
            }
            total_bytes = total_bytes.saturating_add(len);
            kept.push(raw);
        }
        (kept, total_bytes)
    }
}
