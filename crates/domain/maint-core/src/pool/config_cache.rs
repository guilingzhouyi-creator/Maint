use super::PoolStats;
use crate::FastHashMap;
use crate::config::{
    AgentCatalogDoc, LoggingPolicy, Policy, load_agent_catalog_doc, local_overlay_path,
};
use crate::error::{MaintError, Result};
use crate::sync::sha256_hex_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

#[derive(Debug)]
pub struct CachedSnapshot<T> {
    pub value: Arc<T>,
    pub generation: u64,
    pub fingerprint: Arc<str>,
    pub loaded_from_lkg: bool,
    pub last_error: Option<Arc<str>>,
}

impl<T> Clone for CachedSnapshot<T> {
    fn clone(&self) -> Self {
        Self {
            value: Arc::clone(&self.value),
            generation: self.generation,
            fingerprint: Arc::clone(&self.fingerprint),
            loaded_from_lkg: self.loaded_from_lkg,
            last_error: self.last_error.as_ref().map(Arc::clone),
        }
    }
}

#[derive(Debug)]
struct CachedSnapshotEntry<T> {
    stat_sig: u128,
    last_access: AtomicU64,
    snapshot: CachedSnapshot<T>,
}

impl<T> Clone for CachedSnapshotEntry<T> {
    fn clone(&self) -> Self {
        Self {
            stat_sig: self.stat_sig,
            last_access: AtomicU64::new(self.last_access.load(Ordering::Relaxed)),
            snapshot: self.snapshot.clone(),
        }
    }
}

/// Non-generic multi-file stat fingerprint helper.
#[inline(never)]
#[must_use]
pub fn files_stat_sig(paths: &[&Path]) -> u128 {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    for p in paths {
        match fs::metadata(p) {
            Ok(m) => {
                let ns = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                hash = (hash ^ u128::from(m.len())).wrapping_mul(PRIME);
                hash = (hash ^ ns ^ 0xA5A5).wrapping_mul(PRIME);
            }
            Err(_) => {
                hash = (hash ^ 0x55AA_DEAD_BEEF).wrapping_mul(PRIME);
            }
        }
    }
    hash
}

#[inline(never)]
#[must_use]
fn files_content_sha(paths: &[&Path]) -> String {
    let mut out = String::with_capacity(paths.len() * 66);
    for (idx, p) in paths.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        if p.is_file() {
            match sha256_hex_file(p) {
                Ok((h, _)) => out.push_str(&h),
                Err(_) => out.push_str("none"),
            }
        } else {
            out.push_str("none");
        }
    }
    out
}

/// Generic bounded, Last-Known-Good safe hot-reload cache for typed JSON/config documents.
pub struct ConfigSnapshotCache<T> {
    entries: RwLock<FastHashMap<PathBuf, CachedSnapshotEntry<T>>>,
    max_entries: AtomicUsize,
    access_seq: AtomicU64,
    gen_floor: AtomicU64,
    hits: AtomicU64,
    reloads: AtomicU64,
    evictions: AtomicU64,
}

impl<T> ConfigSnapshotCache<T> {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: RwLock::new(FastHashMap::default()),
            max_entries: AtomicUsize::new(max_entries.max(4)),
            access_seq: AtomicU64::new(1),
            gen_floor: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn get_or_load_with(
        &self,
        key: &Path,
        watch_paths: &[&Path],
        bypass_stat: bool,
        loader: impl FnOnce() -> Result<T>,
    ) -> Result<CachedSnapshot<T>> {
        let stat_sig = files_stat_sig(watch_paths);
        if !bypass_stat
            && let Ok(guard) = self.entries.read()
            && let Some(ent) = guard.get(key)
            && ent.stat_sig == stat_sig
        {
            let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
            ent.last_access.store(seq, Ordering::Relaxed);
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(ent.snapshot.clone());
        }

        let content_fp = files_content_sha(watch_paths);
        let mut refresh_hit: Option<CachedSnapshot<T>> = None;
        if !bypass_stat {
            if let Ok(guard) = self.entries.read()
                && let Some(ent) = guard.get(key)
                && ent.snapshot.fingerprint.as_ref() == content_fp.as_str()
                && !ent.snapshot.loaded_from_lkg
            {
                refresh_hit = Some(ent.snapshot.clone());
            }
            if let Some(snap) = refresh_hit {
                if let Ok(mut wguard) = self.entries.write()
                    && let Some(ent) = wguard.get_mut(key)
                    && ent.snapshot.fingerprint.as_ref() == content_fp.as_str()
                    && !ent.snapshot.loaded_from_lkg
                {
                    ent.stat_sig = stat_sig;
                    let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
                    ent.last_access.store(seq, Ordering::Relaxed);
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(ent.snapshot.clone());
                }
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(snap);
            }
        }

        match loader() {
            Ok(parsed) => {
                self.reloads.fetch_add(1, Ordering::Relaxed);
                let mut guard = self
                    .entries
                    .write()
                    .map_err(|_| MaintError::InvalidConfig("config cache poisoned".to_owned()))?;
                let cap = self.max_entries.load(Ordering::Relaxed);
                if !guard.contains_key(key)
                    && guard.len() >= cap
                    && let Some(victim) = guard
                        .iter()
                        .min_by_key(|(_, e)| e.last_access.load(Ordering::Relaxed))
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&victim);
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                }
                let floor = self.gen_floor.load(Ordering::Relaxed);
                let prev_gen = guard
                    .get(key)
                    .map_or(floor, |prev| prev.snapshot.generation.max(floor));
                let next_gen = prev_gen.saturating_add(1);
                self.gen_floor.fetch_max(next_gen, Ordering::Relaxed);
                let snap = CachedSnapshot {
                    value: Arc::new(parsed),
                    generation: next_gen,
                    fingerprint: Arc::from(content_fp),
                    loaded_from_lkg: false,
                    last_error: None,
                };
                let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
                guard.insert(
                    key.to_path_buf(),
                    CachedSnapshotEntry {
                        stat_sig,
                        last_access: AtomicU64::new(seq),
                        snapshot: snap.clone(),
                    },
                );
                Ok(snap)
            }
            Err(err) => {
                if let Ok(mut guard) = self.entries.write()
                    && let Some(prev) = guard.get_mut(key)
                {
                    prev.stat_sig = stat_sig;
                    prev.snapshot.loaded_from_lkg = true;
                    prev.snapshot.last_error = Some(Arc::from(err.to_string()));
                    return Ok(prev.snapshot.clone());
                }
                Err(err)
            }
        }
    }

    pub fn invalidate(&self, key: &Path) {
        if let Ok(mut guard) = self.entries.write()
            && let Some(prev) = guard.remove(key)
        {
            self.gen_floor
                .fetch_max(prev.snapshot.generation, Ordering::Relaxed);
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.entries.read().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.reloads.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

impl<T> Default for ConfigSnapshotCache<T> {
    fn default() -> Self {
        Self::new(16)
    }
}

#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub policy: Arc<Policy>,
    pub generation: u64,
    pub fingerprint: Arc<str>,
    pub loaded_from_lkg: bool,
    pub last_error: Option<Arc<str>>,
}

/// Versioned, Last-Known-Good safe hot-reload pool for `<main_dir>\config\policy(.local).json`.
pub struct ConfigSnapshotPool {
    inner: ConfigSnapshotCache<Policy>,
}

impl ConfigSnapshotPool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: ConfigSnapshotCache::new(16),
        }
    }

    pub fn snapshot_for(&self, main_dir: &Path) -> Result<PolicySnapshot> {
        self.load_impl(main_dir, false)
    }

    pub fn force_reload(&self, main_dir: &Path) -> Result<PolicySnapshot> {
        self.load_impl(main_dir, true)
    }

    fn load_impl(&self, main_dir: &Path, bypass_stat: bool) -> Result<PolicySnapshot> {
        let hp = crate::HomePaths::new(main_dir);
        let base = hp.policy();
        let local = local_overlay_path(&base).unwrap_or_else(|| hp.policy_local());
        let snap = self.inner.get_or_load_with(
            main_dir,
            &[base.as_path(), local.as_path()],
            bypass_stat,
            || Policy::load_from_main_dir(main_dir),
        )?;
        Ok(PolicySnapshot {
            policy: snap.value,
            generation: snap.generation,
            fingerprint: snap.fingerprint,
            loaded_from_lkg: snap.loaded_from_lkg,
            last_error: snap.last_error,
        })
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        self.inner.stats()
    }

    pub fn invalidate(&self, main_dir: &Path) {
        self.inner.invalidate(main_dir);
    }
}

impl Default for ConfigSnapshotPool {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_POLICY_POOL: OnceLock<ConfigSnapshotPool> = OnceLock::new();
static GLOBAL_LOGGING_POLICY_CACHE: OnceLock<ConfigSnapshotCache<LoggingPolicy>> = OnceLock::new();
static GLOBAL_AGENT_CATALOG_CACHE: OnceLock<ConfigSnapshotCache<AgentCatalogDoc>> = OnceLock::new();

#[must_use]
pub fn global_policy_pool() -> &'static ConfigSnapshotPool {
    GLOBAL_POLICY_POOL.get_or_init(ConfigSnapshotPool::new)
}

#[must_use]
pub fn global_logging_policy_cache() -> &'static ConfigSnapshotCache<LoggingPolicy> {
    GLOBAL_LOGGING_POLICY_CACHE.get_or_init(|| ConfigSnapshotCache::new(8))
}

#[must_use]
pub fn global_agent_catalog_cache() -> &'static ConfigSnapshotCache<AgentCatalogDoc> {
    GLOBAL_AGENT_CATALOG_CACHE.get_or_init(|| ConfigSnapshotCache::new(8))
}

#[must_use]
#[inline(never)]
pub fn cached_logging_policy(main_dir: &Path) -> Arc<LoggingPolicy> {
    let hp = crate::config::HomePaths::new(main_dir);
    let lp_base = hp.logging_policy();
    let lp_local = hp.logging_policy_local();
    global_logging_policy_cache()
        .get_or_load_with(
            main_dir,
            &[lp_base.as_path(), lp_local.as_path()],
            false,
            || LoggingPolicy::load_layers(&lp_base, &lp_local),
        )
        .map(|s| s.value)
        .unwrap_or_else(|_| Arc::new(LoggingPolicy::default()))
}

#[inline(never)]
pub fn cached_agent_catalog(main_dir: &Path) -> Result<Arc<AgentCatalogDoc>> {
    let ov = crate::config::HomePaths::new(main_dir).catalog_overrides_local();
    global_agent_catalog_cache()
        .get_or_load_with(main_dir, &[ov.as_path()], false, || {
            load_agent_catalog_doc(Some(main_dir))
        })
        .map(|s| s.value)
}

#[must_use]
#[inline(never)]
pub fn aux_configs_sig(main_dir: &Path) -> u128 {
    let cfg_dir = main_dir.join(crate::config::catalog::DIR_CONFIG);
    let net_base = cfg_dir.join(crate::config::catalog::FILE_NETWORK_JSON);
    let net_local = cfg_dir.join(crate::config::catalog::FILE_NETWORK_LOCAL_JSON);
    let lp_base = cfg_dir.join(crate::config::catalog::FILE_LOGGING_POLICY_JSON);
    let lp_local = cfg_dir.join(crate::config::catalog::FILE_LOGGING_POLICY_LOCAL_JSON);
    let cat_ov = cfg_dir.join(crate::config::catalog::FILE_CATALOG_OVERRIDES_LOCAL_JSON);
    files_stat_sig(&[
        net_base.as_path(),
        net_local.as_path(),
        lp_base.as_path(),
        lp_local.as_path(),
        cat_ov.as_path(),
    ])
}

pub fn invalidate_aux_config_caches(main_dir: &Path) {
    global_logging_policy_cache().invalidate(main_dir);
    global_agent_catalog_cache().invalidate(main_dir);
}
