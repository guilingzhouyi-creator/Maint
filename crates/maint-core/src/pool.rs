//! Bounded kernel object, regex, buffer, and hot-reload configuration snapshot pools.

use crate::config::{
    load_agent_catalog_doc, local_overlay_path, AgentCatalogDoc, DnsDohConfig, ElevationRegistry,
    GovernanceMatrix, LoggingPolicy, Policy, PortsConfig,
};
use crate::error::{MaintError, Result};
use crate::sync::sha256_hex_file;
use crate::FastHashMap;
use regex::Regex;
use serde::Serialize;
use std::collections::VecDeque;
use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
}

/// Thread-safe bounded cache of compiled `Regex` instances keyed by raw pattern.
pub struct RegexPool {
    cache: RwLock<FastHashMap<String, Arc<Regex>>>,
    max_entries: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl RegexPool {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            cache: RwLock::new(FastHashMap::default()),
            max_entries: AtomicUsize::new(max_entries.max(8)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn set_max_entries(&self, cap: usize) {
        self.max_entries.store(cap.max(8), Ordering::Relaxed);
    }

    pub fn get_or_compile(&self, pattern: &str) -> Result<Arc<Regex>> {
        if let Ok(guard) = self.cache.read() {
            if let Some(hit) = guard.get(pattern) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Arc::clone(hit));
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let compiled = Arc::new(Regex::new(pattern)?);
        let cap = self.max_entries.load(Ordering::Relaxed);
        if let Ok(mut guard) = self.cache.write() {
            if let Some(existing) = guard.get(pattern) {
                return Ok(Arc::clone(existing));
            }
            if guard.len() >= cap {
                let drop_n = (cap / 2).max(1);
                let victim_keys: Vec<String> = guard.keys().take(drop_n).cloned().collect();
                let removed = victim_keys.len() as u64;
                for k in victim_keys {
                    guard.remove(&k);
                }
                self.evictions.fetch_add(removed, Ordering::Relaxed);
            }
            guard.insert(pattern.to_owned(), Arc::clone(&compiled));
        }
        Ok(compiled)
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.cache.read().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

static GLOBAL_REGEX_POOL: OnceLock<RegexPool> = OnceLock::new();

#[must_use]
pub fn global_regex_pool() -> &'static RegexPool {
    GLOBAL_REGEX_POOL.get_or_init(|| RegexPool::new(128))
}

/// Generic bounded RAII object pool reusing heap containers/buffers across threads without unsafe code.
pub struct ObjectPool<T: Default, F: Fn() -> T> {
    slots: Mutex<Vec<T>>,
    factory: F,
    reset: fn(&mut T),
    retain_check: fn(&T) -> bool,
    max_slots: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl<T: Default, F: Fn() -> T> ObjectPool<T, F> {
    #[must_use]
    pub fn new(
        max_slots: usize,
        factory: F,
        reset: fn(&mut T),
        retain_check: fn(&T) -> bool,
    ) -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            factory,
            reset,
            retain_check,
            max_slots: AtomicUsize::new(max_slots.max(1)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn set_max_slots(&self, max_slots: usize) {
        self.max_slots.store(max_slots.max(1), Ordering::Relaxed);
    }

    #[must_use]
    pub fn acquire(&self) -> PooledGuard<'_, T, F> {
        let reused = self.slots.lock().ok().and_then(|mut g| g.pop());
        let item = match reused {
            Some(mut v) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                (self.reset)(&mut v);
                v
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                (self.factory)()
            }
        };
        PooledGuard { pool: self, item }
    }

    fn recycle(&self, mut item: T) {
        if (self.retain_check)(&item) {
            (self.reset)(&mut item);
            let cap = self.max_slots.load(Ordering::Relaxed);
            if let Ok(mut g) = self.slots.lock() {
                if g.len() < cap {
                    g.push(item);
                    return;
                }
            }
        }
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.slots.lock().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

pub struct PooledGuard<'a, T: Default, F: Fn() -> T> {
    pool: &'a ObjectPool<T, F>,
    item: T,
}

impl<T: Default, F: Fn() -> T> Deref for PooledGuard<'_, T, F> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.item
    }
}

impl<T: Default, F: Fn() -> T> DerefMut for PooledGuard<'_, T, F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.item
    }
}

impl<T: Default, F: Fn() -> T> Drop for PooledGuard<'_, T, F> {
    fn drop(&mut self) {
        let returned = std::mem::take(&mut self.item);
        self.pool.recycle(returned);
    }
}

pub type PathVecPool = ObjectPool<Vec<PathBuf>, fn() -> Vec<PathBuf>>;

fn make_path_vec() -> Vec<PathBuf> {
    Vec::with_capacity(64)
}

fn reset_path_vec(v: &mut Vec<PathBuf>) {
    v.clear();
}

fn retain_path_vec(v: &Vec<PathBuf>) -> bool {
    v.capacity() <= 8192
}

static GLOBAL_PATH_VEC_POOL: OnceLock<PathVecPool> = OnceLock::new();

#[must_use]
pub fn global_path_vec_pool() -> &'static PathVecPool {
    GLOBAL_PATH_VEC_POOL
        .get_or_init(|| ObjectPool::new(16, make_path_vec, reset_path_vec, retain_path_vec))
}

pub type AlignedU64Pool = ObjectPool<Vec<u64>, fn() -> Vec<u64>>;
pub type U16ScratchPool = ObjectPool<Vec<u16>, fn() -> Vec<u16>>;

fn make_aligned_u64_vec() -> Vec<u64> {
    vec![0u64; 8192]
}

fn reset_aligned_u64_vec(v: &mut Vec<u64>) {
    if v.len() < 8192 {
        v.resize(8192, 0);
    }
}

fn retain_aligned_u64_vec(v: &Vec<u64>) -> bool {
    v.capacity() <= 262_144 // <= 2 MiB (covers 64 KiB dir scans and busy Win11 NT process slabs)
}

static GLOBAL_ALIGNED_U64_POOL: OnceLock<AlignedU64Pool> = OnceLock::new();

/// Shared 8-byte aligned kernel query slab pool (`64 KiB` base slot, up to `1 MiB` capacity retained).
#[must_use]
pub fn global_aligned_u64_pool() -> &'static AlignedU64Pool {
    GLOBAL_ALIGNED_U64_POOL.get_or_init(|| {
        ObjectPool::new(
            12,
            make_aligned_u64_vec,
            reset_aligned_u64_vec,
            retain_aligned_u64_vec,
        )
    })
}

fn make_u16_scratch() -> Vec<u16> {
    Vec::with_capacity(512)
}

fn reset_u16_scratch(v: &mut Vec<u16>) {
    v.clear();
}

fn retain_u16_scratch(v: &Vec<u16>) -> bool {
    v.capacity() <= 8192
}

static GLOBAL_U16_SCRATCH_POOL: OnceLock<U16ScratchPool> = OnceLock::new();

/// Shared reusable UTF-16 buffer pool for Win32 wide-string calls.
#[must_use]
pub fn global_u16_scratch_pool() -> &'static U16ScratchPool {
    GLOBAL_U16_SCRATCH_POOL.get_or_init(|| {
        ObjectPool::new(16, make_u16_scratch, reset_u16_scratch, retain_u16_scratch)
    })
}

pub struct ByteBufferPool {
    slots: Mutex<Vec<Vec<u8>>>,
    buf_capacity: usize,
    max_slots: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

pub struct PooledByteBuf<'a> {
    pool: &'a ByteBufferPool,
    buf: Option<Vec<u8>>,
}

impl Deref for PooledByteBuf<'_> {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        match self.buf.as_ref() {
            Some(v) => v,
            None => &EMPTY_VEC,
        }
    }
}

impl DerefMut for PooledByteBuf<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buf.get_or_insert_with(Vec::new)
    }
}

static EMPTY_VEC: Vec<u8> = Vec::new();

impl Drop for PooledByteBuf<'_> {
    fn drop(&mut self) {
        if let Some(mut v) = self.buf.take() {
            let cap_limit = self.pool.buf_capacity.saturating_mul(2);
            if v.capacity() <= cap_limit {
                if v.len() != self.pool.buf_capacity {
                    v.resize(self.pool.buf_capacity, 0);
                }
                let max_s = self.pool.max_slots.load(Ordering::Relaxed);
                if let Ok(mut g) = self.pool.slots.lock() {
                    if g.len() < max_s {
                        g.push(v);
                        return;
                    }
                }
            }
            self.pool.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl ByteBufferPool {
    #[must_use]
    pub fn new(buf_capacity: usize, max_slots: usize) -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            buf_capacity: buf_capacity.max(4096),
            max_slots: AtomicUsize::new(max_slots.max(1)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn set_max_slots(&self, max_slots: usize) {
        self.max_slots.store(max_slots.max(1), Ordering::Relaxed);
    }

    #[must_use]
    pub fn acquire(&self) -> PooledByteBuf<'_> {
        let reused = self.slots.lock().ok().and_then(|mut g| g.pop());
        let buf = match reused {
            Some(mut b) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                if b.len() != self.buf_capacity {
                    b.resize(self.buf_capacity, 0);
                }
                b
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                vec![0u8; self.buf_capacity]
            }
        };
        PooledByteBuf {
            pool: self,
            buf: Some(buf),
        }
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.slots.lock().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

static GLOBAL_IO_BUFFER_POOL: OnceLock<ByteBufferPool> = OnceLock::new();

#[must_use]
pub fn global_io_buffer_pool() -> &'static ByteBufferPool {
    GLOBAL_IO_BUFFER_POOL.get_or_init(|| ByteBufferPool::new(64 * 1024, 16))
}

#[derive(Debug)]
pub struct CachedSnapshot<T> {
    pub value: Arc<T>,
    pub generation: u64,
    pub fingerprint: String,
    pub loaded_from_lkg: bool,
    pub last_error: Option<String>,
}

impl<T> Clone for CachedSnapshot<T> {
    fn clone(&self) -> Self {
        Self {
            value: Arc::clone(&self.value),
            generation: self.generation,
            fingerprint: self.fingerprint.clone(),
            loaded_from_lkg: self.loaded_from_lkg,
            last_error: self.last_error.clone(),
        }
    }
}

#[derive(Debug)]
struct CachedSnapshotEntry<T> {
    stat_sig: u128,
    last_access: std::sync::atomic::AtomicU64,
    snapshot: CachedSnapshot<T>,
}

impl<T> Clone for CachedSnapshotEntry<T> {
    fn clone(&self) -> Self {
        Self {
            stat_sig: self.stat_sig,
            last_access: std::sync::atomic::AtomicU64::new(
                self.last_access.load(std::sync::atomic::Ordering::Relaxed),
            ),
            snapshot: self.snapshot.clone(),
        }
    }
}

/// Non-generic multi-file stat fingerprint helper (zero heap allocation, avoids monomorphization bloat).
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

/// Non-generic multi-file SHA-256 fingerprint helper.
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
        if !bypass_stat {
            if let Ok(guard) = self.entries.read() {
                if let Some(ent) = guard.get(key) {
                    if ent.stat_sig == stat_sig {
                        let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
                        ent.last_access.store(seq, Ordering::Relaxed);
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(ent.snapshot.clone());
                    }
                }
            }
        }

        let content_fp = files_content_sha(watch_paths);
        let mut refresh_hit: Option<CachedSnapshot<T>> = None;
        if !bypass_stat {
            if let Ok(guard) = self.entries.read() {
                if let Some(ent) = guard.get(key) {
                    if ent.snapshot.fingerprint == content_fp && !ent.snapshot.loaded_from_lkg {
                        refresh_hit = Some(ent.snapshot.clone());
                    }
                }
            }
            if let Some(snap) = refresh_hit {
                if let Ok(mut wguard) = self.entries.write() {
                    if let Some(ent) = wguard.get_mut(key) {
                        if ent.snapshot.fingerprint == content_fp && !ent.snapshot.loaded_from_lkg {
                            ent.stat_sig = stat_sig;
                            let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
                            ent.last_access.store(seq, Ordering::Relaxed);
                            self.hits.fetch_add(1, Ordering::Relaxed);
                            return Ok(ent.snapshot.clone());
                        }
                    }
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
                if !guard.contains_key(key) && guard.len() >= cap {
                    if let Some(victim) = guard
                        .iter()
                        .min_by_key(|(_, e)| e.last_access.load(Ordering::Relaxed))
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&victim);
                        self.evictions.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let next_gen = guard
                    .get(key)
                    .map_or(1, |prev| prev.snapshot.generation.saturating_add(1));
                let snap = CachedSnapshot {
                    value: Arc::new(parsed),
                    generation: next_gen,
                    fingerprint: content_fp,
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
                if let Ok(mut guard) = self.entries.write() {
                    if let Some(prev) = guard.get_mut(key) {
                        prev.stat_sig = stat_sig;
                        prev.snapshot.loaded_from_lkg = true;
                        prev.snapshot.last_error = Some(err.to_string());
                        return Ok(prev.snapshot.clone());
                    }
                }
                Err(err)
            }
        }
    }

    pub fn invalidate(&self, key: &Path) {
        if let Ok(mut guard) = self.entries.write() {
            if guard.remove(key).is_some() {
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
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
    pub fingerprint: String,
    pub loaded_from_lkg: bool,
    pub last_error: Option<String>,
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
        let base = main_dir.join(crate::config::catalog::REL_POLICY_JSON);
        let local = local_overlay_path(&base)
            .unwrap_or_else(|| main_dir.join(crate::config::catalog::REL_POLICY_LOCAL_JSON));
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
static GLOBAL_PORTS_CACHE: OnceLock<ConfigSnapshotCache<PortsConfig>> = OnceLock::new();
static GLOBAL_DOH_CACHE: OnceLock<ConfigSnapshotCache<DnsDohConfig>> = OnceLock::new();
static GLOBAL_GOVERNANCE_CACHE: OnceLock<ConfigSnapshotCache<GovernanceMatrix>> = OnceLock::new();
static GLOBAL_LOGGING_POLICY_CACHE: OnceLock<ConfigSnapshotCache<LoggingPolicy>> = OnceLock::new();
static GLOBAL_AGENT_CATALOG_CACHE: OnceLock<ConfigSnapshotCache<AgentCatalogDoc>> = OnceLock::new();
static GLOBAL_ELEVATION_REGISTRY_CACHE: OnceLock<ConfigSnapshotCache<ElevationRegistry>> =
    OnceLock::new();

#[must_use]
pub fn global_policy_pool() -> &'static ConfigSnapshotPool {
    GLOBAL_POLICY_POOL.get_or_init(ConfigSnapshotPool::new)
}

#[must_use]
pub fn global_ports_cache() -> &'static ConfigSnapshotCache<PortsConfig> {
    GLOBAL_PORTS_CACHE.get_or_init(|| ConfigSnapshotCache::new(8))
}

#[must_use]
pub fn global_doh_cache() -> &'static ConfigSnapshotCache<DnsDohConfig> {
    GLOBAL_DOH_CACHE.get_or_init(|| ConfigSnapshotCache::new(8))
}

#[must_use]
pub fn global_governance_cache() -> &'static ConfigSnapshotCache<GovernanceMatrix> {
    GLOBAL_GOVERNANCE_CACHE.get_or_init(|| ConfigSnapshotCache::new(8))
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
pub fn global_elevation_registry_cache() -> &'static ConfigSnapshotCache<ElevationRegistry> {
    GLOBAL_ELEVATION_REGISTRY_CACHE.get_or_init(|| ConfigSnapshotCache::new(8))
}

/// Stat+SHA256 cached loader for [`LoggingPolicy`], invalidating on `policy(.local).json` or `logging-policy(.local).json` changes.
#[must_use]
#[inline(never)]
pub fn cached_logging_policy(main_dir: &Path) -> Arc<LoggingPolicy> {
    let pol_base = main_dir.join(crate::config::catalog::REL_POLICY_JSON);
    let pol_local = local_overlay_path(&pol_base)
        .unwrap_or_else(|| main_dir.join(crate::config::catalog::REL_POLICY_LOCAL_JSON));
    let lp_base = main_dir
        .join(crate::config::catalog::DIR_CONFIG)
        .join(crate::config::catalog::FILE_LOGGING_POLICY_JSON);
    let lp_local = local_overlay_path(&lp_base).unwrap_or_else(|| {
        main_dir
            .join(crate::config::catalog::DIR_CONFIG)
            .join(crate::config::catalog::FILE_LOGGING_POLICY_LOCAL_JSON)
    });
    global_logging_policy_cache()
        .get_or_load_with(
            main_dir,
            &[
                pol_base.as_path(),
                pol_local.as_path(),
                lp_base.as_path(),
                lp_local.as_path(),
            ],
            false,
            || Ok(LoggingPolicy::load_or_default(main_dir)),
        )
        .map(|s| s.value)
        .unwrap_or_else(|_| Arc::new(LoggingPolicy::default()))
}

/// Compute a lightweight combined modification signature `(nanos)` for `ports.json` and `ports.local.json`.
#[must_use]
pub fn ports_file_sig(ports_path_or_dir: &Path) -> u128 {
    let base_p = if ports_path_or_dir
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || ports_path_or_dir.is_file()
    {
        ports_path_or_dir.to_path_buf()
    } else {
        ports_path_or_dir.join(crate::config::catalog::FILE_PORTS_JSON)
    };
    if let Some(local_p) = local_overlay_path(&base_p) {
        files_stat_sig(&[base_p.as_path(), local_p.as_path()])
    } else {
        files_stat_sig(&[base_p.as_path()])
    }
}

fn cached_overlay_file<T: Clone + Send + Sync + 'static>(
    cache: &ConfigSnapshotCache<T>,
    base_path: &Path,
    loader: impl FnOnce(&Path) -> Result<T>,
) -> Result<Arc<T>> {
    let local_p = local_overlay_path(base_path);
    if let Some(ref lp) = local_p {
        cache
            .get_or_load_with(base_path, &[base_path, lp.as_path()], false, || {
                loader(base_path)
            })
            .map(|s| s.value)
    } else {
        cache
            .get_or_load_with(base_path, &[base_path], false, || loader(base_path))
            .map(|s| s.value)
    }
}

/// Thin non-generic convenience loader for `ports(.local).json` using [`global_ports_cache`].
#[inline(never)]
pub fn cached_ports_config(ports_path: &Path) -> Result<Arc<PortsConfig>> {
    cached_overlay_file(global_ports_cache(), ports_path, PortsConfig::load)
}

/// Thin non-generic convenience loader for `dns-doh-config(.local).json` using [`global_doh_cache`].
#[inline(never)]
pub fn cached_doh_config(doh_path: &Path) -> Result<Arc<DnsDohConfig>> {
    cached_overlay_file(global_doh_cache(), doh_path, DnsDohConfig::load)
}

/// Thin non-generic convenience loader for `governance-matrix(.local).json` using [`global_governance_cache`].
#[inline(never)]
pub fn cached_governance_matrix(matrix_path: &Path) -> Result<Arc<GovernanceMatrix>> {
    cached_overlay_file(
        global_governance_cache(),
        matrix_path,
        GovernanceMatrix::load,
    )
}

/// Stat+SHA256 cached loader for [`AgentCatalogDoc`], invalidating on `agent-catalog(.local).json` changes.
#[inline(never)]
pub fn cached_agent_catalog(main_dir: &Path) -> Result<Arc<AgentCatalogDoc>> {
    let base = main_dir
        .join(crate::config::catalog::DIR_CONFIG)
        .join(crate::config::catalog::FILE_AGENT_CATALOG_JSON);
    let local = local_overlay_path(&base).unwrap_or_else(|| {
        main_dir
            .join(crate::config::catalog::DIR_CONFIG)
            .join(crate::config::catalog::FILE_AGENT_CATALOG_LOCAL_JSON)
    });
    global_agent_catalog_cache()
        .get_or_load_with(main_dir, &[base.as_path(), local.as_path()], false, || {
            load_agent_catalog_doc(Some(main_dir))
        })
        .map(|s| s.value)
}

/// Thin non-generic convenience loader for `elevation-registry(.local).json` using [`global_elevation_registry_cache`].
#[inline(never)]
pub fn cached_elevation_registry(reg_path: &Path) -> Result<Arc<ElevationRegistry>> {
    cached_overlay_file(
        global_elevation_registry_cache(),
        reg_path,
        ElevationRegistry::load,
    )
}

/// Compute a lightweight combined stat signature for auxiliary configuration overlays watched by daemons.
#[must_use]
#[inline(never)]
pub fn aux_configs_sig(main_dir: &Path, setup_dir: &Path, archive_dir: &Path) -> u128 {
    let cfg_dir = main_dir.join(crate::config::catalog::DIR_CONFIG);
    let lp_base = cfg_dir.join(crate::config::catalog::FILE_LOGGING_POLICY_JSON);
    let lp_local = cfg_dir.join(crate::config::catalog::FILE_LOGGING_POLICY_LOCAL_JSON);
    let gov_base = cfg_dir.join(crate::config::catalog::FILE_GOVERNANCE_MATRIX_JSON);
    let gov_local = cfg_dir.join(crate::config::catalog::FILE_GOVERNANCE_MATRIX_LOCAL_JSON);
    let elev_base = cfg_dir.join(crate::config::catalog::FILE_ELEVATION_REGISTRY_JSON);
    let elev_local = cfg_dir.join(crate::config::catalog::FILE_ELEVATION_REGISTRY_LOCAL_JSON);
    let cat_base = cfg_dir.join(crate::config::catalog::FILE_AGENT_CATALOG_JSON);
    let cat_local = cfg_dir.join(crate::config::catalog::FILE_AGENT_CATALOG_LOCAL_JSON);
    let stacks_base = cfg_dir.join(crate::config::catalog::FILE_NETWORK_STACKS_JSON);
    let stacks_local = cfg_dir.join(crate::config::catalog::FILE_NETWORK_STACKS_LOCAL_JSON);
    let doh_cfg = cfg_dir.join(crate::config::catalog::FILE_DNS_DOH_CONFIG_JSON);
    let doh_cfg_local = cfg_dir.join(crate::config::catalog::FILE_DNS_DOH_CONFIG_LOCAL_JSON);
    let doh_arch = archive_dir.join(crate::config::catalog::FILE_DNS_DOH_CONFIG_JSON);
    let _ = setup_dir;
    files_stat_sig(&[
        lp_base.as_path(),
        lp_local.as_path(),
        gov_base.as_path(),
        gov_local.as_path(),
        elev_base.as_path(),
        elev_local.as_path(),
        cat_base.as_path(),
        cat_local.as_path(),
        stacks_base.as_path(),
        stacks_local.as_path(),
        doh_cfg.as_path(),
        doh_cfg_local.as_path(),
        doh_arch.as_path(),
    ])
}

/// Invalidate the 6 auxiliary cached configuration snapshot pools without resetting `global_policy_pool()` generation.
pub fn invalidate_aux_config_caches(main_dir: &Path, setup_or_ports: &Path, archive_dir: &Path) {
    global_logging_policy_cache().invalidate(main_dir);
    global_agent_catalog_cache().invalidate(main_dir);
    global_governance_cache()
        .invalidate(&main_dir.join(crate::config::catalog::REL_GOVERNANCE_MATRIX_JSON));
    global_elevation_registry_cache()
        .invalidate(&main_dir.join(crate::config::catalog::REL_ELEVATION_REGISTRY_JSON));
    if setup_or_ports
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || setup_or_ports.is_file()
    {
        global_ports_cache().invalidate(setup_or_ports);
    } else {
        global_ports_cache()
            .invalidate(&setup_or_ports.join(crate::config::catalog::FILE_PORTS_JSON));
    }
    global_ports_cache().invalidate(&main_dir.join(crate::config::catalog::REL_PORTS_JSON));
    global_doh_cache()
        .invalidate(&archive_dir.join(crate::config::catalog::FILE_DNS_DOH_CONFIG_JSON));
    global_doh_cache().invalidate(
        &main_dir
            .join(crate::config::catalog::DIR_CONFIG)
            .join(crate::config::catalog::FILE_DNS_DOH_CONFIG_JSON),
    );
}

/// Invalidate all 7 cached configuration snapshot pools after an atomic config mutation or hot-reload signal.
pub fn invalidate_all_config_caches(main_dir: &Path, setup_dir: &Path, archive_dir: &Path) {
    global_policy_pool().invalidate(main_dir);
    invalidate_aux_config_caches(main_dir, setup_dir, archive_dir);
}

fn decode_pointer_tokens(pointer: &str) -> Result<Vec<String>> {
    let trimmed = pointer.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if !trimmed.starts_with('/') {
        return Err(crate::error::MaintError::InvalidConfig(format!(
            "JSON pointer `{pointer}` must be empty or start with `/`"
        )));
    }
    Ok(trimmed[1..]
        .split('/')
        .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
        .collect())
}

/// Read an arbitrary RFC 6901 JSON Pointer value inside `root`.
#[must_use]
pub fn read_json_pointer_value<'a>(
    root: &'a serde_json::Value,
    pointer: &str,
) -> Option<&'a serde_json::Value> {
    let trimmed = pointer.trim();
    if trimmed.is_empty() {
        return Some(root);
    }
    root.pointer(trimmed)
}

/// Apply `value` at RFC 6901 `pointer` inside `root` (creating intermediate JSON objects as needed;
/// when both target slot and `value` are objects and `merge_objects` is true, merges recursively).
pub fn apply_json_pointer_value(
    root: &mut serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
    merge_objects: bool,
) -> Result<()> {
    let tokens = decode_pointer_tokens(pointer)?;
    if tokens.is_empty() {
        if merge_objects && root.is_object() && value.is_object() {
            crate::config::merge_json_overlay(root, value);
        } else {
            *root = value;
        }
        return Ok(());
    }
    let mut cur = root;
    for seg in &tokens[..tokens.len() - 1] {
        if !cur.is_object() {
            *cur = serde_json::json!({});
        }
        let Some(map) = cur.as_object_mut() else {
            return Err(crate::error::MaintError::InvalidConfig(
                "expected JSON object while traversing pointer".to_owned(),
            ));
        };
        cur = map
            .entry(seg.clone())
            .or_insert_with(|| serde_json::json!({}));
    }
    if !cur.is_object() {
        *cur = serde_json::json!({});
    }
    let last = &tokens[tokens.len() - 1];
    let Some(map) = cur.as_object_mut() else {
        return Err(crate::error::MaintError::InvalidConfig(
            "expected JSON object at target parent".to_owned(),
        ));
    };
    if merge_objects && value.is_object() {
        if let Some(existing) = map.get_mut(last).filter(|v| v.is_object()) {
            crate::config::merge_json_overlay(existing, value);
            return Ok(());
        }
    }
    map.insert(last.clone(), value);
    Ok(())
}

/// Remove a key identified by RFC 6901 `pointer` from `root` (returns true if removed).
pub fn remove_json_pointer_value(root: &mut serde_json::Value, pointer: &str) -> Result<bool> {
    let tokens = decode_pointer_tokens(pointer)?;
    if tokens.is_empty() {
        let had_data = root.as_object().is_some_and(|m| !m.is_empty());
        *root = serde_json::json!({});
        return Ok(had_data);
    }
    let mut cur = root;
    for seg in &tokens[..tokens.len() - 1] {
        let Some(next) = cur.as_object_mut().and_then(|m| m.get_mut(seg)) else {
            return Ok(false);
        };
        cur = next;
    }
    Ok(cur
        .as_object_mut()
        .is_some_and(|m| m.remove(&tokens[tokens.len() - 1]).is_some()))
}

/// Atomically upsert top-level keys or RFC 6901 pointer patches into `<base>.local.json`.
pub fn update_config_local_overlay(
    base_path: &Path,
    pointer_patches: &[(&str, serde_json::Value)],
    merge_objects: bool,
) -> Result<std::path::PathBuf> {
    let local_path = local_overlay_path(base_path).ok_or_else(|| {
        crate::error::MaintError::InvalidConfig(format!(
            "cannot derive .local overlay path for {}",
            base_path.display()
        ))
    })?;
    if let Some(parent) = local_path.parent() {
        fs::create_dir_all(parent).map_err(|e| MaintError::IoPath {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    let mut local_val: serde_json::Value = if local_path.is_file() {
        crate::sync::read_json_no_bom(&local_path).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };
    if !local_val.is_object() {
        local_val = serde_json::json!({});
    }
    for (ptr, val) in pointer_patches {
        let norm_ptr = if ptr.is_empty() || ptr.starts_with('/') {
            (*ptr).to_owned()
        } else {
            format!("/{ptr}")
        };
        apply_json_pointer_value(&mut local_val, &norm_ptr, val.clone(), merge_objects)?;
    }
    let mut rendered = serde_json::to_string_pretty(&local_val).map_err(MaintError::from)?;
    rendered.push('\n');
    crate::sync::write_atomic_utf8(&local_path, &rendered)?;
    Ok(local_path)
}

/// Reset specific JSON pointer keys (or entire `<base>.local.json` when `pointers` is empty).
pub fn reset_config_local_overlay(
    base_path: &Path,
    pointers: &[&str],
) -> Result<(std::path::PathBuf, bool)> {
    let local_path = local_overlay_path(base_path).ok_or_else(|| {
        crate::error::MaintError::InvalidConfig(format!(
            "cannot derive .local overlay path for {}",
            base_path.display()
        ))
    })?;
    if !local_path.is_file() {
        return Ok((local_path, false));
    }
    if pointers.is_empty() || pointers.iter().any(|p| p.trim().is_empty()) {
        fs::remove_file(&local_path).map_err(|e| MaintError::IoPath {
            path: local_path.clone(),
            source: e,
        })?;
        return Ok((local_path, true));
    }
    let mut local_val: serde_json::Value =
        crate::sync::read_json_no_bom(&local_path).unwrap_or_else(|_| serde_json::json!({}));
    let mut changed = false;
    for ptr in pointers {
        let norm_ptr = if ptr.starts_with('/') {
            (*ptr).to_owned()
        } else {
            format!("/{ptr}")
        };
        changed |= remove_json_pointer_value(&mut local_val, &norm_ptr)?;
    }
    if changed {
        if local_val.as_object().is_some_and(|m| m.is_empty()) {
            let _ = fs::remove_file(&local_path);
        } else {
            let mut rendered =
                serde_json::to_string_pretty(&local_val).map_err(MaintError::from)?;
            rendered.push('\n');
            crate::sync::write_atomic_utf8(&local_path, &rendered)?;
        }
    }
    Ok((local_path, changed))
}

/// Atomically upsert top-level keys into `config/policy.local.json`, then force-reload [`global_policy_pool`].
pub fn update_policy_local_overlay(
    main_dir: &Path,
    patches: &[(&str, serde_json::Value)],
) -> Result<std::path::PathBuf> {
    let pol_path = main_dir.join(crate::config::catalog::REL_POLICY_JSON);
    let local_path = update_config_local_overlay(&pol_path, patches, false)?;
    let _ = global_policy_pool().force_reload(main_dir);
    Ok(local_path)
}

/// Bounded amortized-O(1) LRU cache backed by `FastHashMap` + monotonic generation tombstone queue.
pub struct BoundedLruCache<K, V> {
    map: FastHashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    clock: u64,
    max_entries: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl<K: Eq + std::hash::Hash + Clone, V: Clone> BoundedLruCache<K, V> {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            map: FastHashMap::default(),
            order: VecDeque::new(),
            clock: 0,
            max_entries: max_entries.max(1),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    pub fn get(&mut self, key: &K) -> Option<V> {
        let val = if let Some((val, stamp)) = self.map.get_mut(key) {
            self.clock = self.clock.wrapping_add(1);
            *stamp = self.clock;
            self.hits = self.hits.saturating_add(1);
            Some((val.clone(), self.clock))
        } else {
            None
        };
        if let Some((v, seq)) = val {
            self.order.push_back((key.clone(), seq));
            self.compact_order_if_bloated();
            Some(v)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        self.misses = self.misses.saturating_add(1);
        if !self.map.contains_key(&key) {
            self.evict_excess(self.max_entries.saturating_sub(1));
        }
        self.clock = self.clock.wrapping_add(1);
        let seq = self.clock;
        self.order.push_back((key.clone(), seq));
        self.map.insert(key, (value, seq));
        self.compact_order_if_bloated();
    }

    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(1);
        self.evict_excess(self.max_entries);
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            entries: self.map.len(),
        }
    }

    fn compact_order_if_bloated(&mut self) {
        if self.order.len() > self.max_entries.saturating_mul(4).max(32) {
            self.order
                .retain(|(k, seq)| self.map.get(k).is_some_and(|(_, cur)| cur == seq));
        }
    }

    fn evict_excess(&mut self, target_len: usize) {
        while self.map.len() > target_len {
            if let Some((k, seq)) = self.order.pop_front() {
                if self.map.get(&k).is_some_and(|(_, cur)| *cur == seq) {
                    self.map.remove(&k);
                    self.evictions = self.evictions.saturating_add(1);
                }
            } else if let Some(vk) = self.map.keys().next().cloned() {
                self.map.remove(&vk);
                self.evictions = self.evictions.saturating_add(1);
            } else {
                break;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CorePoolsSummary {
    pub regex: PoolStats,
    pub path_vec: PoolStats,
    pub io_buffer: PoolStats,
    pub aligned_u64: PoolStats,
    pub u16_scratch: PoolStats,
    pub policy: PoolStats,
    pub ports: PoolStats,
    pub doh: PoolStats,
    pub governance: PoolStats,
    pub logging_policy: PoolStats,
    pub agent_catalog: PoolStats,
    pub elevation_registry: PoolStats,
}

#[must_use]
pub fn all_core_pool_stats() -> CorePoolsSummary {
    CorePoolsSummary {
        regex: global_regex_pool().stats(),
        path_vec: global_path_vec_pool().stats(),
        io_buffer: global_io_buffer_pool().stats(),
        aligned_u64: global_aligned_u64_pool().stats(),
        u16_scratch: global_u16_scratch_pool().stats(),
        policy: global_policy_pool().stats(),
        ports: global_ports_cache().stats(),
        doh: global_doh_cache().stats(),
        governance: global_governance_cache().stats(),
        logging_policy: global_logging_policy_cache().stats(),
        agent_catalog: global_agent_catalog_cache().stats(),
        elevation_registry: global_elevation_registry_cache().stats(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_and_byte_buffer_pools_track_hits_and_reuse() {
        let rx_pool = RegexPool::new(8);
        let a = rx_pool.get_or_compile(r"^foo-\d+$");
        let b = rx_pool.get_or_compile(r"^foo-\d+$");
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(rx_pool.stats().misses, 1);
        assert_eq!(rx_pool.stats().hits, 1);

        let buf_pool = ByteBufferPool::new(4096, 2);
        {
            let b1 = buf_pool.acquire();
            assert_eq!(b1.len(), 4096);
        }
        {
            let b2 = buf_pool.acquire();
            assert_eq!(b2.len(), 4096);
        }
        assert_eq!(buf_pool.stats().misses, 1);
        assert_eq!(buf_pool.stats().hits, 1);
        assert_eq!(buf_pool.stats().entries, 1);
    }

    #[test]
    fn config_snapshot_pool_caches_and_preserves_lkg_on_corrupt_reload() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        assert!(fs::write(
            cfg_dir.join("policy.json"),
            r#"{"version":"2.0","system_drive":"C:"}"#
        )
        .is_ok());

        let pool = ConfigSnapshotPool::new();
        let s1 = pool.snapshot_for(td.path());
        assert!(s1.is_ok());
        let g1 = s1.as_ref().map_or(0, |s| s.generation);
        assert_eq!(g1, 1);

        let s2 = pool.snapshot_for(td.path());
        assert!(s2.is_ok());
        assert_eq!(s2.as_ref().map_or(0, |s| s.generation), 1);
        assert!(pool.stats().hits >= 1);

        // Modify file mtime/copy with identical content -> content-hash hit refreshes `stat_sig`,
        // so the subsequent lookup hits fast stat path without incrementing reloads.
        let cur_raw = fs::read(cfg_dir.join("policy.json")).unwrap_or_default();
        std::thread::sleep(std::time::Duration::from_millis(25));
        assert!(fs::write(cfg_dir.join("policy.json"), cur_raw).is_ok());
        let misses_before_touch = pool.stats().misses;
        let _ = pool.snapshot_for(td.path());
        let _ = pool.snapshot_for(td.path());
        assert_eq!(pool.stats().misses, misses_before_touch);
        assert!(pool.stats().hits >= 3);

        // Corrupt policy.local.json and ensure snapshot falls back cleanly to Last-Known-Good.
        assert!(fs::write(cfg_dir.join("policy.local.json"), "{ invalid json").is_ok());
        let s3 = pool.force_reload(td.path());
        assert!(s3.is_ok());
        if let Ok(snap) = s3 {
            assert!(snap.loaded_from_lkg);
            assert!(snap.last_error.is_some());
            assert_eq!(snap.generation, 1);
            assert_eq!(snap.policy.version, "2.0");
        }
    }

    #[test]
    fn generic_ports_cache_and_u64_scratch_pools_work() {
        let Ok(td) = tempfile::tempdir() else { return };
        let ports_p = td.path().join("ports.json");
        let cfg = PortsConfig::preset_proxypair();
        assert!(fs::write(
            &ports_p,
            serde_json::to_string_pretty(&cfg).unwrap_or_default()
        )
        .is_ok());

        let c1 = cached_ports_config(&ports_p);
        let c2 = cached_ports_config(&ports_p);
        assert!(c1.is_ok() && c2.is_ok());
        assert!(global_ports_cache().stats().hits >= 1);

        {
            let slab = global_aligned_u64_pool().acquire();
            assert!(slab.len() >= 8192);
            let mut u16buf = global_u16_scratch_pool().acquire();
            u16buf.extend("hello".encode_utf16());
            assert_eq!(u16buf.len(), 5);
        }
        let summary = all_core_pool_stats();
        assert!(summary.aligned_u64.entries >= 1);
        assert!(summary.u16_scratch.entries >= 1);
    }

    #[test]
    fn json_pointer_overlay_and_reset_work_for_all_config_targets() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        let ports_p = cfg_dir.join("ports.json");
        let cfg = PortsConfig::preset_proxypair();
        assert!(fs::write(
            &ports_p,
            serde_json::to_string_pretty(&cfg).unwrap_or_default()
        )
        .is_ok());

        let local_p = update_config_local_overlay(
            &ports_p,
            &[("/block", serde_json::json!("127.0.0.1:custom"))],
            true,
        )
        .unwrap_or_default();
        assert!(local_p.is_file());
        let loaded = PortsConfig::load(&ports_p);
        assert!(loaded.is_ok());
        if let Ok(pc) = loaded {
            assert_eq!(pc.block, "127.0.0.1:custom");
        }

        let (_, changed) =
            reset_config_local_overlay(&ports_p, &["/block"]).unwrap_or((local_p.clone(), false));
        assert!(changed);
        assert!(!local_p.is_file());
        let reloaded = PortsConfig::load(&ports_p);
        if let Ok(pc) = reloaded {
            assert_eq!(pc.block, cfg.block);
        }
    }

    #[test]
    fn invalidate_aux_config_caches_preserves_policy_generation() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        assert!(fs::write(cfg_dir.join("policy.json"), r#"{"version":"2.0"}"#).is_ok());
        let s1 = global_policy_pool().snapshot_for(td.path());
        assert_eq!(s1.as_ref().map_or(0, |s| s.generation), 1);
        let s2 = global_policy_pool().force_reload(td.path());
        assert_eq!(s2.as_ref().map_or(0, |s| s.generation), 2);
        invalidate_aux_config_caches(td.path(), &cfg_dir, &cfg_dir);
        let s3 = global_policy_pool().snapshot_for(td.path());
        assert_eq!(s3.as_ref().map_or(0, |s| s.generation), 2);
        global_policy_pool().invalidate(td.path());
    }

    #[test]
    fn ports_file_sig_tracks_ports_local_overlay_changes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        let ports_p = cfg_dir.join("ports.json");
        let ports_local = cfg_dir.join("ports.local.json");
        assert!(fs::write(&ports_p, "{}").is_ok());
        let sig0 = ports_file_sig(&ports_p);
        assert!(fs::write(&ports_local, "{\"block\":\"local\"}").is_ok());
        let sig1 = ports_file_sig(&ports_p);
        assert_ne!(sig0, sig1);
    }
}
