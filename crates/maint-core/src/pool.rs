//! Bounded kernel object, regex, buffer, and hot-reload configuration snapshot pools.

use crate::config::{local_overlay_path, Policy};
use crate::error::{MaintError, Result};
use crate::sync::sha256_hex_file;
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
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
    pub entries: usize,
}

/// Thread-safe bounded cache of compiled `Regex` instances keyed by raw pattern.
pub struct RegexPool {
    cache: RwLock<HashMap<String, Arc<Regex>>>,
    max_entries: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl RegexPool {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            max_entries: AtomicUsize::new(max_entries.max(8)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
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
                for k in victim_keys {
                    guard.remove(&k);
                }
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
                }
            }
        }
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.slots.lock().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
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

pub struct ByteBufferPool {
    slots: Mutex<Vec<Vec<u8>>>,
    buf_capacity: usize,
    max_slots: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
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
                v.resize(self.pool.buf_capacity, 0);
                let max_s = self.pool.max_slots.load(Ordering::Relaxed);
                if let Ok(mut g) = self.pool.slots.lock() {
                    if g.len() < max_s {
                        g.push(v);
                    }
                }
            }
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
            entries,
        }
    }
}

static GLOBAL_IO_BUFFER_POOL: OnceLock<ByteBufferPool> = OnceLock::new();

#[must_use]
pub fn global_io_buffer_pool() -> &'static ByteBufferPool {
    GLOBAL_IO_BUFFER_POOL.get_or_init(|| ByteBufferPool::new(64 * 1024, 16))
}

#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub policy: Arc<Policy>,
    pub generation: u64,
    pub fingerprint: String,
    pub loaded_from_lkg: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedPolicyEntry {
    stat_sig: String,
    snapshot: PolicySnapshot,
}

/// Versioned, Last-Known-Good safe hot-reload pool for `<main_dir>\config\policy(.local).json`.
pub struct ConfigSnapshotPool {
    entries: RwLock<HashMap<PathBuf, CachedPolicyEntry>>,
    hits: AtomicU64,
    reloads: AtomicU64,
}

fn file_stat_sig(p: &Path) -> String {
    match fs::metadata(p) {
        Ok(m) => {
            let ns = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            format!("{}:{ns}", m.len())
        }
        Err(_) => "missing".to_owned(),
    }
}

fn policy_files_stat_sig(main_dir: &Path) -> String {
    let base = main_dir.join(crate::config::catalog::REL_POLICY_JSON);
    let local = local_overlay_path(&base)
        .unwrap_or_else(|| main_dir.join(crate::config::catalog::REL_POLICY_LOCAL_JSON));
    format!("{}|{}", file_stat_sig(&base), file_stat_sig(&local))
}

fn policy_files_content_sha(main_dir: &Path) -> String {
    let base = main_dir.join(crate::config::catalog::REL_POLICY_JSON);
    let local = local_overlay_path(&base)
        .unwrap_or_else(|| main_dir.join(crate::config::catalog::REL_POLICY_LOCAL_JSON));
    let h1 = sha256_hex_file(&base)
        .map(|(h, _)| h)
        .unwrap_or_else(|_| "none".to_owned());
    let h2 = if local.is_file() {
        sha256_hex_file(&local)
            .map(|(h, _)| h)
            .unwrap_or_else(|_| "none".to_owned())
    } else {
        "none".to_owned()
    };
    format!("{h1}:{h2}")
}

impl ConfigSnapshotPool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            hits: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
        }
    }

    pub fn snapshot_for(&self, main_dir: &Path) -> Result<PolicySnapshot> {
        self.load_impl(main_dir, false)
    }

    pub fn force_reload(&self, main_dir: &Path) -> Result<PolicySnapshot> {
        self.load_impl(main_dir, true)
    }

    fn load_impl(&self, main_dir: &Path, bypass_stat: bool) -> Result<PolicySnapshot> {
        let key = main_dir.to_path_buf();
        let stat_sig = policy_files_stat_sig(main_dir);
        if !bypass_stat {
            if let Ok(guard) = self.entries.read() {
                if let Some(ent) = guard.get(&key) {
                    if ent.stat_sig == stat_sig {
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(ent.snapshot.clone());
                    }
                }
            }
        }

        let content_fp = policy_files_content_sha(main_dir);
        if let Ok(guard) = self.entries.read() {
            if let Some(ent) = guard.get(&key) {
                if !bypass_stat
                    && ent.snapshot.fingerprint == content_fp
                    && !ent.snapshot.loaded_from_lkg
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(ent.snapshot.clone());
                }
            }
        }

        match Policy::load_from_main_dir(main_dir) {
            Ok(parsed) => {
                self.reloads.fetch_add(1, Ordering::Relaxed);
                let mut guard = self
                    .entries
                    .write()
                    .map_err(|_| MaintError::InvalidConfig("policy pool poisoned".to_owned()))?;
                let next_gen = guard
                    .get(&key)
                    .map_or(1, |prev| prev.snapshot.generation.saturating_add(1));
                let snap = PolicySnapshot {
                    policy: Arc::new(parsed),
                    generation: next_gen,
                    fingerprint: content_fp,
                    loaded_from_lkg: false,
                    last_error: None,
                };
                guard.insert(
                    key,
                    CachedPolicyEntry {
                        stat_sig,
                        snapshot: snap.clone(),
                    },
                );
                Ok(snap)
            }
            Err(err) => {
                if let Ok(mut guard) = self.entries.write() {
                    if let Some(prev) = guard.get_mut(&key) {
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

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.entries.read().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.reloads.load(Ordering::Relaxed),
            entries,
        }
    }
}

impl Default for ConfigSnapshotPool {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_POLICY_POOL: OnceLock<ConfigSnapshotPool> = OnceLock::new();

#[must_use]
pub fn global_policy_pool() -> &'static ConfigSnapshotPool {
    GLOBAL_POLICY_POOL.get_or_init(ConfigSnapshotPool::new)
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
}
