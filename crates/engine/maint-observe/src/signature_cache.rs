//! Deterministic-only offline signature cache with `era` race protection and atomic persistence.
//!
//! Only `{Embedded, Catalog, Unsigned, Modified}` outcomes are persisted; trust-store or
//! clock-dependent outcomes are never cached on disk.

use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use maint_core::{FileStamp, SignatureAuditPolicy, SignatureAuditResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const CACHE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignatureCacheFile {
    version: u32,
    entries: BTreeMap<String, SignatureAuditResult>,
}

/// Bounded in-memory + atomic JSON signature cache guarded by a monotonic `era` counter.
#[derive(Debug, Clone)]
pub struct SignatureCacheStore {
    policy: SignatureAuditPolicy,
    era: u64,
    entries: BTreeMap<String, SignatureAuditResult>,
}

impl SignatureCacheStore {
    #[must_use]
    pub fn new(policy: SignatureAuditPolicy) -> Self {
        Self {
            policy,
            era: 1,
            entries: BTreeMap::new(),
        }
    }

    #[inline]
    #[must_use]
    pub const fn era(&self) -> u64 {
        self.era
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a fresh cache entry matching `stamp` (rejects future timestamps).
    #[must_use]
    pub fn lookup(
        &self,
        path_norm: &str,
        stamp: FileStamp,
        now_unix_ms: i64,
    ) -> Option<&SignatureAuditResult> {
        let key = path_norm.to_ascii_lowercase();
        let entry = self.entries.get(&key)?;
        if entry.stamp != stamp {
            return None;
        }
        if !entry.state.is_deterministic_cacheable() {
            return None;
        }
        self.policy
            .is_fresh(entry.checked_unix_ms, now_unix_ms)
            .then_some(entry)
    }

    /// Insert a verification result only if `caller_era == self.era` and the outcome is deterministic.
    ///
    /// Evicts the oldest entry when exceeding `policy.cache_max_entries`. Returns `true` if inserted.
    pub fn insert(
        &mut self,
        caller_era: u64,
        path_norm: &str,
        result: SignatureAuditResult,
    ) -> bool {
        if caller_era != self.era || !result.state.is_deterministic_cacheable() {
            return false;
        }
        let key = path_norm.to_ascii_lowercase();
        self.entries.insert(key, result);
        while self.entries.len() > self.policy.cache_max_entries.max(1) {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.checked_unix_ms)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                self.entries.remove(&k);
            } else {
                break;
            }
        }
        true
    }

    /// Invalidate all cached results and advance `era` so in-flight background checks cannot repopulate stale state.
    pub fn forget(&mut self) {
        self.era = self.era.wrapping_add(1);
        self.entries.clear();
    }

    /// Load cache from disk, dropping oversized/corrupt/non-deterministic/stale records gracefully.
    #[must_use]
    pub fn load_from_path(path: &Path, policy: SignatureAuditPolicy, now_unix_ms: i64) -> Self {
        let mut store = Self::new(policy);
        let Ok(meta) = std::fs::metadata(path) else {
            return store;
        };
        if meta.len() > policy.cache_max_bytes as u64 {
            return store;
        }
        let Ok(raw) = std::fs::read_to_string(path) else {
            return store;
        };
        let Ok(parsed) = maint_core::from_json_bytes::<SignatureCacheFile>(
            maint_core::strip_utf8_bom(&raw).as_bytes(),
        ) else {
            return store;
        };
        if parsed.version != CACHE_SCHEMA_VERSION {
            return store;
        }
        for (k, v) in parsed.entries {
            if v.state.is_deterministic_cacheable()
                && policy.is_fresh(v.checked_unix_ms, now_unix_ms)
            {
                store.insert(store.era, &k, v);
            }
        }
        store
    }

    /// Persist cache atomically (bounded by `policy.cache_max_bytes`).
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let payload = SignatureCacheFile {
            version: CACHE_SCHEMA_VERSION,
            entries: self.entries.clone(),
        };
        let mut json = serde_json::to_string(&payload)?;
        json.push('\n');
        if json.len() > self.policy.cache_max_bytes {
            return Ok(());
        }
        write_atomic_utf8(path, &json)
    }
}
