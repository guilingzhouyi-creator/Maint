//! Cached compiled governance profile loader keyed by LKG generation-0 file metadata.

use maint_core::FastHashMap;
use maint_core::OutPaths;
use maint_core::config::GovernanceRuntimeCfg;
use maint_core::config::catalog::{DIR_GOVERNANCE_PROFILE_LKG, TARGET_ID_GOVERNANCE_PROFILE};
use maint_core::error::Result;
use maint_governance_core::CompiledGovernancePolicy;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

#[derive(Clone)]
struct CachedCompiledProfile {
    preset_key: String,
    gen0_mtime: Option<SystemTime>,
    gen0_len: u64,
    materialized: bool,
    compiled: CompiledGovernancePolicy,
}

static COMPILED_PROFILE_CACHE: OnceLock<Mutex<FastHashMap<PathBuf, CachedCompiledProfile>>> =
    OnceLock::new();

fn cache_lock() -> &'static Mutex<FastHashMap<PathBuf, CachedCompiledProfile>> {
    COMPILED_PROFILE_CACHE.get_or_init(|| Mutex::new(FastHashMap::default()))
}

fn gen0_meta(out_dir: &Path) -> (Option<SystemTime>, u64) {
    let gen0 = OutPaths::new(out_dir)
        .state_dir()
        .join(DIR_GOVERNANCE_PROFILE_LKG)
        .join(format!("{TARGET_ID_GOVERNANCE_PROFILE}.gen0.json"));
    match std::fs::metadata(&gen0) {
        Ok(meta) => (meta.modified().ok(), meta.len()),
        Err(_) => (None, 0),
    }
}

/// Load and cache the active [`CompiledGovernancePolicy`] alongside whether an on-disk LKG
/// snapshot was materialized (invalidating automatically whenever `gen0` mtime/size changes).
pub(crate) fn load_compiled_cached(
    out_dir: &Path,
    runtime_cfg: &GovernanceRuntimeCfg,
) -> Result<(CompiledGovernancePolicy, bool)> {
    let preset_key = runtime_cfg.resolved_default_preset();
    let (mtime, len) = gen0_meta(out_dir);
    if let Ok(guard) = cache_lock().lock()
        && let Some(entry) = guard.get(out_dir)
        && entry.preset_key == preset_key
        && entry.gen0_mtime == mtime
        && entry.gen0_len == len
    {
        return Ok((entry.compiled.clone(), entry.materialized));
    }
    let (compiled, materialized) =
        super::GovernanceProfileStore::load_compiled_with_state(out_dir, runtime_cfg)?;
    if let Ok(mut guard) = cache_lock().lock() {
        if guard.len() >= 32 {
            guard.clear();
        }
        guard.insert(
            out_dir.to_path_buf(),
            CachedCompiledProfile {
                preset_key: preset_key.to_owned(),
                gen0_mtime: mtime,
                gen0_len: len,
                materialized,
                compiled: compiled.clone(),
            },
        );
    }
    Ok((compiled, materialized))
}

/// Invalidate cached compiled governance profiles (called on commit, rollback, or idle trim).
pub fn clear_compiled_profile_cache() {
    if let Ok(mut guard) = cache_lock().lock() {
        guard.clear();
        guard.shrink_to_fit();
    }
}
