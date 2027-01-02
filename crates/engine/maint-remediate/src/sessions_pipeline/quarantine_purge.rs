//! TTL-gated two-phase cleanup for expired `session-clean-*` quarantine directories,
//! clearing authorized external-volume payload roots before local receipt dirs.

use crate::quarantine_placement::{
    DEFAULT_TTL_MINUTES, load_roots_index, remove_plan_with_external_roots,
};
use maint_core::OutPaths;
use maint_core::config::catalog::FILE_ROLLBACK_JSON;
use std::fs;
use std::path::Path;

pub(super) fn purge_expired_session_quarantines(out_dir: &Path, ttl_days: u32) {
    let q_base = OutPaths::new(out_dir).quarantine_dir();
    let keep_secs = u64::from(ttl_days.max(1)) * 86_400;
    let rollback_protect_secs = (DEFAULT_TTL_MINUTES as u64) * 60;
    // Touch the roots index once so callers can short-circuit corrupt indices safely.
    let _roots_idx = load_roots_index(out_dir);
    let Ok(rd) = fs::read_dir(&q_base) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name.starts_with("session-clean-") {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        if !meta.is_dir() {
            continue;
        }
        let plan_dir = ent.path();
        let ref_mt = plan_dir
            .join(FILE_ROLLBACK_JSON)
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .or_else(|| meta.modified().ok());
        let Some(age_secs) = ref_mt.and_then(|t| t.elapsed().ok()).map(|d| d.as_secs()) else {
            continue;
        };
        if age_secs < rollback_protect_secs || age_secs < keep_secs {
            continue;
        }
        let _ = remove_plan_with_external_roots(out_dir, &plan_dir, &name);
    }
}
