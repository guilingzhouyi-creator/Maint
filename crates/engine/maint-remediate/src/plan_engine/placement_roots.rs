//! Quarantine roots index, ownership marker verification, and two-phase external root cleanup.

use super::apply::RollbackReceipt;
use super::builder::quarantine_root;
use maint_core::config::catalog::{
    FILE_QUARANTINE_OWNER_JSON, FILE_QUARANTINE_ROOTS_INDEX_JSON, FILE_ROLLBACK_JSON,
};
use maint_core::error::{MaintError, Result};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::{OutPaths, UtcTimestamp, lexically_normalize_abs, sha256_hex_bytes};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_INDEXED_QUARANTINE_ROOTS: usize = 64;
const ROOTS_INDEX_SCHEMA_VERSION: u32 = 1;
const OWNER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuarantineOwnerMarker {
    schema_version: u32,
    home_hash: String,
    created_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineRootEntry {
    pub root_path: String,
    pub volume_id: String,
    pub home_hash: String,
    pub registered_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineRootsIndex {
    pub schema_version: u32,
    pub entries: Vec<QuarantineRootEntry>,
}

pub fn home_owner_hash(main_dir: &Path) -> String {
    let norm = lexically_normalize_abs(main_dir).unwrap_or_else(|_| main_dir.to_path_buf());
    let key = maint_core::config::normalize_win_path(&norm).to_ascii_lowercase();
    sha256_hex_bytes(key.as_bytes())
}

pub fn roots_index_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir)
        .quarantine_dir()
        .join(FILE_QUARANTINE_ROOTS_INDEX_JSON)
}

pub fn load_roots_index(out_dir: &Path) -> QuarantineRootsIndex {
    let p = roots_index_path(out_dir);
    if let Ok(meta) = fs::symlink_metadata(&p)
        && (!meta.is_file() || maint_win32::metadata_is_reparse_or_symlink(&meta))
    {
        return QuarantineRootsIndex::default();
    }
    read_json_no_bom::<QuarantineRootsIndex>(&p).unwrap_or_default()
}

pub(super) fn paths_equal_norm(a: &Path, b: &Path) -> bool {
    let na = lexically_normalize_abs(a).unwrap_or_else(|_| a.to_path_buf());
    let nb = lexically_normalize_abs(b).unwrap_or_else(|_| b.to_path_buf());
    maint_core::config::normalize_win_path(&na)
        .eq_ignore_ascii_case(&maint_core::config::normalize_win_path(&nb))
}

pub(super) fn is_equal_or_within(cand: &Path, parent: &Path) -> bool {
    let Ok(ca) = lexically_normalize_abs(cand) else {
        return false;
    };
    let Ok(pa) = lexically_normalize_abs(parent) else {
        return false;
    };
    let cn = maint_core::config::normalize_win_path(&ca).to_ascii_lowercase();
    let pn = maint_core::config::normalize_win_path(&pa).to_ascii_lowercase();
    if cn.is_empty() || pn.is_empty() {
        return false;
    }
    cn == pn || cn.starts_with(&format!("{}\\", pn.trim_end_matches('\\')))
}

pub fn register_quarantine_root(
    out_dir: &Path,
    main_dir: &Path,
    container_root: &Path,
    volume_id: &str,
) -> Result<()> {
    let expected_hash = home_owner_hash(main_dir);
    let default_base = OutPaths::new(out_dir).quarantine_dir();
    if paths_equal_norm(container_root, &default_base) {
        return Ok(());
    }
    ensure_owner_marker(container_root, &expected_hash)?;
    let mut idx = load_roots_index(out_dir);
    idx.schema_version = ROOTS_INDEX_SCHEMA_VERSION;
    let norm_root = container_root.display().to_string();
    if !idx
        .entries
        .iter()
        .any(|e| paths_equal_norm(Path::new(&e.root_path), container_root))
    {
        if idx.entries.len() >= MAX_INDEXED_QUARANTINE_ROOTS {
            idx.entries.remove(0);
        }
        idx.entries.push(QuarantineRootEntry {
            root_path: norm_root,
            volume_id: volume_id.to_owned(),
            home_hash: expected_hash,
            registered_at_utc: UtcTimestamp::now().to_rfc3339(),
        });
        let p = roots_index_path(out_dir);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par)?;
        }
        write_atomic_utf8(&p, &format!("{}\n", maint_core::to_pretty_json(&idx)?))?;
    }
    Ok(())
}

fn ensure_owner_marker(container_root: &Path, expected_hash: &str) -> Result<()> {
    let marker_path = container_root.join(FILE_QUARANTINE_OWNER_JSON);
    if let Ok(meta) = fs::symlink_metadata(&marker_path) {
        if !meta.is_file() || maint_win32::metadata_is_reparse_or_symlink(&meta) {
            return Err(MaintError::ProtectedPath {
                path: marker_path.display().to_string(),
            });
        }
        let existing: QuarantineOwnerMarker = read_json_no_bom(&marker_path)?;
        if existing.home_hash != expected_hash {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "quarantine root owner mismatch: {}",
                    container_root.display()
                ),
            });
        }
        return Ok(());
    }
    let marker = QuarantineOwnerMarker {
        schema_version: OWNER_SCHEMA_VERSION,
        home_hash: expected_hash.to_owned(),
        created_at_utc: UtcTimestamp::now().to_rfc3339(),
    };
    write_atomic_utf8(
        &marker_path,
        &format!("{}\n", maint_core::to_pretty_json(&marker)?),
    )
}

pub fn verify_owner_marker_matches(container_root: &Path, main_dir: &Path) -> bool {
    let marker_path = container_root.join(FILE_QUARANTINE_OWNER_JSON);
    let Ok(meta) = fs::symlink_metadata(&marker_path) else {
        return false;
    };
    if !meta.is_file() || maint_win32::metadata_is_reparse_or_symlink(&meta) {
        return false;
    }
    let expected = home_owner_hash(main_dir);
    read_json_no_bom::<QuarantineOwnerMarker>(&marker_path).is_ok_and(|m| m.home_hash == expected)
}

/// Validate that a receipt-supplied quarantine root is either the default `<out_dir>/quarantine/<plan_id>`
/// or an indexed, non-reparse, owner-verified external root matching `main_dir`.
#[must_use]
pub fn is_authorized_plan_quarantine_root(
    out_dir: &Path,
    main_dir: Option<&Path>,
    plan_id: &str,
    candidate_plan_root: &Path,
) -> bool {
    let default_plan_root = quarantine_root(out_dir, plan_id);
    if paths_equal_norm(candidate_plan_root, &default_plan_root) {
        return true;
    }
    let Some(container) = candidate_plan_root.parent() else {
        return false;
    };
    if candidate_plan_root.file_name().and_then(|s| s.to_str()) != Some(plan_id) {
        return false;
    }
    if fs::symlink_metadata(container)
        .is_ok_and(|m| !m.is_dir() || maint_win32::metadata_is_reparse_or_symlink(&m))
    {
        return false;
    }
    let idx = load_roots_index(out_dir);
    let Some(entry) = idx
        .entries
        .iter()
        .find(|e| paths_equal_norm(Path::new(&e.root_path), container))
    else {
        return false;
    };
    if let Some(home) = main_dir {
        entry.home_hash == home_owner_hash(home) && verify_owner_marker_matches(container, home)
    } else {
        !entry.home_hash.is_empty()
    }
}

/// Collect unique external per-plan payload roots referenced by a plan's `rollback.json`.
#[must_use]
pub fn collect_external_plan_roots(out_dir: &Path, plan_dir: &Path, plan_id: &str) -> Vec<PathBuf> {
    let receipt_path = plan_dir.join(FILE_ROLLBACK_JSON);
    let Ok(receipt) = read_json_no_bom::<RollbackReceipt>(&receipt_path) else {
        return Vec::new();
    };
    let default_plan_dir = quarantine_root(out_dir, plan_id);
    let mut out = Vec::new();
    for item in receipt.items {
        let Some(ref raw_root) = item.quarantine_root else {
            continue;
        };
        let cand = PathBuf::from(raw_root);
        if paths_equal_norm(&cand, &default_plan_dir) {
            continue;
        }
        if !out.iter().any(|p: &PathBuf| paths_equal_norm(p, &cand))
            && is_authorized_plan_quarantine_root(out_dir, None, plan_id, &cand)
        {
            out.push(cand);
        }
    }
    out
}

/// Total physical bytes occupied by a plan's receipt directory plus any authorized external payload roots.
#[must_use]
pub fn measure_plan_total_quarantine_bytes(out_dir: &Path, plan_dir: &Path, plan_id: &str) -> u64 {
    let mut total = super::quarantine::measure_quarantine_dir_bytes(plan_dir);
    for ext in collect_external_plan_roots(out_dir, plan_dir, plan_id) {
        total = total.saturating_add(super::quarantine::measure_quarantine_dir_bytes(&ext));
    }
    total
}

/// Two-phase purge: remove every authorized external payload root FIRST; only remove the local
/// receipt directory once all external payload roots are cleared (preventing orphaned storage).
pub fn remove_plan_with_external_roots(
    out_dir: &Path,
    plan_dir: &Path,
    plan_id: &str,
) -> super::quarantine::QuarantineRemovalOutcome {
    let bytes_before = measure_plan_total_quarantine_bytes(out_dir, plan_dir, plan_id);
    let ext_roots = collect_external_plan_roots(out_dir, plan_dir, plan_id);
    for ext in &ext_roots {
        if ext.exists() {
            let res = super::quarantine::remove_quarantine_dir_with_report(ext);
            if !res.removed_completely {
                let bytes_after = measure_plan_total_quarantine_bytes(out_dir, plan_dir, plan_id);
                return super::quarantine::QuarantineRemovalOutcome {
                    bytes_before,
                    bytes_after,
                    skipped_count: res.skipped_count.max(1),
                    removed_completely: false,
                    error: Some(format!(
                        "external quarantine root cleanup incomplete ({}): {}",
                        ext.display(),
                        res.error.unwrap_or_else(|| "entries_remained".to_owned())
                    )),
                };
            }
        }
    }
    let mut local_res = super::quarantine::remove_quarantine_dir_with_report(plan_dir);
    local_res.bytes_before = bytes_before;
    local_res.bytes_after = measure_plan_total_quarantine_bytes(out_dir, plan_dir, plan_id);
    local_res
}
