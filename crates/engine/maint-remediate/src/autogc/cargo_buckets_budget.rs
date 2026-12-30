//! Pure helpers for Cargo bucket title disambiguation, incremental pruning, and global LRU budget pruning.

use super::rules::{CandidateSpec, build_candidate};
use super::runner::AutoGcCandidate;
use maint_core::config::catalog::ACTION_KIND_REMOVE_PATHS_SIDECAR;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) struct IncrementalPruneInput<'a> {
    pub(super) bkt: &'a Path,
    pub(super) label: &'a str,
    pub(super) total_bytes: u64,
    pub(super) locked: bool,
    pub(super) inc_res: (u64, Vec<PathBuf>),
    pub(super) inc_window_h: f64,
}

pub(super) fn push_incremental_prune_candidate(
    spec: IncrementalPruneInput<'_>,
    candidates: &mut Vec<AutoGcCandidate>,
    sidecar: &mut BTreeMap<String, Vec<String>>,
    alloc_id: &mut impl FnMut() -> String,
) {
    let IncrementalPruneInput {
        bkt,
        label,
        total_bytes,
        locked,
        inc_res,
        inc_window_h,
    } = spec;
    let (inc_recl, inc_victims) = inc_res;
    if inc_recl < maint_core::config::catalog::DEFAULT_CARGO_INC_PRUNE_MIN_BYTES
        || inc_victims.is_empty()
    {
        return;
    }
    let id = alloc_id();
    let samples: Vec<String> = inc_victims
        .iter()
        .take(3)
        .map(|p| p.display().to_string())
        .collect();
    sidecar.insert(
        id.clone(),
        inc_victims
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
    );
    candidates.push(build_candidate(CandidateSpec {
        id: id.clone(),
        category: "IncrementalPrune",
        title: format!("Rust冗余增量会话裁枝: {label}"),
        path: bkt,
        total_bytes_for_display: total_bytes,
        reclaimable_bytes: inc_recl,
        safe_auto: !locked,
        locked,
        reason: format!(
            "保留每crate最新增量会话及<{inc_window_h:.0}h活跃分片，安全裁枝 {} 个历史副本",
            inc_victims.len()
        ),
        action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
        action_meta: json!({
            "pathCount": inc_victims.len(),
            "samplePaths": samples,
            "sidecarRef": format!("autogc-paths.json#{id}"),
        }),
    }));
}

/// Append a short hash suffix derived from `rel_tag` to prevent duplicate `CargoSweep` titles.
#[must_use]
pub fn format_cargo_sweep_title(pkg: &str, dev_tag: &str, rel_tag: &str) -> String {
    let leaf = rel_tag
        .rsplit(['\\', '/'])
        .find(|s| !s.is_empty())
        .unwrap_or(rel_tag);
    let short: String = leaf
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if short.is_empty() {
        format!("Cargo构建裁枝: {pkg} [{dev_tag}]")
    } else {
        format!("Cargo构建裁枝: {pkg} [{dev_tag}] #{short}")
    }
}

/// Normalize IEEE-754 negative zero (`-0.0`) to `+0.0` for clean JSON/Markdown serialization.
#[must_use]
pub fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Given `(per_bucket_cap_excess, post_inc_bytes, locked, max_write_ft)` entries and an optional
/// global `total_cap_bytes`, return the combined excess bytes to prune per entry.
///
/// Oldest unlocked buckets (`max_write_ft` ascending) absorb any remaining global overage after
/// per-bucket caps are applied, while locked buckets are never selected.
#[must_use]
pub fn compute_total_budget_excess(
    entries: &[(u64, u64, bool, u64)],
    total_cap_bytes: Option<u64>,
) -> Vec<u64> {
    let mut excess: Vec<u64> = entries.iter().map(|e| e.0).collect();
    let Some(cap) = total_cap_bytes.filter(|&c| c > 0) else {
        return excess;
    };
    let mut remaining_total: u64 = entries
        .iter()
        .map(|(per_cap_ex, post_inc, _, _)| post_inc.saturating_sub(*per_cap_ex))
        .fold(0u64, u64::saturating_add);
    if remaining_total <= cap {
        return excess;
    }
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| (entries[i].3, i));
    for idx in order {
        if remaining_total <= cap {
            break;
        }
        let (per_cap_ex, post_inc, locked, _) = entries[idx];
        if locked {
            continue;
        }
        let room = post_inc.saturating_sub(per_cap_ex);
        if room == 0 {
            continue;
        }
        let need = remaining_total.saturating_sub(cap);
        let take = room.min(need);
        excess[idx] = per_cap_ex.saturating_add(take);
        remaining_total = remaining_total.saturating_sub(take);
    }
    excess
}
