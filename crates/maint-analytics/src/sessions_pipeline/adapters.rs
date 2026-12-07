use crate::sessions_antigravity::{
    collect_antigravity_family, join_native_rel, mb_f, stat_file_ntfs, AgentStats,
    AntigravityCollectCtx, SessionIndexRow,
};
use crate::sessions_core::WorkspaceNormCfg;
use crate::sessions_other::{
    collect_codex_family, collect_misc_light_agent, collect_sqlite_opencode_or_zcode,
    collect_workbuddy_or_dsh, CodexCollectCtx, SqliteAgentCtx,
};
use crate::usage_ledger::LedgerSessionTokens;
use maint_core::config::catalog::{
    ACTION_KIND_QUARANTINE_CLEAN, ACTION_KIND_SEAL_COLD_ARCHIVE,
    RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE, RULE_SESSION_BRAIN_MEDIA, RULE_SESSION_BRAIN_SCRATCH,
    RULE_SESSION_ELECTRON_CACHE, RULE_SESSION_LOGS_CHUNKS, RULE_SESSION_OLD_BIN,
    RULE_SESSION_ORPHAN_WAL, RULE_SESSION_ROLLOUT_LOGS, RULE_SESSION_SCRATCH_TARGETS,
    RULE_SESSION_SUBAGENT_ARTIFACTS, RULE_SESSION_SUBAGENT_COLD, RULE_SESSION_SYSGEN_SHARDS,
    RULE_SESSION_TRANSCRIPT_FULL, SESSION_ROLE_SUBAGENT,
};
use maint_core::config::{
    default_agent_catalog_doc, ActionTier, AgentAdapterSpec, GeminiGovCfg, Policy,
};
use maint_core::math::{round_n, SECS_PER_DAY_F64};
use maint_core::{glob_match_relpath_ci, FastHashMap, FastHashSet};
use maint_win32::filesystem_ntfs::{
    walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReclaimCandidateItem {
    pub rule_id: String,
    pub agent: String,
    pub title: String,
    pub path: String,
    pub bytes: u64,
    pub mb: f64,
    pub action_kind: String,
    pub tier: String,
    pub safe_auto: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
    #[serde(default)]
    pub age_days: f64,
    #[serde(default)]
    pub require_distilled: bool,
    #[serde(default)]
    pub distilled_verified: bool,
    #[serde(default)]
    pub is_subagent: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_label: String,
    #[serde(default)]
    pub signal_score: u32,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub parent_active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MagpieRequestArchiveCands {
    #[serde(rename = "totalFiles")]
    pub total_files: usize,
    #[serde(rename = "totalPhysicalMb")]
    pub total_physical_mb: f64,
    #[serde(rename = "compactCount")]
    pub compact_count: usize,
    #[serde(rename = "compactTargetLogicalMb")]
    pub compact_target_logical_mb: f64,
    #[serde(rename = "compactEstSavedMb")]
    pub compact_est_saved_mb: f64,
    #[serde(rename = "compactPaths")]
    pub compact_paths: Vec<String>,
    #[serde(rename = "pruneFilesCount")]
    pub prune_files_count: usize,
    #[serde(rename = "prunePhysicalMb")]
    pub prune_physical_mb: f64,
    #[serde(rename = "pruneFiles")]
    pub prune_files: Vec<String>,
}

/// Scan configured agent archive directories for cold compression (`LZX`) and stale file pruning.
pub(super) fn scan_agent_archive_dirs(
    adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    default_comp_days: f64,
    default_prune_days: f64,
    now_ts: f64,
) -> MagpieRequestArchiveCands {
    let mut candidate_files: Vec<(PathBuf, f64, f64)> = Vec::new();
    for ad in adapters {
        if !ad.enabled || ad.archive_dirs.is_empty() {
            continue;
        }
        let comp_days = if ad.archive_compact_days > 0 {
            ad.archive_compact_days as f64
        } else {
            default_comp_days
        };
        let prune_days = if ad.archive_prune_days > 0 {
            ad.archive_prune_days as f64
        } else {
            default_prune_days
        };
        for raw_dir in &ad.archive_dirs {
            let ra_dir = expand_adapter_path(raw_dir, home, roam_app);
            if !ra_dir.is_dir() {
                continue;
            }
            let mut stack = vec![ra_dir];
            while let Some(cur) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&cur) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let p = ent.path();
                    let Ok(meta) = std::fs::symlink_metadata(&p) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    if meta.is_dir() {
                        stack.push(p);
                    } else if meta.is_file() {
                        candidate_files.push((p, comp_days, prune_days));
                    }
                }
            }
        }
    }
    enum RaFileClass {
        Compact(String, u64),
        Prune(String, u64),
        Keep,
    }
    let total_files = candidate_files.len();
    let per_file: Vec<(u64, RaFileClass)> = candidate_files
        .into_par_iter()
        .map(|(p, comp_days, prune_days)| {
            let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
            let age_d = ((now_ts - mt) / SECS_PER_DAY_F64).max(0.0);
            if age_d >= prune_days {
                (p_sz, RaFileClass::Prune(p.display().to_string(), p_sz))
            } else if age_d >= comp_days && !is_c && l >= maint_win32::wof::DEFAULT_LZX_MIN_BYTES {
                (p_sz, RaFileClass::Compact(p.display().to_string(), l))
            } else {
                (p_sz, RaFileClass::Keep)
            }
        })
        .collect();

    let mut comp_paths = Vec::new();
    let mut comp_logical = 0u64;
    let mut prune_files = Vec::new();
    let mut prune_physical = 0u64;
    let mut total_physical = 0u64;
    for (p_sz, cls) in per_file {
        total_physical += p_sz;
        match cls {
            RaFileClass::Compact(cp, l) => {
                comp_paths.push(cp);
                comp_logical += l;
            }
            RaFileClass::Prune(pp, ps) => {
                prune_files.push(pp);
                prune_physical += ps;
            }
            RaFileClass::Keep => {}
        }
    }
    let cl_mb = mb_f(comp_logical);
    MagpieRequestArchiveCands {
        total_files,
        total_physical_mb: mb_f(total_physical),
        compact_count: comp_paths.len(),
        compact_target_logical_mb: cl_mb,
        compact_est_saved_mb: round_n(cl_mb * 0.75, 1),
        compact_paths: comp_paths,
        prune_files_count: prune_files.len(),
        prune_physical_mb: mb_f(prune_physical),
        prune_files,
    }
}

pub(super) fn load_gateway_tracking(
    adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    policy: Option<&Policy>,
) -> (HashSet<String>, HashSet<String>) {
    let mut distill_ids = HashSet::new();
    let mut gob_stems = HashSet::new();
    let mut loaded_from_cfg = false;

    if let Some(pol) = policy {
        for gw in &pol.session_governance.gateway_interop {
            if !gw.enabled {
                continue;
            }
            loaded_from_cfg = true;
            if !gw.tracking_distill_json.trim().is_empty() {
                let dp = expand_adapter_path(&gw.tracking_distill_json, home, roam_app);
                if let Ok(obj) = maint_core::sync::read_json_no_bom::<Value>(&dp) {
                    if let Some(done) = obj.get("done").and_then(Value::as_object) {
                        for k in done.keys() {
                            if let Some((_, tail)) = k.split_once('/') {
                                distill_ids.insert(tail.to_owned());
                            }
                        }
                    }
                }
            }
            if !gw.calls_cache_dir.trim().is_empty() {
                let cdir = expand_adapter_path(&gw.calls_cache_dir, home, roam_app);
                let ext_want = gw.calls_cache_ext.trim().trim_start_matches('.');
                if let Ok(rd) = std::fs::read_dir(&cdir) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        let ext_ok = ext_want.is_empty()
                            || p.extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case(ext_want));
                        if ext_ok {
                            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                                gob_stems.insert(stem.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    if !loaded_from_cfg {
        if let Some(mp) = adapters
            .iter()
            .find(|a| a.enabled && a.id.eq_ignore_ascii_case("magpie"))
        {
            for raw in &mp.store_paths {
                let base = expand_adapter_path(raw, home, roam_app);
                let dp = base.join("distill.json");
                if let Ok(obj) = maint_core::sync::read_json_no_bom::<Value>(&dp) {
                    if let Some(done) = obj.get("done").and_then(Value::as_object) {
                        for k in done.keys() {
                            if let Some((_, tail)) = k.split_once('/') {
                                distill_ids.insert(tail.to_owned());
                            }
                        }
                    }
                }
            }
            for raw in &mp.extra_cache_dirs {
                let c15 = expand_adapter_path(raw, home, roam_app).join("calls-v15");
                if let Ok(rd) = std::fs::read_dir(&c15) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("gob") {
                            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                                gob_stems.insert(stem.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }
    (distill_ids, gob_stems)
}

#[cfg(test)]
fn spec(
    id: &str,
    kind: &str,
    stores: &[&str],
    bins: &[&str],
    db_rel: &str,
    extra: &[&str],
    rollout: &str,
) -> AgentAdapterSpec {
    AgentAdapterSpec {
        id: id.to_owned(),
        kind: kind.to_owned(),
        store_paths: stores.iter().map(|s| (*s).to_owned()).collect(),
        bin_paths: bins.iter().map(|s| (*s).to_owned()).collect(),
        db_rel: db_rel.to_owned(),
        extra_cache_dirs: extra.iter().map(|s| (*s).to_owned()).collect(),
        rollout_rel: rollout.to_owned(),
        enabled: true,
        ..Default::default()
    }
}

/// Neutral baseline returns empty adapters; host-specific adapters are populated via `policy.agent_adapters` or `init --discover`.
#[must_use]
pub fn default_agent_adapters() -> Vec<AgentAdapterSpec> {
    Vec::new()
}

/// Resolve active agent adapters strictly from `policy.agent_adapters` when non-empty,
/// or automatically discover present built-in catalog adapters under `session_governance.adapter_discovery_mode = "auto_present_readonly"`.
#[must_use]
pub fn resolve_effective_adapters_for_home(
    policy: Option<&Policy>,
    home: &Path,
    roam_app: &Path,
    main_dir: Option<&Path>,
) -> Vec<AgentAdapterSpec> {
    let cat_doc = main_dir
        .and_then(|d| maint_core::cached_agent_catalog(d).ok())
        .map(|arc| (*arc).clone())
        .unwrap_or_else(|| default_agent_catalog_doc().clone());
    let configured = policy.map(|p| p.agent_adapters.as_slice()).unwrap_or(&[]);
    let mut out: Vec<AgentAdapterSpec> = if !configured.is_empty() {
        configured
            .iter()
            .filter(|a| a.enabled)
            .cloned()
            .map(|mut a| {
                if let Some(base) = cat_doc
                    .adapters
                    .iter()
                    .find(|d| d.id.eq_ignore_ascii_case(&a.id))
                {
                    if a.parser.is_none() {
                        a.parser = base.parser.clone();
                    }
                    if a.compression.is_none() {
                        a.compression = base.compression.clone();
                    }
                    if a.reclaim_rules.is_empty() {
                        a.reclaim_rules = base.reclaim_rules.clone();
                    }
                }
                a
            })
            .collect()
    } else {
        let auto_present = policy.is_none_or(|p| p.session_governance.is_auto_present_readonly());
        if !auto_present || home.as_os_str().is_empty() {
            return Vec::new();
        }
        cat_doc
            .adapters
            .into_iter()
            .filter(|ad| {
                ad.enabled
                    && ad
                        .store_paths
                        .iter()
                        .chain(ad.archive_dirs.iter())
                        .any(|raw| expand_adapter_path(raw, home, roam_app).exists())
            })
            .collect()
    };

    if let Some(pol) = policy {
        apply_adapter_overrides(&mut out, &pol.session_governance.adapter_overrides);
    }
    out
}

fn apply_adapter_overrides(
    adapters: &mut Vec<AgentAdapterSpec>,
    overrides: &std::collections::BTreeMap<String, maint_core::config::AdapterOverrideSpec>,
) {
    if overrides.is_empty() {
        return;
    }
    adapters.retain_mut(|ad| {
        let Some((_, ov)) = overrides
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&ad.id))
        else {
            return true;
        };
        if ov.enabled == Some(false) {
            return false;
        }
        if let Some(en) = ov.enabled {
            ad.enabled = en;
        }
        if let Some(lzx) = ov.lzx_compress_enabled {
            ad.lzx_compress_enabled = lzx;
        }
        if let Some(d) = ov.archive_compact_days {
            ad.archive_compact_days = d;
        }
        if let Some(d) = ov.archive_prune_days {
            ad.archive_prune_days = d;
        }
        if let Some(d) = ov.log_prune_days {
            ad.log_prune_days = d;
        }
        if let Some(ref comp) = ov.compression {
            ad.compression = Some(comp.clone());
        }
        if !ov.reclaim_rule_overrides.is_empty() {
            ad.reclaim_rules.retain_mut(|rule| {
                let Some((_, r_ov)) = ov
                    .reclaim_rule_overrides
                    .iter()
                    .find(|(rk, _)| rk.eq_ignore_ascii_case(&rule.id))
                else {
                    return true;
                };
                if r_ov.enabled == Some(false) {
                    return false;
                }
                if let Some(age) = r_ov.min_age_days {
                    rule.min_age_days = age;
                }
                if let Some(bytes) = r_ov.min_bytes {
                    rule.min_bytes = bytes;
                }
                if let Some(safe) = r_ov.safe_auto {
                    rule.safe_auto = safe;
                }
                if let Some(req_d) = r_ov.require_distilled_backup {
                    rule.require_distilled_backup = req_d;
                }
                if let Some(ref ak) = r_ov.action_kind {
                    rule.action_kind = ak.clone();
                }
                if let Some(ref excl) = r_ov.exclude_globs {
                    rule.exclude_globs = excl.clone();
                }
                true
            });
        }
        for extra in &ov.extra_reclaim_rules {
            if let Some(slot) = ad
                .reclaim_rules
                .iter_mut()
                .find(|r| r.id.eq_ignore_ascii_case(&extra.id))
            {
                *slot = extra.clone();
            } else {
                ad.reclaim_rules.push(extra.clone());
            }
        }
        true
    });
}

/// Resolve active agent adapters from `policy.agent_adapters` (or auto-present host catalog when configured).
#[must_use]
pub fn resolve_effective_adapters(policy: Option<&Policy>) -> Vec<AgentAdapterSpec> {
    let home = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_default();
    let roam = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    resolve_effective_adapters_for_home(policy, &home, &roam, None)
}

pub(super) fn expand_adapter_path(raw: &str, home: &Path, roam_app: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.contains("%APPDATA%") || trimmed.contains("%appdata%") {
        let rep = trimmed
            .replace("%APPDATA%", &roam_app.to_string_lossy())
            .replace("%appdata%", &roam_app.to_string_lossy());
        return maint_core::expand_home_and_env(&rep, home);
    }
    maint_core::expand_home_and_env(trimmed, home)
}

pub(super) struct AdapterCollectArgs<'a> {
    pub home: &'a Path,
    pub roam_app: &'a Path,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub policy_cfg: &'a GeminiGovCfg,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut HashMap<String, Value>,
    pub active_conv: &'a str,
    pub ledger_sess_map: &'a FastHashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
}

pub(super) fn collect_by_adapter_specs(
    adapters: &[AgentAdapterSpec],
    args: &mut AdapterCollectArgs<'_>,
) -> (Vec<SessionIndexRow>, Vec<AgentStats>) {
    let mut all_rows: Vec<SessionIndexRow> = Vec::new();
    let mut agent_stats: Vec<AgentStats> = Vec::new();

    for spec in adapters {
        let store_dir = spec
            .store_paths
            .iter()
            .map(|p| expand_adapter_path(p, args.home, args.roam_app))
            .find(|p| p.exists());
        let Some(base_dir) = store_dir else {
            continue;
        };
        let bin_dir = spec
            .bin_paths
            .iter()
            .map(|p| expand_adapter_path(p, args.home, args.roam_app))
            .find(|p| p.exists());

        let driver = spec
            .parser
            .as_ref()
            .map(|p| p.driver.as_str())
            .filter(|d| !d.trim().is_empty())
            .unwrap_or(spec.kind.as_str())
            .to_ascii_lowercase();

        match driver.as_str() {
            "antigravity" | "protobuf_plus_jsonl" => {
                let mut ctx = AntigravityCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    bin_dir: bin_dir.as_deref(),
                    mode: args.mode,
                    hot_days: args.hot_days,
                    policy_cfg: args.policy_cfg,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    active_conv: args.active_conv,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_antigravity_family(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "codex" => {
                let mut ctx = CodexCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_codex_family(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "workbuddy" | "dsh" | "codex_compact" | "jsonl_turns" | "jsonl_zst" => {
                let mut ctx = CodexCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_workbuddy_or_dsh(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "sqlite" | "sqlite_query" => {
                let db_cands: Vec<&str> = spec
                    .db_rel
                    .split(['|', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let picked_db = db_cands
                    .iter()
                    .copied()
                    .find(|rel| join_native_rel(&base_dir, rel).is_file())
                    .or_else(|| db_cands.first().copied())
                    .unwrap_or("db.sqlite");
                let extra: Vec<PathBuf> = spec
                    .extra_cache_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, args.home, args.roam_app))
                    .collect();
                let rollout = (!spec.rollout_rel.trim().is_empty())
                    .then(|| join_native_rel(&base_dir, &spec.rollout_rel));
                let mut ctx = SqliteAgentCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    db_rel: picked_db,
                    extra_cache_dirs: &extra,
                    rollout_dir: rollout.as_deref(),
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_sqlite_opencode_or_zcode(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            _ => {
                let (r, s) =
                    collect_misc_light_agent(&spec.id, &base_dir, args.comp_days, args.gob_stems);
                all_rows.extend(r);
                agent_stats.push(s);
            }
        }
    }

    (all_rows, agent_stats)
}

/// Extract normalized session ID hint from brain/conversation/rollout/subagent path when applicable.
fn infer_session_id_from_path(raw: &str) -> String {
    let p = Path::new(raw);
    for comp in p.components() {
        let s = comp.as_os_str().to_string_lossy();
        let stem = s.strip_suffix(".db").unwrap_or(&s);
        if maint_core::is_ascii_uuid(stem) {
            return stem.to_ascii_lowercase();
        }
    }
    if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
        if let Some(uid) = crate::sessions_other::helpers::extract_uuid_from_filename(fname) {
            return uid;
        }
        let clean = fname
            .strip_suffix(".jsonl.zstd")
            .or_else(|| fname.strip_suffix(".jsonl.zst"))
            .or_else(|| fname.strip_suffix(".jsonl"))
            .or_else(|| fname.strip_suffix(".json"))
            .unwrap_or(fname)
            .to_ascii_lowercase();
        if clean.starts_with("agent-") || clean.contains("subagent") {
            return clean;
        }
    }
    String::new()
}

/// Convert legacy structured per-agent reclaim buckets + archive prune files + declarative
/// `AgentAdapterSpec::reclaim_rules` into unified `ReclaimCandidateItem`s cleanly.
pub(super) fn collect_reclaim_candidates(
    adapters: &[AgentAdapterSpec],
    home: &Path,
    roam_app: &Path,
    now_ts: f64,
    all_rows: &[SessionIndexRow],
    agent_stats: &[AgentStats],
    ra_cands: &MagpieRequestArchiveCands,
) -> Vec<ReclaimCandidateItem> {
    let mut row_by_key: FastHashMap<(String, String), &SessionIndexRow> = FastHashMap::default();
    let mut active_sessions: FastHashSet<(String, String)> = FastHashSet::default();
    let mut pinned_sessions: FastHashSet<(String, String)> = FastHashSet::default();
    for r in all_rows {
        let key = (r.agent.to_ascii_lowercase(), r.id.to_ascii_lowercase());
        if r.hot {
            active_sessions.insert(key.clone());
        }
        if r.pinned {
            pinned_sessions.insert(key.clone());
        }
        row_by_key.insert(key, r);
    }
    let mut source_to_key: FastHashMap<String, (String, String)> = FastHashMap::default();
    for st in agent_stats {
        let ag_low = st.agent.to_ascii_lowercase();
        for (sid, spath) in &st.source_paths {
            source_to_key.insert(
                spath.to_ascii_lowercase(),
                (ag_low.clone(), sid.to_ascii_lowercase()),
            );
        }
    }

    let mut out = Vec::new();
    let mut seen: FastHashSet<String> = FastHashSet::default();
    let mut push_item = |rule_id: &str,
                         agent: &str,
                         title: &str,
                         path: String,
                         bytes: u64,
                         action_kind: &str,
                         tier: ActionTier,
                         safe_auto: bool,
                         age_override: Option<f64>,
                         req_distilled: bool| {
        if path.is_empty() || !seen.insert(path.to_ascii_lowercase()) {
            return;
        }
        let eff_bytes = if bytes > 0 {
            bytes
        } else {
            maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple(Path::new(&path), true)
                .physical_bytes
        };
        if eff_bytes == 0 && !rule_id.eq(RULE_SESSION_ORPHAN_WAL) {
            return;
        }
        let path_low = path.to_ascii_lowercase();
        let session_id = source_to_key
            .get(&path_low)
            .map(|(_, sid)| sid.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| infer_session_id_from_path(&path));
        let sess_key = (agent.to_ascii_lowercase(), session_id.clone());
        let row_opt = (!session_id.is_empty())
            .then(|| row_by_key.get(&sess_key).copied())
            .flatten();
        let distilled_verified = if !session_id.is_empty() {
            row_opt.is_some_and(|r| !r.distilled_path.is_empty())
        } else {
            !req_distilled
        };
        let is_subagent = row_opt.is_some_and(|r| r.role == SESSION_ROLE_SUBAGENT)
            || rule_id == RULE_SESSION_SUBAGENT_COLD
            || rule_id == RULE_SESSION_SUBAGENT_ARTIFACTS
            || rule_id.contains(SESSION_ROLE_SUBAGENT);
        let role_label = row_opt
            .and_then(|r| r.subagent_meta.as_ref())
            .map(|m| {
                if !m.role_label.is_empty() {
                    m.role_label.clone()
                } else {
                    m.type_name.clone()
                }
            })
            .unwrap_or_default();
        let signal_score = row_opt.map_or(0, |r| r.signal_score);
        let parent_pinned = row_opt.is_some_and(|r| {
            !r.parent_id.is_empty()
                && pinned_sessions
                    .contains(&(agent.to_ascii_lowercase(), r.parent_id.to_ascii_lowercase()))
        });
        let pinned = row_opt.is_some_and(|r| r.pinned) || parent_pinned;
        let parent_active = row_opt.is_some_and(|r| {
            r.hot
                || (!r.parent_id.is_empty()
                    && active_sessions
                        .contains(&(agent.to_ascii_lowercase(), r.parent_id.to_ascii_lowercase())))
        });
        let age_days = age_override
            .or_else(|| row_opt.map(|r| r.age_days))
            .unwrap_or_else(|| {
                let (_, _, _, mt) = stat_file_ntfs(Path::new(&path));
                if mt > 0.0 {
                    round_n(((now_ts - mt) / SECS_PER_DAY_F64).max(0.0), 1)
                } else {
                    0.0
                }
            });
        out.push(ReclaimCandidateItem {
            rule_id: rule_id.to_owned(),
            agent: agent.to_owned(),
            title: title.to_owned(),
            path,
            bytes: eff_bytes,
            mb: mb_f(eff_bytes),
            action_kind: action_kind.to_owned(),
            tier: tier.as_str().to_owned(),
            safe_auto,
            session_id,
            age_days,
            require_distilled: req_distilled,
            distilled_verified,
            is_subagent,
            role_label,
            signal_score,
            pinned,
            parent_active,
        });
    };

    for s in agent_stats {
        let c = &s.candidates;
        for p in &c.old_bin_files {
            push_item(
                RULE_SESSION_OLD_BIN,
                &s.agent,
                "Old language-server binary remnants",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.scratch_dirs {
            push_item(
                RULE_SESSION_SCRATCH_TARGETS,
                &s.agent,
                "Stale scratch directories",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.tf_files {
            push_item(
                RULE_SESSION_TRANSCRIPT_FULL,
                &s.agent,
                "Redundant transcript_full.jsonl backup",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                true,
            );
        }
        for p in &c.logs_chunks_dirs {
            push_item(
                RULE_SESSION_LOGS_CHUNKS,
                &s.agent,
                "Cold transcript log chunks",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.brain_media_files {
            push_item(
                RULE_SESSION_BRAIN_MEDIA,
                &s.agent,
                "Aged non-uploaded screenshots/recordings",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T2UserApprovalGated,
                false,
                None,
                false,
            );
        }
        for p in &c.shard_dirs {
            push_item(
                RULE_SESSION_SYSGEN_SHARDS,
                &s.agent,
                "Aged .system_generated temp shards",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.zcode_cache_dirs {
            push_item(
                RULE_SESSION_ELECTRON_CACHE,
                &s.agent,
                "Rebuildable Electron GPU/Code caches",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.zcode_rollout_files {
            push_item(
                RULE_SESSION_ROLLOUT_LOGS,
                &s.agent,
                "Aged model-io rollout logs",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.subagent_artifact_paths {
            push_item(
                RULE_SESSION_SUBAGENT_ARTIFACTS,
                &s.agent,
                "Cold SubAgent heavy payload artifacts (scratch/chunks/steps)",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                false,
                None,
                true,
            );
        }
        for p in &c.brain_scratch_dirs {
            push_item(
                RULE_SESSION_BRAIN_SCRATCH,
                &s.agent,
                "Cold brain/<id>/scratch sandbox directories",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                None,
                false,
            );
        }
        for p in &c.orphan_wal_files {
            push_item(
                RULE_SESSION_ORPHAN_WAL,
                &s.agent,
                "Orphan SQLite -wal/-shm sidecar without parent .db",
                p.clone(),
                0,
                ACTION_KIND_QUARANTINE_CLEAN,
                ActionTier::T1UserAutoSafe,
                true,
                Some(3.0),
                false,
            );
        }
        for p in &c.sub_arch_paths {
            push_item(
                RULE_SESSION_SUBAGENT_COLD,
                &s.agent,
                "Cold subagent/archived session store",
                p.clone(),
                0,
                ACTION_KIND_SEAL_COLD_ARCHIVE,
                ActionTier::T2UserApprovalGated,
                false,
                None,
                true,
            );
        }
    }

    for p in &ra_cands.prune_files {
        push_item(
            RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE,
            "magpie",
            "Aged gateway request-archive payloads",
            p.clone(),
            0,
            ACTION_KIND_QUARANTINE_CLEAN,
            ActionTier::T1UserAutoSafe,
            true,
            None,
            false,
        );
    }

    // Declarative generic reclaim rule evaluator across configured `AgentAdapterSpec::reclaim_rules`.
    for ad in adapters {
        if !ad.enabled || ad.reclaim_rules.is_empty() {
            continue;
        }
        for rule in &ad.reclaim_rules {
            let is_clean_or_seal = matches!(
                rule.action_kind.as_str(),
                "QuarantineClean" | "SealColdArchive"
            );
            if !is_clean_or_seal || rule.rel_globs.is_empty() {
                continue;
            }
            if !rule.lock_procs.is_empty()
                && maint_win32::any_process_matches_ci(&rule.lock_procs, &[])
            {
                continue;
            }
            let roots: Vec<PathBuf> = match rule.scope.as_str() {
                "bin_dir" => ad
                    .bin_paths
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                "archive_dir" => ad
                    .archive_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                "extra_cache" => ad
                    .extra_cache_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                "store_root" => ad
                    .store_paths
                    .iter()
                    .map(|p| expand_adapter_path(p, home, roam_app))
                    .collect(),
                _ => continue,
            };
            for root in roots {
                if !root.is_dir() {
                    continue;
                }
                struct ReclaimWalkSink<'a> {
                    root: &'a Path,
                    rel_globs: &'a [String],
                    exclude_globs: &'a [String],
                    now_ts: f64,
                    min_age_days: f64,
                    min_bytes: u64,
                    out: std::sync::Mutex<Vec<(String, u64)>>,
                }
                impl DirVisitSink for ReclaimWalkSink<'_> {
                    type Local = Vec<(String, u64)>;

                    fn should_enter_dir(
                        &self,
                        local: &mut Self::Local,
                        entry: &KernelEntryRef<'_>,
                    ) -> bool {
                        use std::os::windows::ffi::OsStringExt;
                        let p = entry
                            .parent_dir
                            .join(std::ffi::OsString::from_wide(entry.name_u16));
                        let Ok(rel) = p.strip_prefix(self.root) else {
                            return false;
                        };
                        let rel_s = rel.to_string_lossy().replace('\\', "/");
                        if self
                            .rel_globs
                            .iter()
                            .any(|g| glob_match_relpath_ci(g, &rel_s))
                            && !self
                                .exclude_globs
                                .iter()
                                .any(|g| glob_match_relpath_ci(g, &rel_s))
                        {
                            let (l, p_sz, _c, mt) = stat_file_ntfs(&p);
                            let age_d = ((self.now_ts - mt) / 86_400.0).max(0.0);
                            let sz = p_sz.max(l);
                            if age_d >= self.min_age_days && sz >= self.min_bytes {
                                local.push((p.display().to_string(), sz));
                            }
                        }
                        rel.components().count() < 4
                    }

                    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                        use std::os::windows::ffi::OsStringExt;
                        let p = entry
                            .parent_dir
                            .join(std::ffi::OsString::from_wide(entry.name_u16));
                        let Ok(rel) = p.strip_prefix(self.root) else {
                            return;
                        };
                        let rel_s = rel.to_string_lossy().replace('\\', "/");
                        if !self
                            .rel_globs
                            .iter()
                            .any(|g| glob_match_relpath_ci(g, &rel_s))
                            || self
                                .exclude_globs
                                .iter()
                                .any(|g| glob_match_relpath_ci(g, &rel_s))
                        {
                            return;
                        }
                        let (l, p_sz, _c, mt) = stat_file_ntfs(&p);
                        let age_d = ((self.now_ts - mt) / 86_400.0).max(0.0);
                        let sz = p_sz.max(l);
                        if age_d >= self.min_age_days
                            && sz >= self.min_bytes
                            && !maint_win32::is_file_locked(&p)
                        {
                            local.push((p.display().to_string(), sz));
                        }
                    }

                    fn merge(&self, locals: Vec<Self::Local>) {
                        if let Ok(mut g) = self.out.lock() {
                            for l in locals {
                                g.extend(l);
                            }
                        }
                    }
                }
                let sink = ReclaimWalkSink {
                    root: &root,
                    rel_globs: &rule.rel_globs,
                    exclude_globs: &rule.exclude_globs,
                    now_ts,
                    min_age_days: f64::from(rule.min_age_days),
                    min_bytes: rule.min_bytes,
                    out: std::sync::Mutex::new(Vec::new()),
                };
                walk_kernel_tree_with(
                    &root,
                    KernelDirScanOpts {
                        max_depth: Some(4),
                        ..Default::default()
                    },
                    1,
                    false,
                    &sink,
                );
                if let Ok(hits) = sink.out.into_inner() {
                    for (path_str, sz) in hits {
                        push_item(
                            &rule.id,
                            &ad.id,
                            &rule.title,
                            path_str,
                            sz,
                            &rule.action_kind,
                            rule.tier,
                            rule.safe_auto,
                            None,
                            rule.require_distilled_backup,
                        );
                    }
                }
            }
        }
    }

    let _ = BTreeMap::<String, u64>::new();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_agent_adapter_spec_overrides_defaults_and_discovers_light_store() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let home = td.path();
        let custom_store = home.join(".my-agent");
        assert!(std::fs::create_dir_all(&custom_store).is_ok());
        assert!(std::fs::write(custom_store.join("trace.jsonl"), "{}\n").is_ok());

        let pol = Policy {
            agent_adapters: vec![
                spec("my-agent", "light", &["~/.my-agent"], &[], "", &[], ""),
                AgentAdapterSpec {
                    enabled: false,
                    ..spec(
                        "disabled-agent",
                        "light",
                        &["~/.disabled"],
                        &[],
                        "",
                        &[],
                        "",
                    )
                },
            ],
            ..Default::default()
        };
        let effective = resolve_effective_adapters(Some(&pol));
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].id, "my-agent");

        let mut db_cache = HashMap::new();
        let gob_stems = HashSet::new();
        let mp_ids = HashSet::new();
        let ledger_map = FastHashMap::default();
        let ws_norm = WorkspaceNormCfg::default();
        let roam = home.join("Roaming");
        let dist = td.path().join("dist");
        let mut args = AdapterCollectArgs {
            home,
            roam_app: &roam,
            mode: "audit",
            hot_days: 3,
            comp_days: 3,
            policy_cfg: &pol.gemini_governance,
            noise_keywords: &pol.dev_memory_sync.noise_keywords,
            gob_stems: &gob_stems,
            mp_distill_ids: &mp_ids,
            distilled_root: &dist,
            db_cache: &mut db_cache,
            active_conv: "",
            ledger_sess_map: &ledger_map,
            workspace_norm: &ws_norm,
        };
        let (_rows, stats) = collect_by_adapter_specs(&effective, &mut args);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].agent, "my-agent");
    }

    #[test]
    fn auto_present_readonly_discovers_present_store_and_explicit_only_skips() {
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path();
        let claude_proj = home.join(".claude").join("projects").join("demo");
        assert!(std::fs::create_dir_all(&claude_proj).is_ok());
        assert!(std::fs::write(
            claude_proj.join("c1.jsonl"),
            r#"{"type":"user","cwd":"R:/CODE/demo","message":{"role":"user","content":"Fix WAL sidecar WOF check"}}"#
        )
        .is_ok());

        let roam = home.join("Roaming");
        let pol_auto = Policy::default();
        let discovered = resolve_effective_adapters_for_home(Some(&pol_auto), home, &roam, None);
        assert!(discovered.iter().any(|a| a.id == "claude"));

        let mut pol_explicit = Policy::default();
        pol_explicit.session_governance.adapter_discovery_mode = "explicit_only".to_owned();
        let skipped = resolve_effective_adapters_for_home(Some(&pol_explicit), home, &roam, None);
        assert!(skipped.is_empty());
    }
}
