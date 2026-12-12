use super::rules::AutoGcAction;
use super::runner::{AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts};
use super::scanners::append_gc_log;
use crate::gc::{gc_drive_key, GcLedgerItem};
#[cfg(feature = "sqlite-sessions")]
use crate::sessions_pipeline::{run_unified_pipeline_filtered, UnifiedPipelineOpts};
use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_core::math::{bytes_to_mb, BYTES_PER_MIB, BYTES_PER_MIB_U64};
#[cfg(feature = "sqlite-sessions")]
use maint_core::sync::read_json_no_bom;
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel_simple, punch_zero_ranges_sparse, remove_tree_safe,
};
use maint_win32::git_probe::has_active_git_process_for_repo;
use maint_win32::ntfs_dedup::{link_immutable_duplicate_ntfs, NtfsImmutableLinkOutcome};
use maint_win32::os_env::run_command_in_bounded;
use maint_win32::refs_clone::{clone_file_extents_refs, RefsCloneOutcome};
use maint_win32::sys_info::find_path_executables;
use maint_win32::wof::{
    compress_file_wof, compress_tree_wof_with_skip_extensions, should_skip_wof_file_with_entropy,
    WofAlgorithm, WofCompressOpts, DEFAULT_LZX_MIN_BYTES,
};
use rayon::prelude::*;
#[cfg(feature = "sqlite-sessions")]
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration as StdDuration;

pub(crate) fn cargo_sweep_args(cap_mb: u64, days: u64, force_sweep: bool) -> Vec<String> {
    if !force_sweep && cap_mb > 0 {
        vec![
            "sweep".to_owned(),
            "--maxsize".to_owned(),
            cap_mb.to_string(),
        ]
    } else {
        vec!["sweep".to_owned(), "--time".to_owned(), days.to_string()]
    }
}

pub(super) struct LzxPolicyMatcher<'a> {
    policy: &'a Policy,
    home_low: String,
    blocked_sub_ac: Option<maint_core::AcPatternMatcher<()>>,
    agent_sub_ac: Option<maint_core::AcPatternMatcher<()>>,
    blocked_trie: maint_core::PathPrefixTrie,
    adapter_trie: maint_core::PathPrefixTrie,
    adapter_paths: Vec<(String, String)>,
}

fn push_normalized_prefix_and_canon(out: &mut Vec<String>, p: &Path) {
    let n = maint_core::config::normalize_win_path(p).to_ascii_lowercase();
    if !n.is_empty() && !out.iter().any(|existing| existing == &n) {
        out.push(n);
    }
    if let Ok(canon) = fs::canonicalize(p) {
        let cn = maint_core::config::normalize_win_path(&canon).to_ascii_lowercase();
        if !cn.is_empty() && !out.iter().any(|existing| existing == &cn) {
            out.push(cn);
        }
    }
}

fn collect_blocked_toolchain_prefixes_with_env(
    dev_root: Option<&Path>,
    home: &Path,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
    nuget_packages: Option<&Path>,
) -> Vec<String> {
    let dirs = crate::clean_catalog::resolve_toolchain_store_dirs_with_env(
        home,
        dev_root,
        cargo_home,
        rustup_home,
        nuget_packages,
    );
    let mut out = Vec::new();
    for p in dirs.cargo {
        push_normalized_prefix_and_canon(&mut out, &p.join("bin"));
    }
    for p in dirs.rustup {
        push_normalized_prefix_and_canon(&mut out, &p.join("toolchains"));
    }
    for p in dirs.nuget {
        push_normalized_prefix_and_canon(&mut out, &p);
    }
    out
}

impl<'a> LzxPolicyMatcher<'a> {
    fn new(policy: &'a Policy, main_dir: &Path, home: &Path) -> Self {
        let dev_root = policy.resolved_dev_drive();
        let cargo_env = std::env::var_os("CARGO_HOME").map(std::path::PathBuf::from);
        let rustup_env = std::env::var_os("RUSTUP_HOME").map(std::path::PathBuf::from);
        let nuget_env = std::env::var_os("NUGET_PACKAGES").map(std::path::PathBuf::from);
        Self::new_with_env(
            policy,
            main_dir,
            home,
            dev_root.as_deref(),
            cargo_env.as_deref(),
            rustup_env.as_deref(),
            nuget_env.as_deref(),
        )
    }

    pub(crate) fn new_with_env(
        policy: &'a Policy,
        main_dir: &Path,
        home: &Path,
        dev_root: Option<&Path>,
        cargo_home: Option<&Path>,
        rustup_home: Option<&Path>,
        nuget_packages: Option<&Path>,
    ) -> Self {
        let home_low = maint_core::config::normalize_win_path(home).to_ascii_lowercase();
        let mut blocked_prefixes_raw = collect_blocked_toolchain_prefixes_with_env(
            dev_root,
            home,
            cargo_home,
            rustup_home,
            nuget_packages,
        );
        if let Ok(plane) = maint_core::global_config_plane_pool().snapshot_for(main_dir) {
            if plane.network.profile.enabled {
                let ps = maint_core::config::normalize_win_path(
                    &plane.network.resolved_proxy_setup_dir(),
                );
                if !ps.is_empty() {
                    blocked_prefixes_raw.push(ps);
                }
            }
        }
        let blocked_trie = maint_core::PathPrefixTrie::compile(&blocked_prefixes_raw);

        let blocked_sub_ac = maint_core::AcPatternMatcher::build_ascii_ci(
            maint_core::config::catalog::DEFAULT_AUTOGC_LZX_BLOCKED_SUBSTRS
                .iter()
                .copied()
                .chain(
                    policy
                        .autogc
                        .lzx_blocked_substrings_extra
                        .iter()
                        .map(|s| s.trim()),
                )
                .filter(|s| !s.is_empty())
                .map(|s| (s, ())),
        );
        let cat_doc = maint_core::cached_agent_catalog(main_dir)
            .map(|a| (*a).clone())
            .unwrap_or_else(|_| {
                maint_core::config::session_cfg::default_agent_catalog_doc().clone()
            });
        let agent_dot_dirs = maint_core::config::catalog::collect_agent_dot_dirs(&cat_doc);
        let agent_sub_ac = maint_core::AcPatternMatcher::build_ascii_ci(
            agent_dot_dirs.iter().map(|s| (s.as_str(), ())),
        );

        let mut adapter_paths = Vec::new();
        let mut adapter_raw_paths = Vec::new();
        let effective_adapters = {
            let roam_dir = std::env::var("APPDATA")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
            crate::discovery::resolve_effective_adapters_for_home(
                Some(policy),
                home,
                &roam_dir,
                Some(main_dir),
            )
        };
        for ad in &effective_adapters {
            if !ad.enabled {
                continue;
            }
            for sp_raw in ad.archive_dirs.iter().chain(ad.store_paths.iter()) {
                let resolved = maint_core::expand_home_and_env(sp_raw, home);
                let sp = maint_core::config::normalize_win_path(&resolved).to_ascii_lowercase();
                if !sp.is_empty() {
                    adapter_raw_paths.push(sp.clone());
                    adapter_paths.push((sp, ad.id.clone()));
                }
            }
        }
        let adapter_trie = maint_core::PathPrefixTrie::compile(&adapter_raw_paths);

        Self {
            policy,
            home_low,
            blocked_sub_ac,
            agent_sub_ac,
            blocked_trie,
            adapter_trie,
            adapter_paths,
        }
    }

    fn matches_dir_prefix(norm_low: &str, dir_low: &str) -> bool {
        norm_low == dir_low
            || (norm_low.len() > dir_low.len()
                && norm_low.starts_with(dir_low)
                && norm_low.as_bytes()[dir_low.len()] == b'\\')
    }

    pub(crate) fn is_blocked(&self, path: &Path) -> bool {
        let norm = maint_core::config::normalize_win_path(path).to_ascii_lowercase();
        if norm.is_empty() {
            return true;
        }
        if self
            .blocked_sub_ac
            .as_ref()
            .is_some_and(|ac| ac.is_match(norm.as_bytes()))
        {
            return true;
        }
        if self.blocked_trie.non_empty_prefix_count() > 0
            && self.blocked_trie.contains_or_is_descendant(path)
        {
            return true;
        }
        if path.extension().and_then(|s| s.to_str()).is_some_and(|e| {
            e.eq_ignore_ascii_case("exe")
                || e.eq_ignore_ascii_case("dll")
                || e.eq_ignore_ascii_case("sys")
        }) {
            return true;
        }
        let in_adapter_store = self.adapter_trie.non_empty_prefix_count() > 0
            && self.adapter_trie.contains_or_is_descendant(path);
        let in_agent_session_store = in_adapter_store
            || self
                .agent_sub_ac
                .as_ref()
                .is_some_and(|ac| ac.is_match(norm.as_bytes()));
        if in_agent_session_store {
            return !self.home_low.is_empty()
                && !Self::matches_dir_prefix(&norm, &self.home_low)
                && self.policy.is_protected_path(path);
        }
        self.policy.is_protected_path(path)
    }

    fn classify_source(&self, raw: &str) -> String {
        let norm = maint_core::config::normalize_win_path(Path::new(raw)).to_ascii_lowercase();
        for (sp, id) in &self.adapter_paths {
            if Self::matches_dir_prefix(&norm, sp) {
                return id.clone();
            }
        }
        classify_lzx_source(raw).to_owned()
    }
}

#[cfg(test)]
pub(super) fn is_system_blocked_for_lzx(policy: &Policy, home: &Path, path: &Path) -> bool {
    LzxPolicyMatcher::new(policy, home, home).is_blocked(path)
}

#[derive(Debug, Default)]
pub(crate) struct LzxCompactStats {
    pub saved_bytes: u64,
    pub compressed_files: u64,
    pub skipped_files: u64,
    pub skipped_protected: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub by_source: BTreeMap<String, usize>,
}

pub(super) fn classify_lzx_source(raw: &str) -> &'static str {
    let low = raw.to_ascii_lowercase();
    if low.contains(r"\.codex") {
        "codex"
    } else if low.contains(r"\.claude") {
        "claude"
    } else {
        "otherAgents"
    }
}

#[cfg(test)]
pub(super) fn classify_lzx_source_with_policy(policy: &Policy, home: &Path, raw: &str) -> String {
    LzxPolicyMatcher::new(policy, home, home).classify_source(raw)
}

pub(crate) fn compact_paths_lzx_detailed(
    policy: &Policy,
    main_dir: &Path,
    home: &Path,
    out_dir: Option<&Path>,
    paths: &[String],
    log_path: &Path,
) -> LzxCompactStats {
    let mut stats = LzxCompactStats::default();
    if paths.is_empty() {
        return stats;
    }
    let matcher = LzxPolicyMatcher::new(policy, main_dir, home);
    let sources: Vec<String> = paths
        .iter()
        .map(|raw| matcher.classify_source(raw))
        .collect();
    for src in &sources {
        *stats.by_source.entry(src.clone()).or_insert(0) += 1;
    }
    #[cfg(feature = "sqlite-sessions")]
    let mut skip_db =
        out_dir.and_then(|od| maint_sessions::catalog::open_sessions_catalog(od).ok());
    #[cfg(feature = "sqlite-sessions")]
    let skip_known: Vec<bool> = paths
        .iter()
        .map(|raw| {
            let p = Path::new(raw);
            let Some(ref con) = skip_db else {
                return false;
            };
            if !p.is_file() {
                return false;
            }
            let Ok(meta) = fs::symlink_metadata(p) else {
                return false;
            };
            let mt_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_nanos()).ok())
                .unwrap_or(0);
            let sz = i64::try_from(meta.len()).unwrap_or(0);
            mt_ns > 0 && maint_sessions::catalog::is_wof_skip_cached(con, p, mt_ns, sz)
        })
        .collect();
    #[cfg(not(feature = "sqlite-sessions"))]
    let skip_known: Vec<bool> = {
        let _ = out_dir;
        vec![false; paths.len()]
    };
    struct PerPathOut {
        compressed: u64,
        skipped: u64,
        protected: u64,
        before: u64,
        after: u64,
        log_line: Option<String>,
        // ALLOW_REASON: PerPathOut.record_skip is consumed only when sqlite-sessions persists WOF skip records.
        #[cfg_attr(not(feature = "sqlite-sessions"), allow(dead_code))]
        record_skip: Option<(String, i64, i64, &'static str)>,
    }
    let wof_mode = policy.autogc.resolved_wof_algorithm();
    let entropy_th = policy.autogc.resolved_wof_entropy_threshold();
    let (max_threads, bg_prio) = crate::pool::active_guard_pool_hints();
    let per_path: Vec<PerPathOut> = crate::pool::run_in_bounded_pool(max_threads, bg_prio, || {
        paths
            .par_iter()
            .enumerate()
            .map(|(i, raw)| {
                if skip_known[i] {
                    return PerPathOut {
                        compressed: 0,
                        skipped: 1,
                        protected: 0,
                        before: 0,
                        after: 0,
                        log_line: None,
                        record_skip: None,
                    };
                }
                let p = Path::new(raw);
                if !p.exists() {
                    return PerPathOut {
                        compressed: 0,
                        skipped: 1,
                        protected: 0,
                        before: 0,
                        after: 0,
                        log_line: None,
                        record_skip: None,
                    };
                }
                if matcher.is_blocked(p) {
                    return PerPathOut {
                        compressed: 0,
                        skipped: 0,
                        protected: 1,
                        before: 0,
                        after: 0,
                        log_line: None,
                        record_skip: None,
                    };
                }
                let src = &sources[i];
                let algo = if wof_mode == "adaptive" {
                    let is_db = p.extension().and_then(|s| s.to_str()).is_some_and(|e| {
                        e.eq_ignore_ascii_case("db")
                            || e.eq_ignore_ascii_case("sqlite")
                            || e.eq_ignore_ascii_case("sqlite3")
                    });
                    if is_db {
                        WofAlgorithm::Xpress4k
                    } else if !p.is_dir() {
                        WofAlgorithm::Lzx
                    } else {
                        let _ = src;
                        WofAlgorithm::Xpress8k
                    }
                } else {
                    WofAlgorithm::from_name(wof_mode)
                };
                let b = get_dir_stats_kernel_simple(p, true).physical_bytes;
                let (mut compressed, mut skipped, mut log_line, mut record_skip) =
                    (0u64, 0u64, None, None);
                if p.is_dir() {
                    let sum = compress_tree_wof_with_skip_extensions(
                        p,
                        &WofCompressOpts {
                            algo,
                            min_bytes: DEFAULT_LZX_MIN_BYTES,
                            min_age_days: policy.autogc.resolved_wof_cold_min_age_days(),
                            prefilter_incompressible: true,
                            entropy_threshold: Some(entropy_th),
                            min_savings_pct: Some(policy.autogc.resolved_wof_min_savings_pct()),
                        },
                        &policy.autogc.wof_skip_extensions_extra,
                    );
                    compressed = sum.files_compressed;
                    skipped = sum.files_skipped;
                    log_line = Some(format!(
                        "compact_wof algo={algo:?} dir={raw} compressed={} skipped={}",
                        sum.files_compressed, sum.files_skipped
                    ));
                } else if p.is_file() {
                    let meta = fs::symlink_metadata(p).ok();
                    let len = meta.as_ref().map_or(0, fs::Metadata::len);
                    let mt_ns = meta
                        .as_ref()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .and_then(|d| i64::try_from(d.as_nanos()).ok())
                        .unwrap_or(0);
                    let attrs = {
                        #[cfg(windows)]
                        {
                            use std::os::windows::fs::MetadataExt;
                            meta.as_ref().map_or(0, MetadataExt::file_attributes)
                        }
                        #[cfg(not(windows))]
                        {
                            0u32
                        }
                    };
                    let extra_skip = p.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                        policy.autogc.wof_skip_extensions_extra.iter().any(|w| {
                            let t = w.trim().trim_start_matches('.');
                            !t.is_empty() && ext.eq_ignore_ascii_case(t)
                        })
                    });
                    if len >= DEFAULT_LZX_MIN_BYTES
                        && !extra_skip
                        && !should_skip_wof_file_with_entropy(
                            p,
                            len,
                            attrs,
                            DEFAULT_LZX_MIN_BYTES,
                            Some(entropy_th),
                        )
                    {
                        let min_pct = policy.autogc.resolved_wof_min_savings_pct();
                        match compress_file_wof(p, algo, Some(min_pct)) {
                            Ok(out) if out.compressed => compressed = 1,
                            Ok(out) => {
                                skipped = 1;
                                if mt_ns > 0 {
                                    let reason = if out.reverted_low_gain {
                                        "low_savings_reverted"
                                    } else {
                                        "not_beneficial"
                                    };
                                    record_skip = Some((
                                        raw.clone(),
                                        mt_ns,
                                        i64::try_from(len).unwrap_or(0),
                                        reason,
                                    ));
                                }
                            }
                            Err(e) => {
                                skipped = 1;
                                log_line = Some(format!("WARN compact_wof path={raw} err={e}"));
                            }
                        }
                    } else {
                        skipped = 1;
                        if mt_ns > 0 && len >= DEFAULT_LZX_MIN_BYTES {
                            record_skip = Some((
                                raw.clone(),
                                mt_ns,
                                i64::try_from(len).unwrap_or(0),
                                "high_entropy_or_attr",
                            ));
                        }
                    }
                }
                let a = if compressed > 0 {
                    get_dir_stats_kernel_simple(p, true).physical_bytes
                } else {
                    b
                };
                PerPathOut {
                    compressed,
                    skipped,
                    protected: 0,
                    before: b,
                    after: a,
                    log_line,
                    record_skip,
                }
            })
            .collect()
    });

    #[cfg(feature = "sqlite-sessions")]
    let mut pending_skips: Vec<(String, i64, i64, &'static str)> = Vec::new();
    for r in per_path {
        stats.compressed_files += r.compressed;
        stats.skipped_files += r.skipped;
        stats.skipped_protected += r.protected;
        stats.bytes_before = stats.bytes_before.saturating_add(r.before);
        stats.bytes_after = stats.bytes_after.saturating_add(r.after);
        if let Some(ln) = r.log_line {
            append_gc_log(log_path, &ln);
        }
        #[cfg(feature = "sqlite-sessions")]
        if let Some(skip_item) = r.record_skip {
            pending_skips.push(skip_item);
        }
    }
    #[cfg(feature = "sqlite-sessions")]
    if let Some(ref mut con) = skip_db {
        if !pending_skips.is_empty() {
            let batch: Vec<(&Path, i64, i64, &str)> = pending_skips
                .iter()
                .map(|(sp, mt_ns, sz, rsn)| (Path::new(sp.as_str()), *mt_ns, *sz, *rsn))
                .collect();
            maint_sessions::catalog::record_wof_skips_batch(con, &batch);
        }
    }
    stats.saved_bytes = stats.bytes_before.saturating_sub(stats.bytes_after);
    stats
}

pub(super) struct ExecOutcome {
    pub executed: Vec<AutoGcExecutedEntry>,
    pub ledger_items: Vec<GcLedgerItem>,
    pub by_drive: BTreeMap<String, f64>,
    pub by_cat: BTreeMap<String, f64>,
    pub total_reclaimed_mb: f64,
    pub probe_sessions_ms: u64,
    pub execute_ms: u64,
}

pub(super) fn can_execute_candidate(
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    cand: &AutoGcCandidate,
) -> bool {
    let allow_exec =
        !opts.dry_run && (opts.approve || opts.auto_safe_tier1 || policy.autogc.auto_safe_tier1);
    let id_match = opts.ids.is_empty() || opts.ids.iter().any(|i| i.eq_ignore_ascii_case(&cand.id));
    let cat_match = opts.categories.is_empty()
        || opts
            .categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&cand.category));
    let soft_ok = !cand.soft_locked || opts.include_soft_locked;
    allow_exec
        && !opts.compact_only
        && id_match
        && cat_match
        && !cand.locked
        && soft_ok
        && cand.reclaimable_bytes > 0
        && (cand.safe_auto || opts.approve)
}

pub(super) struct AutoGcExecCtx<'a> {
    pub opts: &'a AutoGcOpts<'a>,
    pub policy: &'a Policy,
    pub home: &'a Path,
    pub out_dir: &'a Path,
    pub log_file: &'a Path,
    pub active_zone_ids: &'a FastHashSet<String>,
}

#[cfg(feature = "sqlite-sessions")]
pub(crate) fn session_reclaim_category_for(rule_id: &str, action_kind: &str) -> String {
    match rule_id {
        "session.logs_chunks" => "GeminiLogsChunks".to_owned(),
        "session.transcript_full" => "GeminiTranscriptFull".to_owned(),
        "session.sysgen_shards" => "GeminiSysGenShards".to_owned(),
        "session.scratch_targets" => "GeminiScratch".to_owned(),
        "session.old_bin" => "GeminiOldBin".to_owned(),
        "session.brain_media" => "GeminiBrainMedia".to_owned(),
        "session.rollout_logs" | "session.electron_cache" => "ZCodeCacheAndRollout".to_owned(),
        maint_core::config::catalog::RULE_GATEWAY_REQUEST_ARCHIVE_PRUNE => {
            "MagpieArchivePrune".to_owned()
        }
        maint_core::config::catalog::RULE_SESSION_SUBAGENT_ARTIFACTS => {
            "SubAgentArtifacts".to_owned()
        }
        maint_core::config::catalog::RULE_SESSION_BRAIN_SCRATCH => "GeminiBrainScratch".to_owned(),
        maint_core::config::catalog::RULE_SESSION_ORPHAN_WAL => "OrphanSqliteSidecar".to_owned(),
        maint_core::config::catalog::RULE_SESSION_SUBAGENT_COLD => "SubAgentColdSession".to_owned(),
        _ if action_kind == maint_core::config::catalog::ACTION_KIND_SEAL_COLD_ARCHIVE => {
            "AgentColdSeal".to_owned()
        }
        _ => "SessionReclaim".to_owned(),
    }
}

pub(super) fn execute_candidates_and_lzx(
    ctx: &AutoGcExecCtx<'_>,
    candidates: &mut Vec<AutoGcCandidate>,
    sidecar: &mut BTreeMap<String, Vec<String>>,
    alloc_id: &mut impl FnMut() -> String,
) -> ExecOutcome {
    let AutoGcExecCtx {
        opts,
        policy,
        home,
        out_dir,
        log_file,
        active_zone_ids,
    } = *ctx;
    // 6. Execute approved/safe candidates FIRST for Cargo/Sccache/ToolLogs, then run multi-agent session pipeline
    let exec_sw = std::time::Instant::now();
    let mut executed: Vec<AutoGcExecutedEntry> = Vec::new();
    let mut ledger_items: Vec<GcLedgerItem> = Vec::new();
    let mut by_drive: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_cat: BTreeMap<String, f64> = BTreeMap::new();
    let mut total_reclaimed_mb = 0.0_f64;

    for cand in &mut *candidates {
        if !can_execute_candidate(opts, policy, cand) {
            continue;
        }
        let action = AutoGcAction::from_candidate(cand, policy);
        let recl_mb: f64 = match action {
            AutoGcAction::CargoSweep {
                manifest_dir: mf_dir,
                cap_mb,
                days,
                force_sweep,
                preserve_binaries,
                keep_incremental,
            } => {
                let bkt = Path::new(&cand.path);
                if policy.ensure_unprotected(bkt).is_err() {
                    continue;
                }
                let before_b = get_dir_stats_kernel_simple(bkt, true).physical_bytes;
                if !force_sweep && cap_mb > 0 && before_b <= cap_mb * BYTES_PER_MIB_U64 {
                    cand.reason = "增量会话裁枝后已低于桶上限，跳过 Cargo 裁枝".to_owned();
                    continue;
                } else {
                    let use_external =
                        policy.autogc.resolved_cargo_pruner_mode() == "external_sweep";
                    let mut ran_external = false;
                    if use_external {
                        let sweep_exes = find_path_executables(&["cargo-sweep"]);
                        if let Some(sweep_exe) =
                            sweep_exes.get("cargo-sweep").and_then(|v| v.first())
                        {
                            let arg_owned = cargo_sweep_args(cap_mb, days, force_sweep);
                            let arg_refs: Vec<&str> =
                                arg_owned.iter().map(String::as_str).collect();
                            let _ = run_command_in_bounded(
                                Path::new(sweep_exe),
                                &arg_refs,
                                (!mf_dir.is_empty()).then_some(Path::new(&mf_dir)),
                                &[("CARGO_TARGET_DIR", bkt)],
                                StdDuration::from_secs(
                                    maint_core::config::catalog::DEFAULT_CARGO_SWEEP_TIMEOUT_SEC,
                                ),
                            );
                            ran_external = true;
                        }
                    }
                    if !ran_external {
                        let _ = super::cargo_pruner::prune_cargo_target_native(
                            policy,
                            bkt,
                            super::cargo_pruner::NativeCargoPruneOpts {
                                cap_mb,
                                max_age_days: days,
                                force_age_prune: force_sweep || cap_mb == 0,
                                preserve_binaries,
                                keep_incremental_sessions: keep_incremental,
                                dry_run: false,
                            },
                        );
                    }
                    let after_b = get_dir_stats_kernel_simple(bkt, true).physical_bytes;
                    round_n(before_b.saturating_sub(after_b) as f64 / BYTES_PER_MIB, 1)
                }
            }
            AutoGcAction::RemoveDir => {
                let dir = Path::new(&cand.path);
                let before_b = get_dir_stats_kernel_simple(dir, true).physical_bytes;
                if policy.ensure_unprotected(dir).is_ok()
                    && remove_tree_safe(policy, dir, false).is_ok()
                {
                    let after_b = if dir.exists() {
                        get_dir_stats_kernel_simple(dir, true).physical_bytes
                    } else {
                        0
                    };
                    round_n(before_b.saturating_sub(after_b) as f64 / BYTES_PER_MIB, 1)
                } else {
                    continue;
                }
            }
            AutoGcAction::TrimSccacheLru | AutoGcAction::RemovePathsSidecar => {
                let freed_b = AtomicU64::new(0);
                if let Some(paths) = sidecar.get(&cand.id) {
                    crate::pool::run_in_default_bounded_pool(|| {
                        paths.par_iter().for_each(|raw| {
                            let p = Path::new(raw);
                            if policy.ensure_unprotected(p).is_ok() {
                                if p.is_file() {
                                    let b = p.metadata().map(|m| m.len()).unwrap_or(0);
                                    if fs::remove_file(p).is_ok() {
                                        freed_b.fetch_add(b, Ordering::Relaxed);
                                    }
                                } else if p.is_dir() {
                                    let b = get_dir_stats_kernel_simple(p, true).physical_bytes;
                                    if remove_tree_safe(policy, p, false).is_ok() {
                                        freed_b.fetch_add(b, Ordering::Relaxed);
                                    }
                                }
                            }
                        });
                    });
                }
                bytes_to_mb(freed_b.load(Ordering::Relaxed), 1)
            }
            AutoGcAction::CompactNtfsPaths => {
                let target_list: Vec<String> = sidecar
                    .get(&cand.id)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| vec![cand.path.clone()]);
                let stats = compact_paths_lzx_detailed(
                    policy,
                    opts.main_dir,
                    home,
                    Some(out_dir),
                    &target_list,
                    log_file,
                );
                bytes_to_mb(stats.bytes_before.saturating_sub(stats.bytes_after), 1)
            }
            AutoGcAction::RefsBlockClone => {
                let mut pairs_reclaimed = 0u64;
                if let Some(paths) = sidecar.get(&cand.id) {
                    if let Some(src_s) = paths.first() {
                        let src_p = Path::new(src_s);
                        if policy.ensure_unprotected(src_p).is_ok() {
                            for dst_s in paths.iter().skip(1) {
                                let dst_p = Path::new(dst_s);
                                if policy.ensure_unprotected(dst_p).is_ok() {
                                    if let Ok(RefsCloneOutcome::Cloned { logical_bytes, .. }) =
                                        clone_file_extents_refs(src_p, dst_p)
                                    {
                                        pairs_reclaimed =
                                            pairs_reclaimed.saturating_add(logical_bytes);
                                    }
                                }
                            }
                        }
                    }
                }
                bytes_to_mb(pairs_reclaimed, 1)
            }
            AutoGcAction::NtfsImmutableHardlink => {
                let mut pairs_reclaimed = 0u64;
                if let Some(paths) = sidecar.get(&cand.id) {
                    if let Some(src_s) = paths.first() {
                        let src_p = Path::new(src_s);
                        if policy.ensure_unprotected(src_p).is_ok() {
                            for dst_s in paths.iter().skip(1) {
                                let dst_p = Path::new(dst_s);
                                if policy.ensure_unprotected(dst_p).is_ok() {
                                    if let Ok(NtfsImmutableLinkOutcome::Linked { saved_bytes }) =
                                        link_immutable_duplicate_ntfs(src_p, dst_p)
                                    {
                                        pairs_reclaimed =
                                            pairs_reclaimed.saturating_add(saved_bytes);
                                    }
                                }
                            }
                        }
                    }
                }
                bytes_to_mb(pairs_reclaimed, 1)
            }
            AutoGcAction::SparseZeroPunch => {
                let target_list: Vec<String> = sidecar
                    .get(&cand.id)
                    .cloned()
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| vec![cand.path.clone()]);
                let mut saved = 0u64;
                for raw in target_list {
                    let p = Path::new(&raw);
                    if policy.ensure_unprotected(p).is_ok() && p.is_file() {
                        if let Ok(freed) = punch_zero_ranges_sparse(
                            p,
                            maint_core::config::catalog::DEFAULT_SPARSE_PUNCH_MIN_ZERO_RUN_BYTES,
                        ) {
                            saved = saved.saturating_add(freed);
                        }
                    }
                }
                bytes_to_mb(saved, 1)
            }
            AutoGcAction::VhdxCompact => {
                let p = Path::new(&cand.path);
                if policy.ensure_unprotected(p).is_ok()
                    && p.is_file()
                    && !maint_win32::filesystem_ntfs::is_file_locked(p)
                {
                    let Ok(freed) = punch_zero_ranges_sparse(
                        p,
                        maint_core::config::catalog::DEFAULT_SPARSE_PUNCH_MIN_ZERO_RUN_BYTES,
                    ) else {
                        continue;
                    };
                    bytes_to_mb(freed, 1)
                } else {
                    continue;
                }
            }
            AutoGcAction::SqliteVacuum => {
                #[cfg(feature = "sqlite-sessions")]
                match maint_sessions::sqlite_maint::inspect_and_vacuum_sqlite(
                    &maint_sessions::sqlite_maint::SqliteMaintOpts {
                        db_path: Path::new(&cand.path).to_path_buf(),
                        min_freelist_pct: policy.autogc.resolved_sqlite_vacuum_min_freelist_pct(),
                        min_wal_bytes: policy.autogc.resolved_sqlite_vacuum_min_wal_bytes(),
                        dry_run: false,
                    },
                ) {
                    Ok(rep) if rep.vacuumed => {
                        round_n(rep.reclaimed_bytes as f64 / BYTES_PER_MIB, 2)
                    }
                    _ => continue,
                }
                #[cfg(not(feature = "sqlite-sessions"))]
                continue;
            }
            AutoGcAction::GitMaintain { repo_root, mode } => {
                let repo_dir = if !repo_root.trim().is_empty() {
                    Path::new(&repo_root).to_path_buf()
                } else {
                    Path::new(&cand.path)
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_default()
                };
                let git_dir = Path::new(&cand.path);
                let has_lock = [
                    "index.lock",
                    "MERGE_HEAD",
                    "REBASE_HEAD",
                    "CHERRY_PICK_HEAD",
                    "REVERT_HEAD",
                    "rebase-merge",
                    "rebase-apply",
                ]
                .iter()
                .any(|rel| git_dir.join(rel).exists());
                if !repo_dir.is_dir()
                    || !git_dir.is_dir()
                    || policy.ensure_unprotected(&repo_dir).is_err()
                    || has_lock
                    || has_active_git_process_for_repo(&repo_dir)
                {
                    continue;
                }
                let git_exes = find_path_executables(&["git"]);
                let Some(git_exe) = git_exes.get("git").and_then(|v| v.first()) else {
                    continue;
                };
                let obj_dir = git_dir.join("objects");
                let before_b = get_dir_stats_kernel_simple(&obj_dir, true).physical_bytes;
                let res = if mode == "incremental_repack" {
                    let m_res = run_command_in_bounded(
                        Path::new(git_exe),
                        &[
                            "maintenance",
                            "run",
                            "--task=loose-objects",
                            "--task=incremental-repack",
                        ],
                        Some(&repo_dir),
                        &[],
                        StdDuration::from_secs(
                            maint_core::config::catalog::DEFAULT_GIT_MAINT_TIMEOUT_SEC,
                        ),
                    );
                    if m_res == Some(true) {
                        m_res
                    } else {
                        run_command_in_bounded(
                            Path::new(git_exe),
                            &["repack", "-d", "-l"],
                            Some(&repo_dir),
                            &[],
                            StdDuration::from_secs(
                                maint_core::config::catalog::DEFAULT_GIT_MAINT_TIMEOUT_SEC,
                            ),
                        )
                    }
                } else {
                    continue;
                };
                if res != Some(true) {
                    continue;
                }
                let after_b = get_dir_stats_kernel_simple(&obj_dir, true).physical_bytes;
                bytes_to_mb(before_b.saturating_sub(after_b), 1)
            }
            AutoGcAction::None => continue,
        };
        cand.executed = true;
        cand.reclaimable_bytes = 0;
        cand.reclaimable_mb = 0.0;
        cand.reclaimable_gb = 0.0;
        executed.push(AutoGcExecutedEntry {
            id: cand.id.clone(),
            status: "EXECUTED".to_owned(),
            reclaimed_mb: recl_mb,
        });
        append_gc_log(
            log_file,
            &format!(
                "EXECUTED [{}] {} | {:.1} -> {:.1} MB (reclaimed={:.1} MB)",
                cand.id,
                cand.title,
                cand.total_mb,
                (cand.total_mb - recl_mb).max(0.0),
                recl_mb
            ),
        );
        if recl_mb > 0.0 {
            let drv = gc_drive_key(&cand.path, "");
            let cn = if cand.category.trim().is_empty() {
                cand.id.clone()
            } else {
                cand.category.clone()
            };
            total_reclaimed_mb += recl_mb;
            *by_drive.entry(drv.clone()).or_insert(0.0) += recl_mb;
            *by_cat.entry(cn.clone()).or_insert(0.0) += recl_mb;
            ledger_items.push(GcLedgerItem {
                id: cand.id.clone(),
                cat: cn,
                drive: drv,
                mb: recl_mb,
                target: cand.path.clone(),
            });
        }
    }
    let items_exec_ms = exec_sw.elapsed().as_millis() as u64;

    // 7. Run unified multi-agent session clean + NTFS LZX compression when AiAgents zone is active and not filtered out by --ids/--categories.
    let run_ai_sessions = active_zone_ids.contains(maint_core::rules::ZONE_AI_AGENTS)
        && opts.ids.is_empty()
        && (opts.categories.is_empty()
            || opts.categories.iter().any(|c| {
                c.eq_ignore_ascii_case("AiSessions") || c.eq_ignore_ascii_case("LzxCompact")
            }));
    let allow_session_exec = !opts.dry_run
        && (opts.approve
            || opts.auto_compact_cold
            || opts.auto_safe_tier1
            || policy.autogc.auto_safe_tier1);
    let lc = &policy.session_governance.auto_lifecycle;
    let use_auto_lc =
        lc.enabled && lc.sync_with_autogc_ai_zone && allow_session_exec && !opts.compact_only;
    let pipe_mode = if allow_session_exec && !opts.compact_only {
        if use_auto_lc {
            match lc.resolved_mode() {
                "clean" | "clean_and_seal" => "clean",
                _ if lc.auto_l2_quarantine_clean => "clean",
                other => other,
            }
        } else {
            policy.session_governance.resolved_autogc_distill_mode()
        }
    } else {
        "audit"
    };
    let probe_sw = std::time::Instant::now();
    #[cfg(feature = "sqlite-sessions")]
    let mut lzx_exec_ms = 0u64;
    #[cfg(feature = "sqlite-sessions")]
    if run_ai_sessions {
        let sess_json_cache = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
        let cached_dry_report: Option<(Vec<String>, f64)> = if !allow_session_exec
            && opts.dry_run
            && sess_json_cache
                .metadata()
                .and_then(|m| m.modified())
                .and_then(|t| t.elapsed().map_err(std::io::Error::other))
                .is_ok_and(|age| age.as_secs() < 600)
        {
            read_json_no_bom::<Value>(&sess_json_cache).ok().map(|sv| {
                let c_paths: Vec<String> = sv
                    .get("lzxPendingPaths")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let est = sv
                    .get("totals")
                    .and_then(|t| t.get("lzxEstSavedMb"))
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                (c_paths, est)
            })
        } else {
            None
        };

        let mut cached_or_fresh: Option<(Vec<String>, f64)> = None;
        if let Some((c_paths, est)) = cached_dry_report {
            cached_or_fresh = Some((c_paths, est));
        } else {
            let pipe_res = if use_auto_lc {
                run_unified_pipeline_filtered(
                    &UnifiedPipelineOpts {
                        mode: pipe_mode,
                        home,
                        out_dir,
                        policy_cfg: &policy.agent_storage_governance,
                        main_dir: Some(opts.main_dir),
                        policy: Some(policy),
                        skip_magpie: false,
                        magpie_csv_file: None,
                        full_ledger_sync: false,
                    },
                    &lc.target_agents,
                    &lc.include_reclaim_rules,
                    &lc.exclude_reclaim_rules,
                )
            } else {
                run_unified_pipeline_filtered(
                    &UnifiedPipelineOpts {
                        mode: pipe_mode,
                        home,
                        out_dir,
                        policy_cfg: &policy.agent_storage_governance,
                        main_dir: Some(opts.main_dir),
                        policy: Some(policy),
                        skip_magpie: false,
                        magpie_csv_file: None,
                        full_ledger_sync: false,
                    },
                    &[],
                    &[],
                    &[],
                )
            };
            if let Ok(pr) = pipe_res {
                let mut exec_items = pr.reclaim_executed_items.clone();
                if allow_session_exec && !opts.compact_only {
                    let already_paths: FastHashSet<String> =
                        exec_items.iter().map(|e| e.path.clone()).collect();
                    let remaining_cands: Vec<_> = pr
                        .reclaim_candidates
                        .iter()
                        .filter(|c| !already_paths.contains(&c.path))
                        .cloned()
                        .collect();
                    let (_sub_cnt, _sub_mb, sub_items, _sub_warn) =
                        crate::sessions_pipeline::run_subagent_gc_for_autogc(
                            out_dir,
                            Some(opts.main_dir),
                            policy,
                            &remaining_cands,
                        );
                    exec_items.extend(sub_items);
                }
                let mut paths = pr.lzx_pending_paths.clone();
                if paths.is_empty() {
                    if let Ok(sv) = read_json_no_bom::<Value>(&sess_json_cache) {
                        if let Some(arr) = sv.get("lzxPendingPaths").and_then(|v| v.as_array()) {
                            paths = arr
                                .iter()
                                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                                .collect();
                        }
                    }
                }
                let est_mb = round_n(pr.lzx_est_saved_mb.max(pr.other_compact_est_save_mb), 1);
                cached_or_fresh = Some((paths, est_mb));
                if !exec_items.is_empty() {
                    let sys_drv = policy.resolved_system_drive();
                    let mut cat_mb: BTreeMap<String, (f64, String, usize)> = BTreeMap::new();
                    for it in &exec_items {
                        if it.mb <= 0.0 {
                            continue;
                        }
                        let cn = session_reclaim_category_for(&it.rule_id, &it.action_kind);
                        let entry = cat_mb
                            .entry(cn)
                            .or_insert_with(|| (0.0, it.path.clone(), 0));
                        entry.0 += it.mb;
                        entry.2 += 1;
                    }
                    for (cn, (mb, sample_path, cnt)) in cat_mb {
                        let mb_r = round_n(mb, 2);
                        if mb_r <= 0.0 {
                            continue;
                        }
                        let cid = alloc_id();
                        let drv = gc_drive_key(&sample_path, &sys_drv);
                        total_reclaimed_mb += mb_r;
                        *by_drive.entry(drv.clone()).or_insert(0.0) += mb_r;
                        *by_cat.entry(cn.clone()).or_insert(0.0) += mb_r;
                        ledger_items.push(GcLedgerItem {
                            id: cid.clone(),
                            cat: cn.clone(),
                            drive: drv,
                            mb: mb_r,
                            target: sample_path.clone(),
                        });
                        executed.push(AutoGcExecutedEntry {
                            id: cid.clone(),
                            status: "EXECUTED".to_owned(),
                            reclaimed_mb: mb_r,
                        });
                        append_gc_log(
                            log_file,
                            &format!("EXECUTED [{cid}] 会话冗余可逆隔离 {cn} ({cnt} 项) | reclaimed={mb_r:.1} MB"),
                        );
                        candidates.push(AutoGcCandidate {
                            id: cid,
                            category: cn,
                            title: format!("多助手会话冗余隔离 ({cnt} 项)"),
                            path: sample_path,
                            total_bytes: Some((mb_r * BYTES_PER_MIB) as u64),
                            total_gb: round_n(mb_r / 1024.0, 2),
                            total_mb: mb_r,
                            reclaimable_bytes: 0,
                            reclaimable_gb: 0.0,
                            reclaimable_mb: 0.0,
                            safe_auto: true,
                            locked: false,
                            soft_locked: false,
                            reason: "已完成 L3 蒸馏核验与可逆 QuarantineClean 隔离".to_owned(),
                            action_kind:
                                maint_core::config::catalog::ACTION_KIND_REMOVE_PATHS_SIDECAR
                                    .to_owned(),
                            action_meta: json!({ "itemCount": cnt }),
                            executed: true,
                        });
                    }
                }
            }
        }
        if let Some((paths, est_mb)) = cached_or_fresh {
            let allow_l1_exec = allow_session_exec
                && (!use_auto_lc || lc.auto_l1_wof_compact || opts.auto_compact_cold);
            if !paths.is_empty() {
                let id = alloc_id();
                sidecar.insert(id.clone(), paths.clone());
                let mut ex = false;
                let mut saved_mb = 0.0;
                let mut lzx_stats = LzxCompactStats::default();
                if allow_l1_exec {
                    let lzx_sw = std::time::Instant::now();
                    lzx_stats = compact_paths_lzx_detailed(
                        policy,
                        opts.main_dir,
                        home,
                        Some(out_dir),
                        &paths,
                        log_file,
                    );
                    lzx_exec_ms = lzx_sw.elapsed().as_millis() as u64;
                    saved_mb = round_n(lzx_stats.saved_bytes as f64 / BYTES_PER_MIB, 1);
                    ex = true;
                    executed.push(AutoGcExecutedEntry {
                        id: id.clone(),
                        status: "EXECUTED".to_owned(),
                        reclaimed_mb: saved_mb,
                    });
                    let title_str = format!("多助手冷库 LZX 无损压缩 ({} 文件)", paths.len());
                    let before_mb_disp = round_n(lzx_stats.bytes_before as f64 / BYTES_PER_MIB, 1);
                    let after_mb_disp = round_n(lzx_stats.bytes_after as f64 / BYTES_PER_MIB, 1);
                    append_gc_log(
                        log_file,
                        &format!(
                            "EXECUTED [{id}] {title_str} | {before_mb_disp:.1} -> {after_mb_disp:.1} MB (reclaimed={saved_mb:.1} MB)"
                        ),
                    );
                    if saved_mb > 0.0 {
                        let sys_drv = policy.resolved_system_drive();
                        let drv =
                            gc_drive_key(paths.first().map(String::as_str).unwrap_or(""), &sys_drv);
                        total_reclaimed_mb += saved_mb;
                        *by_drive.entry(drv.clone()).or_insert(0.0) += saved_mb;
                        *by_cat.entry("AgentNtfsCompact".to_owned()).or_insert(0.0) += saved_mb;
                        ledger_items.push(GcLedgerItem {
                            id: id.clone(),
                            cat: "AgentNtfsCompact".to_owned(),
                            drive: drv,
                            mb: saved_mb,
                            target: paths.first().cloned().unwrap_or_default(),
                        });
                    }
                } else {
                    let matcher = LzxPolicyMatcher::new(policy, opts.main_dir, home);
                    for p_raw in &paths {
                        *lzx_stats
                            .by_source
                            .entry(matcher.classify_source(p_raw))
                            .or_insert(0) += 1;
                    }
                }
                let dominant_path = paths
                    .first()
                    .and_then(|first| Path::new(first).parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| home.to_path_buf());
                let show_mb = if ex {
                    round_n(lzx_stats.bytes_before as f64 / BYTES_PER_MIB, 1).max(saved_mb)
                } else {
                    est_mb
                };
                candidates.push(AutoGcCandidate {
                    id: id.clone(),
                    category: "AgentNtfsCompact".to_owned(),
                    title: format!("多助手冷库 LZX 无损压缩 ({} 文件)", paths.len()),
                    path: dominant_path.display().to_string(),
                    total_bytes: (lzx_stats.bytes_before > 0).then_some(lzx_stats.bytes_before),
                    total_gb: round_n(show_mb / 1024.0, 2),
                    total_mb: show_mb,
                    reclaimable_bytes: if ex {
                        0
                    } else {
                        (show_mb * BYTES_PER_MIB) as u64
                    },
                    reclaimable_gb: if ex {
                        0.0
                    } else {
                        round_n(show_mb / 1024.0, 2)
                    },
                    reclaimable_mb: if ex { 0.0 } else { show_mb },
                    safe_auto: true,
                    locked: false,
                    soft_locked: false,
                    reason: if ex {
                        format!(
                            "原位 NTFS LZX 透明压缩完成 (compressed={} skipped={} protectedSkip={})",
                            lzx_stats.compressed_files,
                            lzx_stats.skipped_files,
                            lzx_stats.skipped_protected
                        )
                    } else {
                        "原位 NTFS LZX 透明压缩冷数据，兼顾回溯与空间".to_owned()
                    },
                    action_kind: maint_core::config::catalog::ACTION_KIND_COMPACT_NTFS_PATHS.to_owned(),
                    action_meta: json!({
                        "pathCount": paths.len(),
                        "sourceBreakdown": lzx_stats.by_source,
                        "compressedFiles": lzx_stats.compressed_files,
                        "skippedFiles": lzx_stats.skipped_files,
                        "skippedProtected": lzx_stats.skipped_protected,
                        "bytesBefore": lzx_stats.bytes_before,
                        "bytesAfter": lzx_stats.bytes_after,
                        "savedMb": saved_mb,
                        "samplePaths": paths.iter().take(3).cloned().collect::<Vec<_>>(),
                        "sidecarRef": format!("autogc-paths.json#{id}"),
                    }),
                    executed: ex,
                });
            }
        }
    }
    #[cfg(not(feature = "sqlite-sessions"))]
    let lzx_exec_ms = {
        let _ = (
            run_ai_sessions,
            allow_session_exec,
            pipe_mode,
            out_dir,
            sidecar,
            candidates,
            alloc_id,
        );
        0u64
    };
    let probe_sessions_ms = probe_sw.elapsed().as_millis() as u64;
    ExecOutcome {
        executed,
        ledger_items,
        by_drive,
        by_cat,
        total_reclaimed_mb,
        probe_sessions_ms,
        execute_ms: items_exec_ms.saturating_add(lzx_exec_ms),
    }
}
