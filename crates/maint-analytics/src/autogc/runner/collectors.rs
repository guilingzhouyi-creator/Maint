use super::preflight::AutoGcScanCtx;
use super::{AutoGcCandidate, AutoGcOpts};
use crate::autogc::cargo_buckets::{
    scan_cargo_buckets_into, CargoBucketScanCtx, CargoBucketScanOut,
};
use crate::autogc::ecosystem::{
    evaluate_ecosystem_artifacts_with_projects, scan_dead_rust_toolchain_artifacts_with_projects,
    GcRootsIndex,
};
use crate::autogc::git_probe::scan_git_repositories_for_autogc;
use crate::autogc::rules::{build_candidate, CandidateSpec};
use crate::autogc::scanners::{
    collect_sccache_lru_candidates, discover_cargo_registry_src_roots, prune_gradle_old_versions,
    scan_dormant_tools, scan_r_drive_breakdown_skip, sccache_cap_for_watermark, DiscoveredProject,
};
use maint_core::config::catalog::{
    ACTION_KIND_CARGO_SWEEP, ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_NONE,
    ACTION_KIND_REMOVE_DIR,
};
use maint_core::config::{or_pos_usize, AutoGcCfg, Policy};
use maint_core::math::round_n;
use maint_core::UtcTimestamp;
use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) struct CollectedCandidates {
    pub candidates: Vec<AutoGcCandidate>,
    pub sidecar: BTreeMap<String, Vec<String>>,
    pub dev_breakdown: BTreeMap<String, f64>,
    pub cargo_bucket_bytes_map: BTreeMap<String, u64>,
    pub dev_split_idx: usize,
    pub ai_split_idx: usize,
    pub custom_zone_tags: BTreeMap<usize, String>,
    pub live_scanned_len: usize,
    pub cand_zones: Vec<String>,
    pub next_id: usize,
}

impl CollectedCandidates {
    fn alloc_id(&mut self) -> String {
        let id = format!("GC-{:02}", self.next_id);
        self.next_id += 1;
        id
    }
}

pub(super) fn alloc_gc_id(next_id: &mut usize) -> String {
    let id = format!("GC-{next_id:02}");
    *next_id += 1;
    id
}

pub(super) fn collect_all_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
) -> CollectedCandidates {
    let mut state = CollectedCandidates {
        candidates: Vec::new(),
        sidecar: BTreeMap::new(),
        dev_breakdown: BTreeMap::new(),
        cargo_bucket_bytes_map: ctx.cargo_bucket_bytes_map.clone(),
        dev_split_idx: 0,
        ai_split_idx: 0,
        custom_zone_tags: BTreeMap::new(),
        live_scanned_len: 0,
        cand_zones: Vec::new(),
        next_id: 1,
    };

    if ctx.want_zone(maint_core::rules::ZONE_DEV_DRIVE) {
        collect_dev_drive_candidates(ctx, opts, policy, eff_autogc, &mut state);
    } else {
        state.dev_breakdown = ctx.cached_dev_breakdown.clone();
    }
    state.dev_split_idx = state.candidates.len();

    if ctx.want_zone(maint_core::rules::ZONE_CACHES_BLINDSPOT) {
        collect_blindspot_candidates(ctx, policy, eff_autogc, out_dir, &mut state);
    }

    collect_custom_registered_candidates(ctx, policy, &mut state);

    state.ai_split_idx = state.candidates.len();
    if ctx.want_zone(maint_core::rules::ZONE_AI_AGENTS) {
        collect_ai_agent_log_candidates(ctx, opts, policy, &mut state);
    }

    collect_dormant_and_ecosystem_candidates(ctx, opts, policy, eff_autogc, &mut state);

    #[cfg(feature = "sqlite-sessions")]
    if ctx.want_zone(maint_core::rules::ZONE_AI_AGENTS) {
        collect_sqlite_vacuum_candidate(eff_autogc, out_dir, &mut state);
    }

    state.cand_zones = (0..state.candidates.len())
        .map(|idx| {
            if let Some(z) = state.custom_zone_tags.get(&idx) {
                z.clone()
            } else if idx < state.dev_split_idx {
                maint_core::rules::ZONE_DEV_DRIVE.to_owned()
            } else if idx >= state.ai_split_idx {
                maint_core::rules::ZONE_AI_AGENTS.to_owned()
            } else {
                maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned()
            }
        })
        .collect();
    state.live_scanned_len = state.candidates.len();
    hydrate_cached_zone_candidates(ctx, &mut state);
    state
}

fn collect_dev_drive_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    let dev_opt_ref = ctx.dev_root_opt.as_deref();
    let dirty_ref = ctx.dirty_prefixes.as_slice();
    let prev_dev_ref = ctx.prev_dev_zone.as_ref();
    let mut local_next = state.next_id;
    let (bd_map, (bucket_cands, bucket_sidecar, cargo_bd, bucket_bytes_fresh)) =
        std::thread::scope(|s| {
            let h_bd = s.spawn(move || {
                scan_r_drive_breakdown_skip(dev_opt_ref, &["cargo-build", "sccache"])
            });
            let mut local_bd = BTreeMap::new();
            let mut local_bucket_bytes = BTreeMap::new();
            let mut local_cands = Vec::new();
            let mut local_sidecar = BTreeMap::new();
            let scan_ctx = CargoBucketScanCtx {
                policy,
                autogc: eff_autogc,
                opts,
                home: &ctx.home,
                dev_root_opt: dev_opt_ref,
                dev_tag: &ctx.dev_tag,
                watermark: &ctx.watermark,
                cargo_busy: ctx.cargo_busy,
                shared_kondo_projects: Some(&ctx.shared_kondo_projects),
                usn_dirty_prefixes: dirty_ref,
                cached_dev_zone: prev_dev_ref,
            };
            let mut scan_out = CargoBucketScanOut {
                dev_breakdown: &mut local_bd,
                bucket_bytes: &mut local_bucket_bytes,
                candidates: &mut local_cands,
                sidecar: &mut local_sidecar,
            };
            let mut alloc = || alloc_gc_id(&mut local_next);
            scan_cargo_buckets_into(&scan_ctx, &mut scan_out, &mut alloc);
            (
                h_bd.join().unwrap_or_default(),
                (local_cands, local_sidecar, local_bd, local_bucket_bytes),
            )
        });
    state.next_id = local_next;
    state.cargo_bucket_bytes_map = bucket_bytes_fresh;
    state.dev_breakdown = bd_map;
    for (k, v) in cargo_bd {
        state.dev_breakdown.insert(k, v);
    }
    state.candidates.extend(bucket_cands);
    state.sidecar.extend(bucket_sidecar);

    for reg_src in discover_cargo_registry_src_roots(&ctx.home, ctx.dev_root_opt.as_deref()) {
        let b = get_dir_stats_kernel_simple(&reg_src, true).physical_bytes;
        if b > 50 * 1024 * 1024 {
            let id = state.alloc_id();
            state.candidates.push(AutoGcCandidate {
                id,
                category: "ToolchainCache".to_owned(),
                title: format!("Cargo已解压源码缓存(registry\\src: {})", reg_src.display()),
                path: reg_src.display().to_string(),
                total_bytes: None,
                total_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                total_mb: round_n(b as f64 / 1_048_576.0, 1),
                reclaimable_bytes: b,
                reclaimable_gb: round_n(b as f64 / 1_073_741_824.0, 2),
                reclaimable_mb: round_n(b as f64 / 1_048_576.0, 1),
                safe_auto: !ctx.cargo_busy,
                locked: ctx.cargo_busy,
                soft_locked: false,
                reason: "可由 .crate 压缩包即时重解压，安全删除".to_owned(),
                action_kind: "RemoveDir".to_owned(),
                action_meta: json!({ "targetDir": reg_src.display().to_string() }),
                executed: false,
            });
        }
    }

    collect_sccache_candidate(ctx, eff_autogc, state);

    let min_tc_days =
        eff_autogc.resolved_cargo_sweep_days(&ctx.watermark, opts.force_cargo_sweep) as f64;
    for dead_tc in scan_dead_rust_toolchain_artifacts_with_projects(
        policy,
        &ctx.home,
        &ctx.shared_kondo_projects,
        min_tc_days,
        128 * 1_048_576,
    ) {
        let p_str = dead_tc.path.display().to_string();
        if state
            .candidates
            .iter()
            .any(|c| c.path.eq_ignore_ascii_case(&p_str))
        {
            continue;
        }
        let id = state.alloc_id();
        state.candidates.push(build_candidate(CandidateSpec {
            id,
            category: "DeadToolchainFingerprint",
            title: format!(
                "已卸载工具链产物 (rustc {}): {}",
                dead_tc.recorded_rustc,
                dead_tc
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("target")
            ),
            path: &dead_tc.path,
            total_bytes_for_display: dead_tc.bytes,
            reclaimable_bytes: dead_tc.bytes,
            safe_auto: !ctx.cargo_busy,
            locked: ctx.cargo_busy,
            reason: format!(
                "该构建目录绑定 rustc {} (未在本机已装工具链列表中) 且已闲置 {:.1} 天",
                dead_tc.recorded_rustc, dead_tc.age_days
            ),
            action_kind: "RemoveDir",
            action_meta: json!({
                "recordedRustc": dead_tc.recorded_rustc,
                "ageDays": dead_tc.age_days,
            }),
        }));
    }
}

fn collect_sccache_candidate(
    ctx: &AutoGcScanCtx,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    let sccache_dir_opt = std::env::var_os("SCCACHE_DIR")
        .and_then(|s| (!s.is_empty()).then(|| PathBuf::from(s)))
        .filter(|p| p.is_dir())
        .or_else(|| {
            ctx.dev_root_opt
                .as_ref()
                .map(|d| d.join("sccache"))
                .filter(|p| p.is_dir())
        });
    let sccache_cap = sccache_cap_for_watermark(&ctx.watermark, eff_autogc);
    let min_age_h = eff_autogc.resolved_sccache_min_age_hours();
    let Some(sccache_dir) = sccache_dir_opt.filter(|p| p.is_dir()) else {
        return;
    };
    let (sc_tot, sc_recl, sc_victims) =
        collect_sccache_lru_candidates(&sccache_dir, sccache_cap, min_age_h);
    if ctx
        .dev_root_opt
        .as_ref()
        .is_some_and(|d| d.join("sccache") == sccache_dir)
    {
        state.dev_breakdown.insert(
            "sccache".to_owned(),
            round_n(sc_tot as f64 / 1_073_741_824.0, 3),
        );
    } else if let Some(ref d) = ctx.dev_root_opt {
        let sub_sc = d.join("sccache");
        if !state.dev_breakdown.contains_key("sccache") {
            let gb = if sub_sc.is_dir() {
                round_n(
                    get_dir_stats_kernel_simple(&sub_sc, true).physical_bytes as f64
                        / 1_073_741_824.0,
                    3,
                )
            } else {
                0.0
            };
            state.dev_breakdown.insert("sccache".to_owned(), gb);
        }
    }
    if sc_recl > 64 * 1024 * 1024 && !sc_victims.is_empty() {
        let id = state.alloc_id();
        let samples: Vec<String> = sc_victims
            .iter()
            .take(3)
            .map(|p| p.display().to_string())
            .collect();
        let all_paths: Vec<String> = sc_victims.iter().map(|p| p.display().to_string()).collect();
        state.sidecar.insert(id.clone(), all_paths);
        state.candidates.push(build_candidate(CandidateSpec {
            id: id.clone(),
            category: "SccacheTrim",
            title: format!(
                "{} sccache LRU冷缓存裁枝 (目标<={sccache_cap}GB)",
                ctx.dev_tag
            ),
            path: &sccache_dir,
            total_bytes_for_display: sc_tot,
            reclaimable_bytes: sc_recl,
            safe_auto: true,
            locked: false,
            reason: format!(
                "当前{:.2}GB超{}上限({sccache_cap}GB), 按最旧(>{min_age_h}h)LRU淘汰 {} 个冷对象",
                sc_tot as f64 / 1_073_741_824.0,
                ctx.watermark,
                sc_victims.len()
            ),
            action_kind: "TrimSccacheLru",
            action_meta: json!({
                "capGb": sccache_cap,
                "targetDir": sccache_dir.display().to_string(),
                "minAgeHours": min_age_h,
                "pathCount": sc_victims.len(),
                "samplePaths": samples,
                "sidecarRef": format!("autogc-paths.json#{id}"),
            }),
        }));
    }
}

fn collect_blindspot_candidates(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    let gradle_home_opt = std::env::var_os("GRADLE_USER_HOME")
        .and_then(|s| (!s.is_empty()).then(|| PathBuf::from(s).join("wrapper").join("dists")))
        .filter(|p| p.is_dir())
        .or_else(|| {
            let user_gradle = ctx.home.join(".gradle").join("wrapper").join("dists");
            user_gradle.is_dir().then_some(user_gradle)
        })
        .or_else(|| {
            ctx.dev_root_opt
                .as_ref()
                .map(|d| d.join(r"gradle\wrapper\dists"))
                .filter(|p| p.is_dir())
        });
    if let Some(gradle_dists) = gradle_home_opt {
        let keep_gradle = or_pos_usize(policy.autogc.gradle_keep_versions, 2);
        let (gr_recl, gr_victims) = prune_gradle_old_versions(&gradle_dists, keep_gradle);
        if gr_recl > 32 * 1024 * 1024 {
            let id = state.alloc_id();
            let all_p: Vec<String> = gr_victims.iter().map(|p| p.display().to_string()).collect();
            state.sidecar.insert(id.clone(), all_p);
            state.candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "GradleCache",
                title: format!("Gradle 陈旧版本发行包 (保留最新 {keep_gradle} 版)"),
                path: &gradle_dists,
                total_bytes_for_display: gr_recl,
                reclaimable_bytes: gr_recl,
                safe_auto: true,
                locked: false,
                reason: format!("可淘汰 {} 个历史 Gradle wrapper 发行目录", gr_victims.len()),
                action_kind: "RemovePathsSidecar",
                action_meta: json!({
                    "pathCount": gr_victims.len(),
                    "sidecarRef": format!("autogc-paths.json#{id}")
                }),
            }));
        }
    }

    collect_cold_wof_and_sparse(ctx, policy, eff_autogc, state);
    collect_dedup_candidates(ctx, policy, eff_autogc, out_dir, state);
    collect_vhdx_candidates(ctx, policy, state);
}

fn collect_cold_wof_and_sparse(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    #[derive(Default)]
    struct ColdAssetLocal {
        cold_wof_files: Vec<String>,
        sparse_files: Vec<(PathBuf, u64)>,
        total_cold_bytes: u64,
    }
    let sparse_exts = eff_autogc.resolved_sparse_punch_extensions();
    struct ColdAssetSink<'a> {
        protected_trie: &'a maint_core::PathPrefixTrie,
        cutoff_ft: u64,
        min_sparse_bytes: u64,
        auto_sparse: bool,
        root_is_refs: bool,
        max_cold_depth: usize,
        sparse_exts: &'a [String],
        wof_skip_exts: &'a [String],
        out: std::sync::Mutex<ColdAssetLocal>,
    }
    impl maint_win32::DirVisitSink for ColdAssetSink<'_> {
        type Local = ColdAssetLocal;

        fn should_enter_dir(
            &self,
            _local: &mut Self::Local,
            entry: &maint_win32::KernelEntryRef<'_>,
        ) -> bool {
            if entry.depth >= self.max_cold_depth
                || (entry.attributes & maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32) != 0
            {
                return false;
            }
            let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
            let p = entry.parent_dir.join(cname.as_str());
            !self.protected_trie.contains_or_is_descendant(&p)
        }

        fn on_file(&self, local: &mut Self::Local, entry: &maint_win32::KernelEntryRef<'_>) {
            if entry.last_write_ft == 0 || entry.last_write_ft > self.cutoff_ft {
                return;
            }
            let len = entry.logical_eof;
            let want_sparse = self.auto_sparse && len >= self.min_sparse_bytes;
            let already_packed = (entry.attributes
                & (maint_win32::constants::FILE_ATTR_COMPRESSED_U32
                    | maint_win32::constants::FILE_ATTR_ENCRYPTED_U32))
                != 0
                || entry.reparse_tag == maint_win32::constants::IO_REPARSE_TAG_WOF_U32;
            let maybe_wof = !self.root_is_refs
                && !already_packed
                && len >= maint_win32::wof::DEFAULT_LZX_MIN_BYTES;
            if !want_sparse && !maybe_wof {
                return;
            }
            let cname = maint_win32::simd_utf16::utf16_decode_compact(entry.name_u16);
            let nm = cname.as_str();
            let sparse_ext = want_sparse
                && Path::new(nm)
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| {
                        self.sparse_exts.iter().any(|w| ext.eq_ignore_ascii_case(w))
                    });
            let wof_candidate = maybe_wof
                && !maint_win32::wof::should_skip_lzx_file_with_extra(
                    Path::new(nm),
                    len,
                    entry.attributes,
                    maint_win32::wof::DEFAULT_LZX_MIN_BYTES,
                    self.wof_skip_exts,
                );
            if !sparse_ext && !wof_candidate {
                return;
            }
            let p = entry.parent_dir.join(nm);
            if self.protected_trie.contains_or_is_descendant(&p) {
                return;
            }
            if sparse_ext {
                local.sparse_files.push((p.clone(), len));
            }
            if wof_candidate {
                local.total_cold_bytes = local.total_cold_bytes.saturating_add(len);
                local.cold_wof_files.push(p.display().to_string());
            }
        }

        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for item in locals {
                    g.cold_wof_files.extend(item.cold_wof_files);
                    g.sparse_files.extend(item.sparse_files);
                    g.total_cold_bytes = g.total_cold_bytes.saturating_add(item.total_cold_bytes);
                }
            }
        }
    }

    let protected_trie = policy.compiled_protected_trie();
    let min_cold_age_days = eff_autogc.resolved_wof_cold_min_age_days();
    let min_sparse_bytes = eff_autogc.resolved_sparse_punch_min_bytes();
    let max_cold_depth = eff_autogc.resolved_cold_asset_max_depth();
    let cold_hw = crate::compute_guard::evaluate_hardware_guard_with_mode(
        &policy.hardware_guard,
        false,
        false,
        crate::compute_guard::HardwareGuardMode::ReadOnlyFast,
    );
    let cutoff_ft = if min_cold_age_days <= 0.0 {
        u64::MAX
    } else {
        let cutoff_unix = UtcTimestamp::now().timestamp()
            - (min_cold_age_days * 86_400.0).round().max(0.0) as i64;
        (cutoff_unix.max(0) as u64)
            .saturating_add(11_644_473_600)
            .saturating_mul(10_000_000)
    };
    for raw_root in &eff_autogc.wof_cold_compress_roots {
        let root_exp = maint_core::config::expand_env_vars(raw_root.trim());
        if root_exp.is_empty() {
            continue;
        }
        let root_p = PathBuf::from(&root_exp);
        if !root_p.is_dir() || protected_trie.contains_or_is_descendant(&root_p) {
            continue;
        }
        let sink = ColdAssetSink {
            protected_trie: &protected_trie,
            cutoff_ft,
            min_sparse_bytes,
            auto_sparse: eff_autogc.auto_sparse_punch_cold,
            root_is_refs: maint_win32::filesystem_ntfs::is_refs_volume_path(&root_p),
            max_cold_depth,
            sparse_exts: &sparse_exts,
            wof_skip_exts: &eff_autogc.wof_skip_extensions_extra,
            out: std::sync::Mutex::new(ColdAssetLocal::default()),
        };
        maint_win32::walk_kernel_tree_with(
            &root_p,
            maint_win32::filesystem_ntfs::KernelDirScanOpts {
                compute_physical: false,
                probe_wof_physical: false,
                dedup_hardlinks: true,
                max_tracked_file_ids: 100_000,
                max_depth: None,
            },
            cold_hw.effective_threads,
            cold_hw.background_io_priority,
            &sink,
        );
        let mut collected = sink.out.into_inner().unwrap_or_default();
        collected
            .cold_wof_files
            .retain(|ps| !maint_win32::filesystem_ntfs::is_file_locked(Path::new(ps)));
        collected
            .sparse_files
            .retain(|(sp, _)| !maint_win32::filesystem_ntfs::is_file_locked(sp));
        if !collected.cold_wof_files.is_empty() {
            let id = state.alloc_id();
            let count = collected.cold_wof_files.len();
            state.sidecar.insert(id.clone(), collected.cold_wof_files);
            state.candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "ColdWofCompress",
                title: format!("冷静态资产自适应 WOF 无损压缩 ({count} 文件)"),
                path: &root_p,
                total_bytes_for_display: collected.total_cold_bytes,
                reclaimable_bytes: collected.total_cold_bytes / 4,
                safe_auto: !ctx.cargo_busy,
                locked: ctx.cargo_busy,
                reason: format!(
                    "冷静态根目录超过 {min_cold_age_days:.1} 天未修改且具备 WOF 压缩空间"
                ),
                action_kind: "CompactNtfsPaths",
                action_meta: json!({
                    "pathCount": count,
                    "sidecarRef": format!("autogc-paths.json#{id}")
                }),
            }));
        }
        if !collected.sparse_files.is_empty() {
            let total_sp: u64 = collected.sparse_files.iter().map(|(_, l)| *l).sum();
            let sp_paths: Vec<String> = collected
                .sparse_files
                .iter()
                .map(|(p, _)| p.display().to_string())
                .collect();
            let id = state.alloc_id();
            let count = sp_paths.len();
            state.sidecar.insert(id.clone(), sp_paths);
            state.candidates.push(build_candidate(CandidateSpec {
                id: id.clone(),
                category: "SparseZeroPunch",
                title: format!("冷大文件零块稀疏打洞 ({count} 文件)"),
                path: &root_p,
                total_bytes_for_display: total_sp,
                reclaimable_bytes: total_sp / 10,
                safe_auto: !ctx.cargo_busy,
                locked: ctx.cargo_busy,
                reason: "通过 NTFS FSCTL_SET_ZERO_DATA 释放空洞簇而不改逻辑视图".to_owned(),
                action_kind: "SparseZeroPunch",
                action_meta: json!({
                    "pathCount": count,
                    "sidecarRef": format!("autogc-paths.json#{id}")
                }),
            }));
        }
    }
}

fn collect_dedup_candidates(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    if ctx.cargo_busy || (!eff_autogc.auto_dedup_ntfs_hardlink && !eff_autogc.auto_dedup_refs_clone)
    {
        return;
    }
    let mut dedup_targets: Vec<PathBuf> = Vec::new();
    if eff_autogc.auto_dedup_ntfs_hardlink {
        for raw in &eff_autogc.immutable_dedup_roots {
            let exp = maint_core::config::expand_env_vars(raw.trim());
            if !exp.is_empty() {
                let p = PathBuf::from(exp);
                if p.is_dir() && !dedup_targets.contains(&p) {
                    dedup_targets.push(p);
                }
            }
        }
    }
    #[cfg(feature = "dedup")]
    {
        if eff_autogc.auto_dedup_refs_clone {
            if let Some(ref dr) = ctx.dev_root_opt {
                if maint_win32::filesystem_ntfs::is_refs_volume_path(dr)
                    && !dedup_targets.contains(dr)
                {
                    dedup_targets.push(dr.clone());
                }
            }
        }
        for target_root in dedup_targets {
            if let Ok(drep) = crate::dedup::run_dedup(
                policy,
                &crate::dedup::DedupOpts {
                    root: target_root,
                    min_kb: 256,
                    dry_run: true,
                    cache_dir: Some(maint_core::OutPaths::new(out_dir).state_dir()),
                    ..Default::default()
                },
            ) {
                if drep.reclaimable_bytes == 0 {
                    continue;
                }
                for grp in drep.groups.into_iter().take(12) {
                    if grp.paths.len() < 2 {
                        continue;
                    }
                    let is_refs = drep.is_refs_volume;
                    let id = state.alloc_id();
                    let count = grp.paths.len();
                    let first_path = grp.paths[0].clone();
                    state.sidecar.insert(id.clone(), grp.paths);
                    state.candidates.push(build_candidate(CandidateSpec {
                        id: id.clone(),
                        category: if is_refs {
                            "RefsBlockClone"
                        } else {
                            "NtfsImmutableHardlink"
                        },
                        title: format!(
                            "{} 重复资产去重 ({count} 副本)",
                            if is_refs {
                                "ReFS CoW"
                            } else {
                                "NTFS只读硬链接"
                            }
                        ),
                        path: Path::new(&first_path),
                        total_bytes_for_display: grp.file_bytes,
                        reclaimable_bytes: grp.reclaimable_bytes,
                        safe_auto: is_refs || eff_autogc.auto_dedup_ntfs_hardlink,
                        locked: false,
                        reason: format!(
                            "{} 命中 {count} 份完全一致副本 ({:.2} MB 可节省)",
                            drep.digest_algo,
                            grp.reclaimable_bytes as f64 / 1_048_576.0
                        ),
                        action_kind: if is_refs {
                            "RefsBlockClone"
                        } else {
                            "NtfsImmutableHardlink"
                        },
                        action_meta: json!({
                            "pathCount": count,
                            "sidecarRef": format!("autogc-paths.json#{id}")
                        }),
                    }));
                }
            }
        }
    }
    #[cfg(not(feature = "dedup"))]
    let _ = (&dedup_targets, policy, out_dir, state);
}

fn collect_vhdx_candidates(ctx: &AutoGcScanCtx, policy: &Policy, state: &mut CollectedCandidates) {
    let (vhdx_list, _) = crate::shared::discover_host_vhdx_and_largest_wsl(&ctx.localapp);
    for v in vhdx_list {
        let Some(vp_str) = v.get("path").and_then(Value::as_str) else {
            continue;
        };
        let vp = Path::new(vp_str);
        if !vp.is_file() || policy.is_protected_path(vp) {
            continue;
        }
        let phy_b = vp.metadata().map_or(0, |m| {
            maint_win32::filesystem_ntfs::get_physical_file_size(vp).unwrap_or(m.len())
        });
        if phy_b < 512 * 1024 * 1024 {
            continue;
        }
        let alloc_sum = maint_win32::query_file_allocated_ranges(vp, phy_b)
            .map_or(phy_b, |ranges| ranges.into_iter().map(|(_, l)| l).sum());
        let est_hole = phy_b.saturating_sub(alloc_sum).max(phy_b / 10);
        let locked = maint_win32::filesystem_ntfs::is_file_locked(vp);
        let kind_lbl = v.get("kind").and_then(Value::as_str).unwrap_or("vhdx");
        let id = state.alloc_id();
        state.candidates.push(build_candidate(CandidateSpec {
            id,
            category: "VhdxCompact",
            title: format!(
                "虚拟磁盘膨胀观测 ({kind_lbl}: {})",
                vp.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("ext4.vhdx")
            ),
            path: vp,
            total_bytes_for_display: phy_b,
            reclaimable_bytes: est_hole,
            safe_auto: false,
            locked,
            reason: if locked {
                "虚拟磁盘正在使用中，需先执行 `wsl --shutdown` 后再压缩或稀疏释放".to_owned()
            } else {
                "T3 手动确认项: 可在 `wsl --shutdown` 后执行稀疏打洞 / Optimize-VHD 收缩".to_owned()
            },
            action_kind: "VhdxCompact",
            action_meta: json!({
                "kind": kind_lbl,
                "physicalGb": round_n(phy_b as f64 / 1_073_741_824.0, 2),
                "allocatedBytes": alloc_sum,
                "tier": "T3_ELEVATED_BATCH",
            }),
        }));
    }
}

fn collect_custom_registered_candidates(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    state: &mut CollectedCandidates,
) {
    if policy.registered_autogc_paths.is_empty() {
        return;
    }
    use crate::probe_engine::{AutoGcCandProjCtx, HostRuleEvaluator};
    use maint_core::{ProbeProjection, RuleEvaluatorPort};
    let host_env = crate::clean_catalog::build_host_path_env(policy);
    let evaluator = HostRuleEvaluator::default();
    let protected_trie = policy.compiled_protected_trie();
    let live_procs = ctx.procs.collect_running_names_lower();
    for ar in &policy.registered_autogc_paths {
        if !ar.enabled || ar.id.trim().is_empty() {
            continue;
        }
        let z_id = if ar.zone_id.trim().is_empty() {
            maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned()
        } else {
            ar.zone_id.trim().to_ascii_lowercase()
        };
        if !ctx.want_zone(&z_id) {
            continue;
        }
        let trig = ar.trigger_watermark.trim().to_ascii_uppercase();
        let wm_ok = match trig.as_str() {
            "RED" => ctx.watermark == "RED",
            "YELLOW" => matches!(ctx.watermark.as_str(), "YELLOW" | "RED"),
            _ => true,
        };
        let locked = ar
            .lock_procs
            .iter()
            .any(|lp| live_procs.contains(lp.to_ascii_lowercase().as_str()));
        if let Ok(eval) = evaluator.evaluate_rule(Some(&ar.origin), &ar.matcher, &host_env, &|p| {
            protected_trie.contains_or_is_descendant(p)
        }) {
            let min_b = ar.min_reclaim_mb.saturating_mul(1_048_576);
            if eval.matched_physical_bytes >= min_b && eval.hit_count > 0 {
                let id = state.alloc_id();
                if !eval.victim_paths.is_empty() {
                    state.sidecar.insert(id.clone(), eval.victim_paths.clone());
                }
                let mut cand = ar.project(
                    &eval,
                    &AutoGcCandProjCtx {
                        allocated_id: id,
                        watermark_ok: wm_ok,
                        locked,
                    },
                );
                if ar.wof_compress_only && cand.action_kind != ACTION_KIND_COMPACT_NTFS_PATHS {
                    cand.action_kind = ACTION_KIND_COMPACT_NTFS_PATHS.to_owned();
                }
                let cand_idx = state.candidates.len();
                state.candidates.push(cand);
                state.custom_zone_tags.insert(cand_idx, z_id);
            }
        }
    }
}

fn collect_ai_agent_log_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    state: &mut CollectedCandidates,
) {
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| ctx.home.join("AppData").join("Roaming"));
    let adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        &ctx.home,
        &roam_app,
        Some(opts.main_dir),
    );
    for ad in &adapters {
        if !ad.enabled || ad.log_dirs.is_empty() {
            continue;
        }
        let min_days = f64::from(if ad.log_prune_days > 0 {
            ad.log_prune_days
        } else {
            14
        });
        for raw_dir in &ad.log_dirs {
            let log_dir = maint_core::expand_home_and_env(raw_dir, &ctx.home);
            if !log_dir.is_dir() {
                continue;
            }
            let st = get_dir_stats_kernel_simple(&log_dir, false);
            let b = st.logical_bytes;
            let (age, dt) = if st.max_write_ft > 0 {
                let dt = maint_win32::filetime_to_datetime_utc(st.max_write_ft);
                let age = ((UtcTimestamp::now() - dt).num_seconds().max(0) as f64) / 86_400.0;
                (age, dt)
            } else {
                (0.0, UtcTimestamp::now())
            };
            if age >= min_days && b > 5 * 1024 * 1024 {
                let id = state.alloc_id();
                let label = if ad.label.trim().is_empty() {
                    ad.id.as_str()
                } else {
                    ad.label.as_str()
                };
                state.candidates.push(build_candidate(CandidateSpec {
                    id,
                    category: "ToolLogs",
                    title: format!("{label} 陈旧日志 (>{}d)", min_days as u32),
                    path: &log_dir,
                    total_bytes_for_display: b,
                    reclaimable_bytes: b,
                    safe_auto: true,
                    locked: false,
                    reason: format!("已停用工具日志(最近写入: {})", dt.to_date_z()),
                    action_kind: "RemoveDir",
                    action_meta: json!({ "targetDir": log_dir.display().to_string() }),
                }));
            }
        }
    }
}

fn collect_dormant_and_ecosystem_candidates(
    ctx: &AutoGcScanCtx,
    opts: &AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    if opts.include_dormant_scan {
        for d in scan_dormant_tools(
            &ctx.main_dir,
            &ctx.home,
            &ctx.localapp,
            &std::env::var("APPDATA").unwrap_or_default(),
            ctx.dev_root_opt.as_deref(),
            policy,
        ) {
            let id = state.alloc_id();
            state.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "DormantTool",
                title: format!("休眠目录: {}", d.label),
                path: &d.path,
                total_bytes_for_display: d.logical_bytes,
                reclaimable_bytes: 0,
                safe_auto: false,
                locked: false,
                reason: format!(
                    "只报不自动删; 已闲置 {} 天(最近写入: {})",
                    d.age_days,
                    d.dt.to_date_z()
                ),
                action_kind: "None",
                action_meta: json!({ "scope": d.scope, "ageDays": d.age_days }),
            }));
        }
    }
    let mut extra_worktree_projects: Vec<DiscoveredProject> = Vec::new();
    if ctx.want_git {
        let mut eff_policy_git = policy.clone();
        eff_policy_git.autogc = eff_autogc.clone();
        let gc_roots = GcRootsIndex::build(&eff_policy_git, &ctx.home, &ctx.shared_kondo_projects);
        let include_prot_git = eff_autogc.report_protected_dev_artifacts || opts.include_git;
        let mut next_id = state.next_id;
        let mut alloc = || alloc_gc_id(&mut next_id);
        let git_scan = scan_git_repositories_for_autogc(
            &eff_policy_git,
            &ctx.home,
            &gc_roots,
            include_prot_git,
            &ctx.shared_kondo_projects,
            &mut alloc,
        );
        state.next_id = next_id;
        state.candidates.extend(git_scan.candidates);
        state.sidecar.extend(git_scan.sidecar);
        extra_worktree_projects = git_scan.linked_worktree_projects;
    }
    if ctx.want_eco {
        let include_non_auto = opts.include_dormant_scan;
        let mut combined_projects: Vec<DiscoveredProject>;
        let eco_projects: &[DiscoveredProject] = if extra_worktree_projects.is_empty() {
            &ctx.shared_kondo_projects
        } else {
            combined_projects = ctx.shared_kondo_projects.clone();
            combined_projects.extend(extra_worktree_projects);
            &combined_projects
        };
        let (eco_hits, _) = evaluate_ecosystem_artifacts_with_projects(
            policy,
            &ctx.home,
            eco_projects,
            eff_autogc.resolved_dormant_min_age_days(),
            eff_autogc.resolved_dormant_artifact_min_mb() * 1_048_576,
            include_non_auto,
        );
        for h in eco_hits {
            let id = state.alloc_id();
            let is_rust_surgical = h.ecosystem == "rust-target";
            let is_protected = h.protected_by.is_some();
            state.candidates.push(build_candidate(CandidateSpec {
                id,
                category: if is_rust_surgical {
                    "IncrementalPrune"
                } else {
                    "DormantProjectArtifact"
                },
                title: if is_rust_surgical {
                    format!(
                        "仓库内 target 原生精剪: {}",
                        h.path
                            .parent()
                            .and_then(|p| p.file_name())
                            .and_then(|s| s.to_str())
                            .unwrap_or(&h.pkg_name)
                    )
                } else {
                    format!(
                        "休眠项目依赖 ({}): {}",
                        h.ecosystem,
                        h.path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&h.pkg_name)
                    )
                },
                path: &h.path,
                total_bytes_for_display: h.logical_bytes,
                reclaimable_bytes: if is_protected {
                    0
                } else {
                    h.effective_reclaimable_bytes
                },
                safe_auto: if is_protected {
                    false
                } else if is_rust_surgical {
                    !ctx.cargo_busy && h.safe_auto
                } else {
                    h.safe_auto
                },
                locked: is_protected || (is_rust_surgical && ctx.cargo_busy),
                reason: h.reason,
                action_kind: if is_protected {
                    ACTION_KIND_NONE
                } else if is_rust_surgical {
                    ACTION_KIND_CARGO_SWEEP
                } else {
                    ACTION_KIND_REMOVE_DIR
                },
                action_meta: if is_rust_surgical {
                    json!({
                        "ecosystem": h.ecosystem,
                        "package": h.pkg_name,
                        "ageDays": h.age_days,
                        "capMb": eff_autogc.resolved_cargo_cap_mb(&ctx.watermark),
                        "days": (eff_autogc.resolved_dormant_min_age_days().round() as u64).max(7),
                        "forceSweep": h.age_days >= eff_autogc.resolved_dormant_min_age_days(),
                        "preserveBinaries": eff_autogc.preserve_cargo_binaries,
                        "keepIncremental": eff_autogc.resolved_cargo_incremental_keep_sessions(),
                        "protectedBy": h.protected_by,
                    })
                } else {
                    json!({
                        "ecosystem": h.ecosystem,
                        "package": h.pkg_name,
                        "ageDays": h.age_days,
                        "casHardlinked": h.cas_hardlinked,
                        "protectedBy": h.protected_by,
                    })
                },
            }));
        }
    }
}

#[cfg(feature = "sqlite-sessions")]
fn collect_sqlite_vacuum_candidate(
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    let ledger_db = maint_sessions::usage_ledger::usage_ledger_db_path(out_dir);
    let sql_min_freelist = eff_autogc.resolved_sqlite_vacuum_min_freelist_pct();
    let sql_min_wal = eff_autogc.resolved_sqlite_vacuum_min_wal_bytes();
    if let Ok(sql_rep) = maint_sessions::sqlite_maint::inspect_and_vacuum_sqlite(
        &maint_sessions::sqlite_maint::SqliteMaintOpts {
            db_path: ledger_db.clone(),
            min_freelist_pct: sql_min_freelist,
            min_wal_bytes: sql_min_wal,
            dry_run: true,
        },
    ) {
        if sql_rep.before_freelist_pct >= sql_min_freelist || sql_rep.wal_bytes >= sql_min_wal {
            let est_recl = ((sql_rep.before_bytes as f64) * (sql_rep.before_freelist_pct / 100.0))
                as u64
                + sql_rep.wal_bytes;
            let id = state.alloc_id();
            state.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "SqliteVacuum",
                title: "SQLite 账本 WAL CheckPoint + VACUUM".to_owned(),
                path: &ledger_db,
                total_bytes_for_display: sql_rep.before_bytes + sql_rep.wal_bytes,
                reclaimable_bytes: est_recl.max(1024),
                safe_auto: true,
                locked: false,
                reason: format!(
                    "碎片率 {:.1}%, WAL {:.1} MB, 执行无锁 VACUUM",
                    sql_rep.before_freelist_pct,
                    sql_rep.wal_bytes as f64 / 1_048_576.0
                ),
                action_kind: "SqliteVacuum",
                action_meta: json!({
                    "freelistPct": sql_rep.before_freelist_pct,
                    "walBytes": sql_rep.wal_bytes,
                }),
            }));
        }
    }
}

fn hydrate_cached_zone_candidates(ctx: &AutoGcScanCtx, state: &mut CollectedCandidates) {
    for z in &ctx.cached_zones_vec {
        let Some(ent) = ctx.zone_store.autogc.get(z.as_str()) else {
            continue;
        };
        for cached_c in &ent.candidates {
            if !Path::new(&cached_c.path).exists() {
                continue;
            }
            let mut cloned = cached_c.clone();
            let old_id = cloned.id.clone();
            let new_id = state.alloc_id();
            cloned.id = new_id.clone();
            if let Some(paths) = ent.sidecar.get(&old_id) {
                state.sidecar.insert(new_id.clone(), paths.clone());
                if let Some(meta_obj) = cloned.action_meta.as_object_mut() {
                    if meta_obj.contains_key("sidecarRef") {
                        meta_obj.insert(
                            "sidecarRef".to_owned(),
                            json!(format!("autogc-paths.json#{new_id}")),
                        );
                    }
                }
            }
            state.candidates.push(cloned);
        }
    }
}
