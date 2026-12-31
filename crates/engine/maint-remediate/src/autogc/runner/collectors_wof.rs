use super::collectors::CollectedCandidates;
use super::preflight::AutoGcScanCtx;
use super::report_types::{
    DeadToolchainMeta, SidecarCountMeta, SqliteVacuumMeta, TargetDirMeta, to_val,
};
use crate::autogc::rules::{CandidateSpec, build_candidate};
use maint_core::UtcTimestamp;
use maint_core::config::catalog::{ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_SPARSE_ZERO_PUNCH};
use maint_core::config::{AutoGcCfg, Policy};
use std::path::{Path, PathBuf};

pub(super) fn collect_dev_drive_candidates(
    ctx: &AutoGcScanCtx,
    opts: &super::AutoGcOpts<'_>,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    state: &mut CollectedCandidates,
) {
    use crate::autogc::cargo_buckets::{
        CargoBucketScanCtx, CargoBucketScanOut, scan_cargo_buckets_into,
    };
    use crate::autogc::ecosystem::scan_dead_rust_toolchain_artifacts_with_projects;
    use crate::autogc::scanners::{discover_cargo_registry_src_roots, scan_r_drive_breakdown_skip};
    use maint_core::math::round_n;
    use maint_win32::filesystem_ntfs::get_dir_stats_kernel_simple;

    let dev_opt_ref = ctx.dev_root_opt.as_deref();
    let dirty_ref = ctx.dirty_prefixes.as_slice();
    let prev_dev_ref = ctx.prev_dev_zone.as_ref();
    let mut local_next = state.next_id;
    let (bd_map, (bucket_cands, bucket_sidecar, cargo_bd, bucket_bytes_fresh)) =
        std::thread::scope(|s| {
            let h_bd = s.spawn(move || {
                scan_r_drive_breakdown_skip(dev_opt_ref, &["cargo-build", "sccache"])
            });
            let mut local_bd = std::collections::BTreeMap::new();
            let mut local_bucket_bytes = std::collections::BTreeMap::new();
            let mut local_cands = Vec::new();
            let mut local_sidecar = std::collections::BTreeMap::new();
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
            let mut alloc = || super::collectors::alloc_gc_id(&mut local_next);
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
            state.candidates.push(super::AutoGcCandidate {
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
                action_kind: maint_core::config::catalog::ACTION_KIND_REMOVE_DIR.to_owned(),
                action_meta: to_val(&TargetDirMeta {
                    target_dir: reg_src.display().to_string(),
                }),
                executed: false,
            });
        }
    }

    super::collectors::collect_sccache_candidate(ctx, eff_autogc, state);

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
            action_kind: maint_core::config::catalog::ACTION_KIND_REMOVE_DIR,
            action_meta: to_val(&DeadToolchainMeta {
                recorded_rustc: &dead_tc.recorded_rustc,
                age_days: dead_tc.age_days,
            }),
        }));
    }
}

#[cfg(feature = "sqlite-sessions")]
pub(super) fn collect_sqlite_vacuum_candidate(
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
    state: &mut CollectedCandidates,
) {
    let db_targets = [
        (
            maint_sessions::usage_ledger::usage_ledger_db_path(out_dir),
            "SQLite 账本 WAL CheckPoint + VACUUM",
        ),
        (
            maint_core::OutPaths::new(out_dir).sessions_catalog_sqlite(),
            "SQLite 会话目录 WAL CheckPoint + FTS5 优化",
        ),
    ];
    let sql_min_freelist = eff_autogc.resolved_sqlite_vacuum_min_freelist_pct();
    let sql_min_wal = eff_autogc.resolved_sqlite_vacuum_min_wal_bytes();
    for (db_path, title) in db_targets {
        if let Ok(sql_rep) = maint_sessions::sqlite_maint::inspect_and_vacuum_sqlite(
            &maint_sessions::sqlite_maint::SqliteMaintOpts {
                db_path: db_path.clone(),
                min_freelist_pct: sql_min_freelist,
                min_wal_bytes: sql_min_wal,
                dry_run: true,
            },
        ) && (sql_rep.before_freelist_pct >= sql_min_freelist
            || sql_rep.wal_bytes >= sql_min_wal)
        {
            let est_recl = ((sql_rep.before_bytes as f64) * (sql_rep.before_freelist_pct / 100.0))
                as u64
                + sql_rep.wal_bytes;
            let id = state.alloc_id();
            state.candidates.push(build_candidate(CandidateSpec {
                id,
                category: "SqliteVacuum",
                title: title.to_owned(),
                path: &db_path,
                total_bytes_for_display: sql_rep.before_bytes + sql_rep.wal_bytes,
                reclaimable_bytes: est_recl.max(1024),
                safe_auto: true,
                locked: false,
                reason: format!(
                    "碎片率 {:.1}%, WAL {:.1} MB, 执行无锁增量回收与 VACUUM",
                    sql_rep.before_freelist_pct,
                    sql_rep.wal_bytes as f64 / 1_048_576.0
                ),
                action_kind: maint_core::config::catalog::ACTION_KIND_SQLITE_VACUUM,
                action_meta: to_val(&SqliteVacuumMeta {
                    freelist_pct: sql_rep.before_freelist_pct,
                    wal_bytes: sql_rep.wal_bytes,
                }),
            }));
        }
    }
}

pub(super) fn collect_cold_wof_and_sparse(
    ctx: &AutoGcScanCtx,
    policy: &Policy,
    eff_autogc: &AutoGcCfg,
    out_dir: &Path,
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
                && std::path::Path::new(nm)
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| {
                        self.sparse_exts.iter().any(|w| ext.eq_ignore_ascii_case(w))
                    });
            let wof_candidate = maybe_wof
                && !maint_win32::wof::should_skip_lzx_file_with_extra(
                    std::path::Path::new(nm),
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
    let cold_hw = maint_observe::compute_guard::evaluate_hardware_guard_with_mode(
        &policy.hardware_guard,
        false,
        false,
        maint_observe::compute_guard::HardwareGuardMode::ReadOnlyFast,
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
    let wof_prefilter = crate::autogc::wof_prefilter::WofDiscoveryPrefilter::new(
        policy,
        &ctx.main_dir,
        &ctx.home,
        out_dir,
    );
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
        let (kept_wof, kept_cold_bytes) =
            wof_prefilter.filter_paths_with_bytes(collected.cold_wof_files);
        collected.cold_wof_files = kept_wof;
        collected.total_cold_bytes = kept_cold_bytes;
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
                action_kind: ACTION_KIND_COMPACT_NTFS_PATHS,
                action_meta: to_val(&SidecarCountMeta {
                    path_count: count,
                    sidecar_ref: format!("autogc-paths.json#{id}"),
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
                action_kind: ACTION_KIND_SPARSE_ZERO_PUNCH,
                action_meta: to_val(&SidecarCountMeta {
                    path_count: count,
                    sidecar_ref: format!("autogc-paths.json#{id}"),
                }),
            }));
        }
    }
}
